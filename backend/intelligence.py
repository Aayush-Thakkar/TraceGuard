"""TraceGuard Intelligence Engine (backend/intelligence.py).

Aligned directly with backend/main.py, backend/parsers.py, and backend/db.py.

Handles:
1. OSV API batch vulnerability lookups (https://api.osv.dev/v1/querybatch)
2. PyPI & npm registry metadata enrichment (author, release date, latest version)
3. Typosquatting detection (Levenshtein distance + separator-stripped matching)
4. Grounded Tri-Mode Investigation (Explain, Challenge, Verify) via Gemini API
   with automatic deterministic offline fallback so demos never fail on venue Wi-Fi.

Author: Payash Sonbarsa (Team Deviants — Hack Paradise 2026)

Public contract for backend/main.py:
- analyze_packages(ecosystem: str, nodes: list[dict]) -> list[dict]
    Returns Finding-compatible dicts: id, package, version, type, severity,
    reachable, summary (+ fixed_version, registry, references, evidence).
- investigate_package_in_session(session: dict, package: str, mode: str) -> dict
    Returns InvestigateResponse-compatible dict: session_id, package, mode,
    verdict (str), evidence (list[str]).
- investigate_finding(finding: dict, mode: str, context: dict | None = None) -> dict
    Low-level per-finding investigation returning verdict, evidence, and full details.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _load_dotenv() -> None:
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.is_file():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()

OFFLINE_MODE = os.getenv("OFFLINE_MODE", "false").strip().lower() in ("1", "true", "yes")
HTTP_TIMEOUT = float(os.getenv("TRACEGUARD_HTTP_TIMEOUT", "6.0"))
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
PYPI_URL = "https://pypi.org/pypi/{pkg}/json"
PYPI_VER_URL = "https://pypi.org/pypi/{pkg}/{ver}/json"
NPM_URL = "https://registry.npmjs.org/{pkg}"
TOP_PYPI_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
TOP_NPM_URL = "https://registry.npmjs.org/-/v1/search?text=popularity&size=250"

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
OFFLINE_CACHE_DIR = Path(__file__).resolve().parent / "offline_cache"

# Curated top packages for typosquatting comparison
POPULAR_PACKAGES: dict[str, list[str]] = {
    "npm": [
        "lodash", "express", "react", "react-dom", "axios", "chalk", "moment",
        "cross-env", "dotenv", "webpack", "eslint", "typescript", "prettier",
        "commander", "yargs", "debug", "uuid", "semver", "minimist", "qs",
        "body-parser", "cors", "jsonwebtoken", "bcrypt", "mongoose", "next",
        "vite", "tailwindcss", "dayjs", "zod", "async", "bluebird", "rxjs",
        "socket.io", "nodemon", "tslib", "glob", "rimraf", "mkdirp", "inquirer",
    ],
    "PyPI": [
        "requests", "urllib3", "numpy", "pandas", "flask", "django", "fastapi",
        "uvicorn", "pydantic", "sqlalchemy", "pytest", "pillow", "cryptography",
        "boto3", "botocore", "scipy", "scikit-learn", "matplotlib", "pyyaml",
        "beautifulsoup4", "lxml", "httpx", "aiohttp", "celery", "redis",
        "colorama", "click", "jinja2", "werkzeug", "setuptools", "wheel",
        "certifi", "charset-normalizer", "idna", "six", "python-dateutil",
        "packaging", "typing-extensions", "torch", "tensorflow",
    ],
}

# Deterministic offline fallback records matching demo_manifests/
OFFLINE_DEMO_VULNS: dict[tuple[str, str], list[dict[str, Any]]] = {
    ("npm", "lodash"): [
        {
            "id": "GHSA-35jh-r3h4-6jhm",
            "aliases": ["CVE-2021-23337"],
            "severity": "HIGH",
            "cvss_score": 7.2,
            "fixed_version": "4.17.21",
            "vulnerable_function": "_.template()",
            "attack_vector": "Command Injection via template variable option",
            "summary": (
                "Lodash versions prior to 4.17.21 are vulnerable to Command Injection "
                "via the template() function when untrusted input reaches the variable option."
            ),
            "references": ["https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"],
        }
    ],
    ("npm", "minimist"): [
        {
            "id": "GHSA-xvch-5gv4-984h",
            "aliases": ["CVE-2021-44906"],
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "fixed_version": "1.2.6",
            "vulnerable_function": "minimist() argument parser",
            "attack_vector": "Prototype Pollution via crafted CLI arguments",
            "summary": (
                "Minimist < 1.2.6 is vulnerable to Prototype Pollution via __proto__ "
                "keys in parsed command-line arguments."
            ),
            "references": ["https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h"],
        }
    ],
    ("PyPI", "requests"): [
        {
            "id": "GHSA-j8r2-6x86-q33q",
            "aliases": ["CVE-2023-32681"],
            "severity": "MEDIUM",
            "cvss_score": 6.1,
            "fixed_version": "2.31.0",
            "vulnerable_function": "Session.rebuild_proxies()",
            "attack_vector": "Proxy-Authorization header leak on cross-origin redirects",
            "summary": (
                "Requests prior to 2.31.0 can leak Proxy-Authorization headers to "
                "destination servers during HTTPS-to-HTTP or cross-host redirects."
            ),
            "references": ["https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q"],
        }
    ],
    ("PyPI", "urllib3"): [
        {
            "id": "GHSA-v845-jxx5-vc9f",
            "aliases": ["CVE-2023-45803"],
            "severity": "MEDIUM",
            "cvss_score": 4.2,
            "fixed_version": "1.26.18",
            "vulnerable_function": "PoolManager.urlopen() redirect handler",
            "attack_vector": "Request body retention on HTTP 303 redirect",
            "summary": (
                "urllib3 prior to 1.26.18 did not strip the HTTP request body when "
                "switching from POST to GET on a 303 redirect."
            ),
            "references": ["https://osv.dev/vulnerability/GHSA-v845-jxx5-vc9f"],
        }
    ],
    ("PyPI", "pyyaml"): [
        {
            "id": "GHSA-8q59-q68h-6hv4",
            "aliases": ["CVE-2020-14343"],
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "fixed_version": "5.4",
            "vulnerable_function": "yaml.full_load() / yaml.load()",
            "attack_vector": "Arbitrary Code Execution on untrusted YAML input",
            "summary": (
                "PyYAML < 5.4 allows arbitrary code execution when processing "
                "untrusted YAML files via full_load or unsafe Loader."
            ),
            "references": ["https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4"],
        }
    ],
}


# ---------------------------------------------------------------------------
# Helpers: Normalization, HTTP, Version & Edit Distance
# ---------------------------------------------------------------------------

def _normalize_ecosystem(ecosystem: str) -> str:
    eco = (ecosystem or "").strip().lower()
    if eco in ("npm", "node", "nodejs", "js", "javascript", "package-lock.json", "package.json"):
        return "npm"
    if eco in ("pypi", "python", "pip", "py", "requirements.txt"):
        return "PyPI"
    return ecosystem or "npm"


def _clean_version(raw: str | None) -> str:
    """Normalizes version strings; treats parsers.py's 'unspecified' as empty."""
    if not raw:
        return ""
    v = str(raw).strip()
    if v.lower() in ("unspecified", "unknown", "latest", "*"):
        return ""
    v = re.sub(r"^[=<>~^!v\s]+", "", v)
    v = v.split(",")[0].strip()
    return v


def _version_tuple(version: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", _clean_version(version))
    return tuple(int(n) for n in nums[:3]) if nums else (0, 0, 0)


def _normalize_node(raw_node: Any) -> dict[str, Any]:
    """Accepts parsers.py TreeNode dicts ({id, name, version, direct}) or strings."""
    if isinstance(raw_node, str):
        parts = re.split(r"==|@", raw_node.strip(), maxsplit=1)
        name = parts[0].strip()
        version = _clean_version(parts[1]) if len(parts) > 1 else ""
        return {"name": name, "version": version, "direct": True, "dev": False}

    if not isinstance(raw_node, dict):
        return {"name": "", "version": "", "direct": True, "dev": False}

    name = (
        raw_node.get("name")
        or raw_node.get("package")
        or raw_node.get("label")
        or raw_node.get("id")
        or ""
    )
    if "@" in str(name) and not str(name).startswith("@"):
        name_part, ver_part = str(name).split("@", 1)
        name = name_part
        raw_ver = raw_node.get("version") or ver_part
    else:
        raw_ver = raw_node.get("version") or ""

    if "direct" in raw_node:
        direct = bool(raw_node["direct"])
    elif "is_direct" in raw_node:
        direct = bool(raw_node["is_direct"])
    elif raw_node.get("depth") is not None:
        direct = int(raw_node["depth"]) <= 1
    else:
        direct = True

    return {
        "name": str(name).strip(),
        "version": _clean_version(raw_ver),
        "direct": direct,
        "dev": bool(raw_node.get("dev", False)),
    }


def _http_json(
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: float = HTTP_TIMEOUT,
) -> dict[str, Any] | None:
    if OFFLINE_MODE:
        return None
    headers = {
        "Accept": "application/json",
        "User-Agent": "TraceGuard-Hackathon/1.0",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _severity_from_osv(vuln: dict[str, Any]) -> tuple[str, float | None]:
    db_spec = vuln.get("database_specific") or {}
    raw_sev = str(db_spec.get("severity") or "").upper()
    if raw_sev in ("CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"):
        return ("MEDIUM" if raw_sev == "MODERATE" else raw_sev), None

    for sev_entry in vuln.get("severity") or []:
        score_str = str(sev_entry.get("score") or "")
        try:
            score = float(score_str)
            if score >= 9.0:
                return "CRITICAL", score
            if score >= 7.0:
                return "HIGH", score
            if score >= 4.0:
                return "MEDIUM", score
            return "LOW", score
        except ValueError:
            pass

    return "HIGH", None


def _extract_fixed_version(vuln: dict[str, Any], pkg_name: str) -> str | None:
    for affected in vuln.get("affected") or []:
        pkg = (affected.get("package") or {}).get("name", "")
        if pkg and pkg.lower() != pkg_name.lower():
            continue
        for rng in affected.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    return str(ev["fixed"])
    return None


# ---------------------------------------------------------------------------
# Stage 2A: OSV API Client
# ---------------------------------------------------------------------------

def query_osv_batch(ecosystem: str, nodes: list[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """Queries OSV /v1/querybatch for all packages and hydrates full vuln details."""
    eco = _normalize_ecosystem(ecosystem)
    results_by_pkg: dict[tuple[str, str], list[dict[str, Any]]] = {}

    queries = []
    valid_nodes = []
    for n in nodes:
        if not n["name"]:
            continue
        q: dict[str, Any] = {"package": {"name": n["name"], "ecosystem": eco}}
        if n["version"]:
            q["version"] = n["version"]
        queries.append(q)
        valid_nodes.append(n)

    if not queries:
        return results_by_pkg

    batch_resp = _http_json(OSV_BATCH_URL, payload={"queries": queries})

    if not batch_resp or "results" not in batch_resp:
        for n in valid_nodes:
            pkg_key = (n["name"], n["version"])
            key = (eco, n["name"].lower())
            if key in OFFLINE_DEMO_VULNS:
                demo_hits = []
                for v in OFFLINE_DEMO_VULNS[key]:
                    fixed = v.get("fixed_version")
                    if not n["version"] or not fixed or _version_tuple(n["version"]) < _version_tuple(fixed):
                        demo_hits.append(v)
                if demo_hits:
                    results_by_pkg[pkg_key] = demo_hits
        return results_by_pkg

    vuln_ids_by_pkg: dict[tuple[str, str], list[str]] = {}
    unique_ids: set[str] = set()
    for n, res in zip(valid_nodes, batch_resp.get("results", [])):
        vulns = res.get("vulns") or []
        if vulns:
            ids = [v["id"] for v in vulns[:5] if "id" in v]
            vuln_ids_by_pkg[(n["name"], n["version"])] = ids
            unique_ids.update(ids)

    hydrated: dict[str, dict[str, Any]] = {}
    if unique_ids:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = {
                pool.submit(_http_json, OSV_VULN_URL.format(vuln_id=urllib.parse.quote(vid))): vid
                for vid in unique_ids
            }
            for fut in concurrent.futures.as_completed(futs):
                vid = futs[fut]
                detail = fut.result()
                if detail:
                    hydrated[vid] = detail

    for (pkg_name, pkg_ver), ids in vuln_ids_by_pkg.items():
        pkg_vulns = []
        for vid in ids:
            detail = hydrated.get(vid) or {"id": vid, "summary": f"Security advisory {vid} reported by OSV."}
            sev, score = _severity_from_osv(detail)
            fixed = _extract_fixed_version(detail, pkg_name)
            refs = [r.get("url") for r in (detail.get("references") or []) if r.get("url")][:3]
            pkg_vulns.append({
                "id": vid,
                "aliases": detail.get("aliases") or [],
                "severity": sev,
                "cvss_score": score,
                "fixed_version": fixed,
                "summary": detail.get("summary") or detail.get("details", "")[:240] or f"OSV advisory {vid}",
                "references": refs or [f"https://osv.dev/vulnerability/{vid}"],
            })
        if pkg_vulns:
            results_by_pkg[(pkg_name, pkg_ver)] = pkg_vulns

    return results_by_pkg


# ---------------------------------------------------------------------------
# Stage 2B: PyPI & npm Registry Metadata + Transitive Resolution
# ---------------------------------------------------------------------------

def _norm_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _fetch_pypi_package_json(pkg_name: str, version: str = "") -> dict[str, Any] | None:
    clean_ver = _clean_version(version)
    if clean_ver:
        data = _http_json(
            PYPI_VER_URL.format(pkg=urllib.parse.quote(pkg_name), ver=urllib.parse.quote(clean_ver)),
            timeout=4.0,
        )
        if data and "info" in data:
            return data
    return _http_json(PYPI_URL.format(pkg=urllib.parse.quote(pkg_name)), timeout=4.0)


def _parse_requires_dist(requires_dist: list[str] | None) -> list[tuple[str, str]]:
    """Extracts (name, pinned_version_or_unspecified) from PEP 508 requires_dist."""
    deps: list[tuple[str, str]] = []
    for raw in requires_dist or []:
        req_part, *marker = raw.split(";", 1)
        if marker and re.search(r"\bextra\s*==", marker[0]):
            continue
        name_m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", req_part)
        if not name_m:
            continue
        ver_m = re.search(r"==\s*([A-Za-z0-9._-]+)", req_part)
        deps.append((name_m.group(1), ver_m.group(1) if ver_m else "unspecified"))
    return deps


def resolve_pypi_tree(tree: dict[str, Any], max_depth: int = 2, max_nodes: int = 60) -> dict[str, Any]:
    """Resolves unpinned PyPI versions and expands transitive dependencies via PyPI requires_dist."""
    if OFFLINE_MODE:
        return tree

    nodes_by_key: dict[str, dict[str, Any]] = {}
    frontier: list[str] = []
    for raw in tree.get("nodes") or []:
        node = dict(raw)
        key = _norm_pypi_name(node["name"])
        if key not in nodes_by_key:
            nodes_by_key[key] = node
            frontier.append(key)

    edge_keys: list[tuple[str, str]] = []
    seen_edge_keys: set[tuple[str, str]] = set()

    for depth in range(max_depth + 1):
        if not frontier:
            break
        fetched: dict[str, dict[str, Any] | None] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = {
                pool.submit(
                    _fetch_pypi_package_json,
                    nodes_by_key[k]["name"],
                    nodes_by_key[k].get("version", ""),
                ): k
                for k in frontier
            }
            for fut in concurrent.futures.as_completed(futs):
                fetched[futs[fut]] = fut.result()

        next_frontier: list[str] = []
        for parent_key in frontier:
            parent = nodes_by_key[parent_key]
            data = fetched.get(parent_key)
            if not data or "info" not in data:
                continue
            info = data["info"]
            if _clean_version(parent.get("version")) == "" and info.get("version"):
                parent["version"] = info["version"]
                parent["id"] = f"{parent['name']}@{parent['version']}"

            if depth == max_depth:
                continue

            for child_name, child_ver in _parse_requires_dist(info.get("requires_dist")):
                child_key = _norm_pypi_name(child_name)
                if child_key == parent_key:
                    continue
                if child_key not in nodes_by_key:
                    if len(nodes_by_key) >= max_nodes:
                        continue
                    nodes_by_key[child_key] = {
                        "id": f"{child_name}@{child_ver}",
                        "name": child_name,
                        "version": child_ver,
                        "direct": False,
                        "dev": False,
                    }
                    next_frontier.append(child_key)
                if (parent_key, child_key) not in seen_edge_keys:
                    seen_edge_keys.add((parent_key, child_key))
                    edge_keys.append((parent_key, child_key))

        frontier = next_frontier

    edges = [
        {"source": nodes_by_key[src]["id"], "target": nodes_by_key[tgt]["id"]}
        for src, tgt in edge_keys
        if src in nodes_by_key and tgt in nodes_by_key
    ]
    return {"nodes": list(nodes_by_key.values()), "edges": edges}


def fetch_registry_metadata(ecosystem: str, pkg_name: str) -> dict[str, Any]:
    """Fetches package author, latest version, and release metadata."""
    eco = _normalize_ecosystem(ecosystem)
    if eco == "PyPI":
        data = _http_json(PYPI_URL.format(pkg=urllib.parse.quote(pkg_name)), timeout=4.0)
        if not data or "info" not in data:
            return {"registry": "PyPI", "available": False}
        info = data["info"]
        latest = info.get("version") or ""
        releases = data.get("releases") or {}
        latest_files = releases.get(latest) or []
        published = latest_files[0].get("upload_time_iso_8601") if latest_files else None
        return {
            "registry": "PyPI",
            "available": True,
            "latest_version": latest,
            "author": info.get("author") or info.get("maintainer") or "Unknown",
            "license": info.get("license") or "Unspecified",
            "published_at": published,
            "homepage": info.get("home_page") or info.get("project_url") or f"https://pypi.org/project/{pkg_name}/",
        }

    data = _http_json(NPM_URL.format(pkg=urllib.parse.quote(pkg_name, safe="@/")), timeout=4.0)
    if not data or "dist-tags" not in data:
        return {"registry": "npm", "available": False}
    latest = (data.get("dist-tags") or {}).get("latest") or ""
    author_raw = data.get("author")
    if isinstance(author_raw, dict):
        author = author_raw.get("name") or "Unknown"
    elif isinstance(author_raw, str):
        author = author_raw
    else:
        maintainers = data.get("maintainers") or []
        author = maintainers[0].get("name", "Unknown") if maintainers and isinstance(maintainers[0], dict) else "Unknown"
    time_map = data.get("time") or {}
    return {
        "registry": "npm",
        "available": True,
        "latest_version": latest,
        "author": author,
        "license": data.get("license") or "Unspecified",
        "published_at": time_map.get(latest) or time_map.get("modified"),
        "created_at": time_map.get("created"),
        "homepage": f"https://www.npmjs.com/package/{pkg_name}",
    }


# ---------------------------------------------------------------------------
# Stage 2C: Typosquatting Heuristic
# ---------------------------------------------------------------------------

_POPULAR_CACHE: dict[str, list[str]] = {}


def _get_popular_packages(eco: str) -> list[str]:
    if eco in _POPULAR_CACHE:
        return _POPULAR_CACHE[eco]

    merged: list[str] = list(POPULAR_PACKAGES.get(eco, []))
    seen = set(merged)
    if not OFFLINE_MODE:
        extra: list[str] = []
        if eco == "PyPI":
            data = _http_json(TOP_PYPI_URL, timeout=4.0)
            extra = [
                row["project"].strip().lower()
                for row in ((data or {}).get("rows") or [])[:1500]
                if isinstance(row, dict) and row.get("project")
            ]
        elif eco == "npm":
            data = _http_json(TOP_NPM_URL, timeout=4.0)
            extra = [
                obj["package"]["name"].strip().lower()
                for obj in ((data or {}).get("objects") or [])
                if isinstance(obj, dict) and (obj.get("package") or {}).get("name")
            ]
        for name in extra:
            if name not in seen:
                seen.add(name)
                merged.append(name)

    _POPULAR_CACHE[eco] = merged
    return merged


def detect_typosquat(ecosystem: str, pkg_name: str) -> dict[str, Any] | None:
    """Checks if pkg_name suspiciously resembles a popular package."""
    eco = _normalize_ecosystem(ecosystem)
    candidate = pkg_name.strip().lower()
    if not candidate or len(candidate) < 3:
        return None

    popular_list = _get_popular_packages(eco)
    if candidate in set(popular_list):
        return None

    stripped_cand = re.sub(r"[-_.]", "", candidate)
    for target in popular_list:
        stripped_target = re.sub(r"[-_.]", "", target)
        if stripped_cand == stripped_target and candidate != target:
            return {
                "suspected_target": target,
                "edit_distance": _levenshtein(candidate, target),
                "reason": (
                    f"Package '{pkg_name}' matches popular {eco} package '{target}' "
                    "with separator characters removed (classic typosquat pattern)."
                ),
            }
        if len(target) < 6 or len(candidate) < 6:
            continue
        max_dist = 1 if len(target) < 10 else 2
        if abs(len(candidate) - len(target)) > max_dist:
            continue
        dist = _levenshtein(candidate, target)
        if 0 < dist <= max_dist:
            return {
                "suspected_target": target,
                "edit_distance": dist,
                "reason": (
                    f"Package '{pkg_name}' is only {dist} edit(s) away from popular "
                    f"{eco} package '{target}'."
                ),
            }
    return None


# ---------------------------------------------------------------------------
# Public API 1: analyze_packages (picked up automatically by POST /api/scan)
# ---------------------------------------------------------------------------

def analyze_packages(ecosystem: str, nodes: list[Any]) -> list[dict[str, Any]]:
    """Runs OSV lookup, registry metadata check, and typosquat detection.

    Matches backend/main.py Finding model:
      id, package, version, type, severity, reachable, summary
    Plus enriched metadata (fixed_version, registry, references, evidence)
    persisted in SQLite packages.findings_json for /api/investigate.
    """
    eco = _normalize_ecosystem(ecosystem)
    norm_nodes = [_normalize_node(n) for n in (nodes or [])]
    norm_nodes = [n for n in norm_nodes if n["name"]]

    if not norm_nodes:
        return []

    osv_map = query_osv_batch(eco, norm_nodes)

    registry_map: dict[str, dict[str, Any]] = {}
    unique_names = list({n["name"] for n in norm_nodes})[:60]
    if not OFFLINE_MODE and unique_names:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = {pool.submit(fetch_registry_metadata, eco, name): name for name in unique_names}
            for fut in concurrent.futures.as_completed(futs):
                registry_map[futs[fut]] = fut.result()

    findings: list[dict[str, Any]] = []

    for node in norm_nodes:
        pkg = node["name"]
        ver = node["version"]
        reg = registry_map.get(pkg, {"registry": eco, "available": False})
        if node["dev"]:
            exposure_status = "dev_only"
        elif node["direct"]:
            exposure_status = "direct_prod"
        else:
            exposure_status = "transitive_prod"
        # Reachable in production unless dev-only; runtime call-graph is not yet analyzed.
        is_reachable = not node["dev"]

        # A. Typosquatting check
        typo = detect_typosquat(eco, pkg)
        if typo:
            findings.append({
                "id": f"TYPOSQUAT-{pkg}",
                "package": pkg,
                "version": ver or "unspecified",
                "type": "typosquat",
                "severity": "critical",
                "reachable": True,
                "exposure_status": exposure_status,
                "summary": typo["reason"],
                "fixed_version": None,
                "references": [reg.get("homepage")] if reg.get("homepage") else [],
                "registry": reg,
                "evidence": {
                    "signal": "typosquat_similarity",
                    "suspected_target": typo["suspected_target"],
                    "edit_distance": typo["edit_distance"],
                    "ecosystem": eco,
                    "direct_dependency": node["direct"],
                    "dev_only": node["dev"],
                },
            })

        # B. OSV Vulnerability findings
        vulns = osv_map.get((pkg, ver), [])
        for v in vulns:
            findings.append({
                "id": v["id"],
                "package": pkg,
                "version": ver or "unspecified",
                "type": "cve",
                "severity": str(v["severity"]).lower(),
                "reachable": is_reachable,
                "exposure_status": exposure_status,
                "summary": v["summary"],
                "fixed_version": v.get("fixed_version"),
                "references": v.get("references", []),
                "registry": reg,
                "evidence": {
                    "signal": "osv_advisory",
                    "aliases": v.get("aliases", []),
                    "cvss_score": v.get("cvss_score"),
                    "fixed_version": v.get("fixed_version"),
                    "vulnerable_function": v.get("vulnerable_function"),
                    "attack_vector": v.get("attack_vector"),
                    "ecosystem": eco,
                    "direct_dependency": node["direct"],
                    "dev_only": node["dev"],
                },
            })

        # C. Outdated major version check
        latest = reg.get("latest_version")
        if not vulns and not typo and ver and latest:
            cur_t = _version_tuple(ver)
            lat_t = _version_tuple(latest)
            if lat_t[0] > cur_t[0]:
                findings.append({
                    "id": f"OUTDATED-{pkg}",
                    "package": pkg,
                    "version": ver,
                    "type": "outdated",
                    "severity": "low",
                    "reachable": is_reachable,
                    "exposure_status": exposure_status,
                    "summary": (
                        f"{pkg} is pinned at {ver}, which is behind the latest major "
                        f"release {latest}. Review changelog before upgrading to avoid breaking API changes."
                    ),
                    "fixed_version": latest,
                    "references": [reg.get("homepage")] if reg.get("homepage") else [],
                    "registry": reg,
                    "evidence": {
                        "signal": "major_version_lag",
                        "pinned_version": ver,
                        "latest_version": latest,
                        "ecosystem": eco,
                    },
                })

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 4), f["package"]))
    return findings


# ---------------------------------------------------------------------------
# Stage 3: Grounded Tri-Mode Investigation (Explain, Challenge, Verify)
# ---------------------------------------------------------------------------

def _call_gemini_json(prompt: str) -> dict[str, Any] | None:
    if OFFLINE_MODE or not GEMINI_API_KEY:
        return None
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{GEMINI_MODEL}:generateContent?key={urllib.parse.quote(GEMINI_API_KEY)}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
        },
    }
    resp = _http_json(url, payload=payload, timeout=12.0)
    if not resp:
        return None
    try:
        text = resp["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text)
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        return None


def _build_prompt(finding: dict[str, Any], mode: str, context: dict[str, Any] | None) -> str:
    evidence_blob = json.dumps(
        {"finding": finding, "codebase_context": context or {}},
        indent=2,
        default=str,
    )
    if mode == "explain":
        return (
            "You are TraceGuard's EXPLAIN engine. Use ONLY the verified JSON evidence below. "
            "Do NOT invent CVEs, functions, or version numbers not present in the evidence.\n"
            "Return valid JSON with exact keys:\n"
            '- "verdict": 2-3 clear sentences explaining why this package was flagged in plain developer terms\n'
            '- "evidence": list of 3-5 crisp, self-contained bullet strings citing attack vector, vulnerable component, version threshold, and recommended action\n\n'
            f"VERIFIED EVIDENCE:\n{evidence_blob}"
        )

    if mode == "challenge":
        return (
            "You are TraceGuard's CHALLENGE engine (technical devil's advocate). "
            "Use ONLY the verified JSON evidence below to test the developer's judgment with a realistic "
            "devil's-advocate scenario and a 4-option multiple-choice question (checking false-positive vs "
            "true-positive, runtime reachability, or blind-upgrade risk).\n"
            "Return valid JSON with exact keys:\n"
            '- "verdict": 1-2 sentence devil\'s advocate summary of the real exploitability trap\n'
            '- "evidence": list of 2-4 crisp bullet strings citing verified facts and checks to run\n'
            '- "challenge": object with exact keys:\n'
            '  - "passage": 2-3 sentence scenario presenting a realistic developer assumption or edge case about this finding\n'
            '  - "question": 1 clear question asking what the developer should conclude or do next\n'
            '  - "options": list of exactly 4 distinct answer choices (1 correct, 3 plausible misconceptions)\n'
            '  - "correct_index": integer 0, 1, 2, or 3 indicating the single best answer\n'
            '  - "explanation": 1-2 sentence explanation of why the correct option is right\n\n'
            f"VERIFIED EVIDENCE:\n{evidence_blob}"
        )

    return (
        "You are TraceGuard's VERIFY engine. Use ONLY the verified JSON evidence below to generate "
        "targeted comprehension checkpoints so the developer confirms real exposure before modifying code.\n"
        "Return valid JSON with exact keys:\n"
        '- "verdict": 1-2 sentence verification summary distinguishing confirmed facts from open uncertainties\n'
        '- "evidence": list of 3-4 crisp bullet strings containing 2 developer checkpoint questions and 1-2 verified evidence facts\n\n'
        f"VERIFIED EVIDENCE:\n{evidence_blob}"
    )


def _deterministic_fallback(finding: dict[str, Any], mode: str) -> dict[str, Any]:
    pkg = finding.get("package", "unknown")
    ver = finding.get("version", "unspecified")
    ftype = str(finding.get("type", "cve")).lower()
    ev = finding.get("evidence") or {}
    fixed = finding.get("fixed_version") or ev.get("fixed_version")
    reachable = finding.get("reachable", True)
    exposure = finding.get("exposure_status") or ("dev_only" if not reachable else "direct_prod")

    if mode == "explain":
        if ftype == "typosquat":
            target = ev.get("suspected_target", "a popular package")
            return {
                "verdict": (
                    f"'{pkg}' was flagged as a likely typosquat impersonating '{target}'. "
                    "Attackers publish near-identical package names to harvest environment tokens or run malicious install scripts."
                ),
                "evidence": [
                    f"Attack vector: Supply-chain typosquatting ({ev.get('edit_distance', 1)} edit away from '{target}').",
                    "Vulnerable component: Package installation lifecycle (postinstall / setup.py).",
                    f"Recommended action: Verify whether '{target}' was intended and audit git history before removing '{pkg}'.",
                ],
            }
        return {
            "verdict": finding.get("summary") or f"{pkg}@{ver} matched security advisory {finding.get('id')}.",
            "evidence": [
                f"Advisory ID: {finding.get('id')} ({finding.get('severity', 'HIGH')} severity).",
                f"Attack vector: {ev.get('attack_vector') or ftype}.",
                f"Vulnerable component: {ev.get('vulnerable_function') or 'Inspect call sites importing this package'}.",
                f"Version threshold: Pinned at {ver}; fixed in {fixed}." if fixed else f"Pinned at {ver}; no fixed version listed yet.",
                (
                    f"Recommended action: Confirm reachability first, then test upgrading {pkg} to {fixed} in staging."
                    if fixed
                    else f"Recommended action: Audit how {pkg} is used and monitor upstream for a patch."
                ),
            ],
        }

    if mode == "challenge":
        if ftype == "typosquat":
            target = ev.get("suspected_target", "a popular package")
            return {
                "verdict": (
                    f"High-confidence typosquat alert for '{pkg}', but rule out an intentional internal fork "
                    f"or legitimately published utility before triggering a production incident."
                ),
                "evidence": [
                    "Reachability: Typosquats can execute during npm/pip install even if never imported in app code.",
                    f"Alternative explanation: '{pkg}' could be a private/internal package colliding with '{target}'.",
                    f"Check to run: `git log -S {pkg}` to see who added it and inspect its author/postinstall script.",
                    f"Blast-radius note: Swapping '{pkg}' to '{target}' without checking imports may break scripts expecting a wrapper.",
                ],
                "challenge": {
                    "passage": (
                        f"A teammate suggests ignoring the alert on '{pkg}' because a quick search shows "
                        f"it is never imported inside your application source code (unlike '{target}')."
                    ),
                    "question": f"Why is 'never imported in app code' a dangerous assumption for '{pkg}'?",
                    "options": [
                        "Install lifecycle hooks (postinstall / setup.py) can run malicious code during package installation alone.",
                        "Typosquatted packages automatically rewrite other installed packages during runtime imports.",
                        "Because it is marked direct, Node/Python loads it at startup even without an import statement.",
                        "It is actually safe to ignore as long as the version matches the popular package.",
                    ],
                    "correct_index": 0,
                    "explanation": (
                        f"Typosquats frequently execute payloads in install scripts when npm/pip installs '{pkg}', "
                        f"even if application code never imports it. Verify provenance via git history and registry metadata before removing or swapping to '{target}'."
                    ),
                },
            }
        vfunc = ev.get("vulnerable_function") or "the flagged API"
        is_dev = exposure == "dev_only"
        return {
            "verdict": (
                f"Although {finding.get('id')} is rated {finding.get('severity')}, "
                + (
                    f"{pkg} is dev-only in your dependency tree and should not execute in production."
                    if is_dev
                    else f"exploitability requires untrusted input reaching {vfunc}."
                )
            ),
            "evidence": [
                (
                    "Reachability: Low immediate risk — package is marked dev-only in your dependency tree."
                    if is_dev
                    else f"Reachability: {exposure.replace('_', ' ')} dependency — verify whether your code actually calls {vfunc}."
                ),
                "Alternative explanation: The vulnerable function may exist in the package without ever being imported by your codebase.",
                f"Check to run: Search your repo for imports of '{pkg}' and calls to {vfunc}.",
                (
                    f"Blast-radius warning: Blindly bumping {pkg} from {ver} to {fixed} can introduce breaking API changes."
                    if fixed
                    else "Blast-radius warning: Avoid blind version bumps until compatibility is verified."
                ),
            ],
            "challenge": {
                "passage": (
                    f"Your scanner flagged {pkg}@{ver} ({finding.get('id')}, {str(finding.get('severity', 'high')).upper()}). "
                    + (
                        f"In your lockfile, {pkg} sits strictly under a dev-only dependency path."
                        if is_dev
                        else f"The advisory specifically cites {vfunc}, and you have not yet checked whether your app calls it with untrusted input."
                    )
                ),
                "question": (
                    f"Before pushing an emergency upgrade for {pkg}@{ver}, what is the strongest engineering check?"
                ),
                "options": [
                    (
                        "Confirm whether dev-only build/CI scripts expose untrusted input to it before treating it as a prod incident."
                        if is_dev
                        else f"Audit call sites for {vfunc} and check if untrusted input reaches it before upgrading{f' to {fixed}' if fixed else ''}."
                    ),
                    f"Immediately force-upgrade {pkg} in production without running tests because high-severity CVEs always execute at boot.",
                    "Dismiss the alert permanently because lockfile hashes prevent any CVE from being exploited.",
                    f"Delete {pkg} from the manifest right away; transitive dependencies are never needed at runtime.",
                ],
                "correct_index": 0,
                "explanation": (
                    f"Severity alone does not prove runtime exploitability. Confirming {'prod vs CI exposure' if is_dev else f'call-site reachability to {vfunc}'} prevents wasted emergency churn and breaking blind upgrades."
                ),
            },
        }

    return {
        "verdict": (
            f"Before modifying {pkg}@{ver}, confirm runtime reachability and input exposure to turn "
            f"{finding.get('id')} into a verified audit decision."
        ),
        "evidence": [
            f"Checkpoint 1: Have you confirmed whether '{pkg}' executes in production (not just dev/test scripts)?",
            f"Checkpoint 2: Does untrusted user input reach {ev.get('vulnerable_function') or 'the flagged functionality'} in '{pkg}'?",
            f"Verified fact: Manifest pins {pkg}@{ver} with advisory {finding.get('id')} ({finding.get('severity')}).",
            "Open uncertainty: Runtime call-graph reachability inside your application source files.",
        ],
    }


def _coerce_evidence_list(raw_evidence: Any) -> list[str]:
    if isinstance(raw_evidence, list):
        return [str(item).strip() for item in raw_evidence if str(item).strip()]
    if isinstance(raw_evidence, str) and raw_evidence.strip():
        return [raw_evidence.strip()]
    return []


def _coerce_challenge(raw: Any, fallback: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return fallback
    passage = str(raw.get("passage") or "").strip()
    question = str(raw.get("question") or "").strip()
    explanation = str(raw.get("explanation") or "").strip()
    raw_opts = raw.get("options")
    options = [str(o).strip() for o in raw_opts] if isinstance(raw_opts, list) else []
    options = [o for o in options if o]
    try:
        idx = int(raw.get("correct_index"))
    except (TypeError, ValueError):
        idx = -1
    if passage and question and explanation and len(options) == 4 and 0 <= idx < 4:
        return {
            "passage": passage,
            "question": question,
            "options": options,
            "correct_index": idx,
            "explanation": explanation,
        }
    return fallback


def investigate_finding(
    finding: dict[str, Any],
    mode: str = "explain",
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Runs Explain, Challenge, or Verify on a single finding.

    Always returns `verdict: str` and `evidence: list[str]` to match
    backend/main.py's InvestigateResponse Pydantic schema.
    """
    norm_mode = (mode or "explain").strip().lower()
    if norm_mode not in ("explain", "challenge", "verify"):
        raise ValueError(f"Unsupported investigation mode: {mode!r}. Use 'explain', 'challenge', or 'verify'.")

    prompt = _build_prompt(finding, norm_mode, context)
    llm_result = _call_gemini_json(prompt)
    fb = _deterministic_fallback(finding, norm_mode)

    if llm_result and isinstance(llm_result, dict) and llm_result.get("verdict"):
        verdict = str(llm_result["verdict"]).strip()
        evidence = _coerce_evidence_list(llm_result.get("evidence")) or fb["evidence"]
        challenge = _coerce_challenge(llm_result.get("challenge"), fb.get("challenge")) if norm_mode == "challenge" else None
        source = "llm"
    else:
        verdict = fb["verdict"]
        evidence = fb["evidence"]
        challenge = fb.get("challenge") if norm_mode == "challenge" else None
        source = "fallback"

    return {
        "mode": norm_mode,
        "finding_id": finding.get("id"),
        "package": finding.get("package"),
        "version": finding.get("version"),
        "verdict": verdict,
        "evidence": evidence,
        "challenge": challenge,
        "source": source,
    }


def investigate_package_in_session(
    session: dict[str, Any],
    package: str,
    mode: str = "explain",
) -> dict[str, Any]:
    """Drop-in helper for POST /api/investigate in backend/main.py.

    Takes the dict returned by db.get_session(body.session_id) and returns an
    exact InvestigateResponse dict: {session_id, package, mode, verdict, evidence}.
    """
    norm_mode = (mode or "explain").strip().lower()
    if norm_mode not in ("explain", "challenge", "verify"):
        raise ValueError(f"Unsupported mode '{mode}'. Expected 'explain', 'challenge', or 'verify'.")

    pkg_lower = package.strip().lower()
    matching_findings = [
        f for f in (session.get("findings") or [])
        if str(f.get("package", "")).strip().lower() == pkg_lower
    ]

    # Locate node & incoming edges from dependency tree for richer context
    tree = session.get("tree") or {}
    node_meta = next(
        (n for n in tree.get("nodes", []) if str(n.get("name", "")).strip().lower() == pkg_lower),
        None,
    )
    parents = [
        e["source"]
        for e in tree.get("edges", [])
        if node_meta and e.get("target") == node_meta.get("id")
    ]

    if not matching_findings:
        ver = node_meta["version"] if node_meta else "unspecified"
        return {
            "session_id": session["session_id"],
            "package": package,
            "mode": norm_mode,
            "verdict": f"No active vulnerabilities or typosquat alerts were found for {package}@{ver} in this scan.",
            "evidence": [
                f"Package status: Clean in OSV and typosquat checks for {session.get('ecosystem', 'unknown')}.",
                f"Dependency type: {'Direct' if (node_meta or {}).get('direct') else 'Transitive'} dependency.",
            ],
        }

    # Investigate the highest-severity finding for this package
    primary = matching_findings[0]
    context = {
        "ecosystem": session.get("ecosystem"),
        "direct_dependency": (node_meta or {}).get("direct"),
        "imported_by": parents,
        "total_findings_for_package": len(matching_findings),
    }
    result = investigate_finding(primary, mode=norm_mode, context=context)

    evidence = list(result["evidence"])
    if parents:
        evidence.insert(0, f"Dependency path: Pulled in transitively by {', '.join(parents)}.")

    return {
        "session_id": session["session_id"],
        "package": primary.get("package", package),
        "mode": norm_mode,
        "verdict": result["verdict"],
        "evidence": evidence,
        "challenge": result.get("challenge"),
    }


def explain_finding(finding: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
    return investigate_finding(finding, mode="explain", context=context)


def challenge_finding(finding: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
    return investigate_finding(finding, mode="challenge", context=context)