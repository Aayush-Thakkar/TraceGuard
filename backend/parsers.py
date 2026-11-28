import json
import re

_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:(===|==|~=|!=|>=|<=|>|<)\s*([^\s;#]+))?"
)


def parse_requirements_txt(text: str) -> dict:
    """Parse requirements.txt into nodes and edges (flat direct deps)."""
    nodes: list[dict] = []
    seen: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ_LINE_RE.match(line)
        if not match:
            raise ValueError(f"Unparseable requirement line: {raw_line.strip()}")

        name = match.group(1)
        version = match.group(3) or "unspecified"
        node_id = f"{name}@{version}"
        if node_id in seen:
            continue
        seen.add(node_id)
        nodes.append({"id": node_id, "name": name, "version": version, "direct": True, "dev": False})

    if not nodes:
        raise ValueError("No dependencies found in requirements.txt")
    return {"ecosystem": "pypi", "tree": {"nodes": nodes, "edges": []}}


def _pkg_name_from_lock_path(path: str) -> str:
    # e.g. "node_modules/a/node_modules/@scope/b" -> "@scope/b"
    parts = path.split("node_modules/")
    return parts[-1]


def parse_package_lock_json(text: str) -> dict:
    """Parse npm package-lock.json (v2/v3 packages map or v1 dependencies tree)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in package-lock.json: {exc.msg}") from exc

    if not isinstance(data, dict):
        raise ValueError("package-lock.json root must be a JSON object")

    if isinstance(data.get("packages"), dict):
        return _parse_lock_v2_v3(data["packages"])
    if isinstance(data.get("dependencies"), dict):
        return _parse_lock_v1(data["dependencies"])
    raise ValueError("Unsupported package-lock.json format: missing 'packages' or 'dependencies'")


def _resolve_lock_dep(src_path: str, dep_name: str, id_by_path: dict[str, str]) -> str | None:
    cur = src_path
    while cur:
        cand = f"{cur}/node_modules/{dep_name}"
        if cand in id_by_path:
            return id_by_path[cand]
        idx = cur.rfind("/node_modules/")
        if idx != -1:
            cur = cur[:idx]
        elif cur.startswith("node_modules/"):
            cur = ""
        else:
            break
    return id_by_path.get(f"node_modules/{dep_name}")


def _parse_lock_v2_v3(packages: dict) -> dict:
    root = packages.get("", {})
    direct_names = set(root.get("dependencies", {}).keys()) | set(root.get("devDependencies", {}).keys())

    nodes_by_id: dict[str, dict] = {}
    id_by_path: dict[str, str] = {}
    deps_map: list[tuple[str, str, dict]] = []

    for pkg_path, meta in packages.items():
        if pkg_path == "" or not isinstance(meta, dict):
            continue
        name = meta.get("name") or _pkg_name_from_lock_path(pkg_path)
        version = meta.get("version") or "unspecified"
        node_id = f"{name}@{version}"
        is_direct = name in direct_names and pkg_path.count("node_modules/") == 1
        is_dev = bool(meta.get("dev", False))

        if node_id not in nodes_by_id:
            nodes_by_id[node_id] = {
                "id": node_id,
                "name": name,
                "version": version,
                "direct": is_direct,
                "dev": is_dev,
            }
        else:
            nodes_by_id[node_id]["direct"] = nodes_by_id[node_id]["direct"] or is_direct
            nodes_by_id[node_id]["dev"] = nodes_by_id[node_id]["dev"] and is_dev
        id_by_path[pkg_path] = node_id

        if isinstance(meta.get("dependencies"), dict):
            deps_map.append((pkg_path, node_id, meta["dependencies"]))

    edges: list[dict] = []
    seen_edges: set[tuple[str, str]] = set()
    for src_path, src_id, dep_dict in deps_map:
        for dep_name in dep_dict:
            tgt_id = _resolve_lock_dep(src_path, dep_name, id_by_path)
            if tgt_id and (src_id, tgt_id) not in seen_edges:
                seen_edges.add((src_id, tgt_id))
                edges.append({"source": src_id, "target": tgt_id})

    if not nodes_by_id:
        raise ValueError("No packages found in package-lock.json")
    return {"ecosystem": "npm", "tree": {"nodes": list(nodes_by_id.values()), "edges": edges}}


def _parse_lock_v1(dependencies: dict) -> dict:
    nodes_by_id: dict[str, dict] = {}
    edges: list[dict] = []
    seen_edges: set[tuple[str, str]] = set()

    def walk(deps: dict, parent_id: str | None) -> None:
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version") or "unspecified"
            node_id = f"{name}@{version}"
            is_dev = bool(meta.get("dev", False))
            if node_id not in nodes_by_id:
                nodes_by_id[node_id] = {
                    "id": node_id,
                    "name": name,
                    "version": version,
                    "direct": parent_id is None,
                    "dev": is_dev,
                }
            else:
                nodes_by_id[node_id]["direct"] = nodes_by_id[node_id]["direct"] or (parent_id is None)
                nodes_by_id[node_id]["dev"] = nodes_by_id[node_id]["dev"] and is_dev
            if parent_id and (parent_id, node_id) not in seen_edges:
                seen_edges.add((parent_id, node_id))
                edges.append({"source": parent_id, "target": node_id})
            if isinstance(meta.get("dependencies"), dict):
                walk(meta["dependencies"], node_id)

    walk(dependencies, None)
    if not nodes_by_id:
        raise ValueError("No dependencies found in package-lock.json")
    return {"ecosystem": "npm", "tree": {"nodes": list(nodes_by_id.values()), "edges": edges}}


def parse_manifest(filename: str, content: bytes) -> dict:
    """Decode and parse an uploaded requirements.txt or package-lock.json."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Uploaded file must be UTF-8 text") from exc

    lower = (filename or "").lower()
    if lower.endswith("requirements.txt") or lower.endswith(".txt"):
        return parse_requirements_txt(text)
    if lower.endswith("package-lock.json") or lower.endswith(".json"):
        return parse_package_lock_json(text)
    raise ValueError("Unsupported file type. Upload requirements.txt or package-lock.json")

