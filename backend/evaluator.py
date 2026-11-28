"""TraceGuard Metric Evaluator (backend/evaluator.py).

Evaluates detection quality (precision, recall, F1, false-positive rate, and exact
false-positive / false-negative items) against a ground-truth benchmark and compares
TraceGuard against a naive SCA competitor baseline (e.g. standard npm-audit /
pip-audit behavior that ignores dev-only reachability and lacks typosquat detection).

Also supports evaluating a live scan session using recorded developer verifications.

Run from CLI:
    python backend/evaluator.py
    python backend/evaluator.py --json
"""

from __future__ import annotations

import argparse
import json
from typing import Any

import intelligence


# Ground-truth labeled benchmark cases.
# Each entry defines a package node and whether an alert SHOULD be actionable:
# - expected_types: {"cve", "typosquat"} expected if truly risky; empty if safe/benign
# - expected_actionable: True when the package poses real prod/install risk
#   (False for benign lookalikes and dev-only transitive CVEs that shouldn't page prod).
DEFAULT_BENCHMARK: list[dict[str, Any]] = [
    {
        "id": "npm-typosquat-crossenv",
        "ecosystem": "npm",
        "node": {"name": "crossenv", "version": "1.0.1", "direct": True, "dev": False},
        "expected_types": {"typosquat"},
        "expected_actionable": True,
        "notes": "Classic separator-stripped typosquat targeting cross-env.",
    },
    {
        "id": "pypi-typosquat-gunicorrn",
        "ecosystem": "pypi",
        "node": {"name": "gunicorrn", "version": "21.2.0", "direct": True, "dev": False},
        "expected_types": {"typosquat"},
        "expected_actionable": True,
        "notes": "1-edit typosquat targeting gunicorn.",
    },
    {
        "id": "pypi-prod-cve-requests",
        "ecosystem": "pypi",
        "node": {"name": "requests", "version": "2.25.0", "direct": True, "dev": False},
        "expected_types": {"cve"},
        "expected_actionable": True,
        "notes": "Direct prod CVE-2023-32681.",
    },
    {
        "id": "pypi-prod-cve-pyyaml",
        "ecosystem": "pypi",
        "node": {"name": "pyyaml", "version": "5.3.1", "direct": True, "dev": False},
        "expected_types": {"cve"},
        "expected_actionable": True,
        "notes": "Critical prod RCE CVE-2020-14343.",
    },
    {
        "id": "npm-prod-cve-minimist",
        "ecosystem": "npm",
        "node": {"name": "minimist", "version": "1.2.5", "direct": False, "dev": False},
        "expected_types": {"cve"},
        "expected_actionable": True,
        "notes": "Transitive prod prototype pollution CVE-2021-44906.",
    },
    {
        "id": "npm-dev-only-cve-lodash",
        "ecosystem": "npm",
        "node": {"name": "lodash", "version": "4.17.15", "direct": False, "dev": True},
        "expected_types": set(),
        "expected_actionable": False,
        "notes": "Dev-only transitive CVE (e.g. via mocha); naive SCA flags as actionable prod noise.",
    },
    {
        "id": "npm-benign-lookalike-debut",
        "ecosystem": "npm",
        "node": {"name": "debut", "version": "1.0.0", "direct": True, "dev": False},
        "expected_types": set(),
        "expected_actionable": False,
        "notes": "Legitimate package 1 edit from 'debug' — must not trigger typosquat FP.",
    },
    {
        "id": "npm-benign-lookalike-reacts",
        "ecosystem": "npm",
        "node": {"name": "reacts", "version": "1.0.0", "direct": True, "dev": False},
        "expected_types": set(),
        "expected_actionable": False,
        "notes": "Legitimate plural lookalike of 'react' — must not trigger typosquat FP.",
    },
    {
        "id": "npm-benign-lookalike-uuids",
        "ecosystem": "npm",
        "node": {"name": "uuids", "version": "1.0.0", "direct": True, "dev": False},
        "expected_types": set(),
        "expected_actionable": False,
        "notes": "Legitimate short-target lookalike of 'uuid' — must not trigger typosquat FP.",
    },
    {
        "id": "npm-clean-express",
        "ecosystem": "npm",
        "node": {"name": "express", "version": "4.21.1", "direct": True, "dev": False},
        "expected_types": set(),
        "expected_actionable": False,
        "notes": "Up-to-date clean package.",
    },
]


def _compute_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, float | int]:
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
    }


def _naive_sca_predict(ecosystem: str, node: dict[str, Any]) -> list[dict[str, Any]]:
    """Baseline competitor model (standard CVE-only SCA like npm audit / pip-audit):
    flags OSV CVEs blindly (even when dev_only) and does not run typosquat heuristics.
    """
    eco = intelligence._normalize_ecosystem(ecosystem)
    norm = intelligence._normalize_node(node)
    osv_map = intelligence.query_osv_batch(eco, [norm])
    return [
        {"type": "cve", "reachable": True, "id": v["id"]}
        for v in osv_map.get((norm["name"], norm["version"]), [])
    ]


def evaluate_benchmark(cases: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Run TraceGuard vs. naive SCA baseline on labeled ground-truth cases."""
    suite = cases if cases is not None else DEFAULT_BENCHMARK
    tg_counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    base_counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []
    per_case: list[dict[str, Any]] = []

    typo_total = sum(1 for c in suite if "typosquat" in c["expected_types"])
    tg_typo_caught = 0
    base_typo_caught = 0

    for case in suite:
        eco = case["ecosystem"]
        node = case["node"]
        expected = bool(case["expected_actionable"])

        # Exclude low-severity 'outdated' nudges when scoring security alert precision.
        tg_findings = [
            f for f in intelligence.analyze_packages(eco, [node])
            if f["type"] in ("cve", "typosquat")
        ]
        tg_actionable = [f for f in tg_findings if f.get("reachable", True)]
        tg_pred = bool(tg_actionable)

        base_findings = _naive_sca_predict(eco, node)
        base_pred = bool(base_findings)

        if "typosquat" in case["expected_types"]:
            if any(f["type"] == "typosquat" for f in tg_actionable):
                tg_typo_caught += 1
            if any(f["type"] == "typosquat" for f in base_findings):
                base_typo_caught += 1

        for counts, pred in ((tg_counts, tg_pred), (base_counts, base_pred)):
            if expected and pred:
                counts["tp"] += 1
            elif not expected and pred:
                counts["fp"] += 1
            elif expected and not pred:
                counts["fn"] += 1
            else:
                counts["tn"] += 1

        if not expected and tg_pred:
            false_positives.append({
                "case_id": case["id"],
                "package": node["name"],
                "reason": tg_actionable[0].get("summary"),
            })
        if expected and not tg_pred:
            false_negatives.append({
                "case_id": case["id"],
                "package": node["name"],
                "expected_types": sorted(case["expected_types"]),
            })

        per_case.append({
            "case_id": case["id"],
            "package": node["name"],
            "expected_actionable": expected,
            "traceguard_actionable": tg_pred,
            "baseline_actionable": base_pred,
            "traceguard_findings": [f["id"] for f in tg_findings],
        })

    tg_metrics = _compute_metrics(**tg_counts)
    base_metrics = _compute_metrics(**base_counts)
    tg_metrics["typosquat_recall"] = round(tg_typo_caught / typo_total, 4) if typo_total else 1.0
    base_metrics["typosquat_recall"] = round(base_typo_caught / typo_total, 4) if typo_total else 1.0

    return {
        "total_cases": len(suite),
        "traceguard": tg_metrics,
        "baseline_competitor": base_metrics,
        "comparison": {
            "f1_gain": round(tg_metrics["f1"] - base_metrics["f1"], 4),
            "precision_gain": round(tg_metrics["precision"] - base_metrics["precision"], 4),
            "fpr_reduction": round(base_metrics["false_positive_rate"] - tg_metrics["false_positive_rate"], 4),
            "typosquat_recall_gain": round(tg_metrics["typosquat_recall"] - base_metrics["typosquat_recall"], 4),
        },
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "per_case": per_case,
    }


def evaluate_session(
    session: dict[str, Any],
    verifications: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate a live scan session + developer verification sign-offs against baseline."""
    findings = [f for f in (session.get("findings") or []) if f.get("type") in ("cve", "typosquat")]
    ver_by_pkg = {str(v["package"]).lower(): v for v in (verifications or [])}

    reachable_alerts = [f for f in findings if f.get("reachable", True)]
    suppressed_dev_only = [f for f in findings if not f.get("reachable", True)]
    typosquats = [f for f in findings if f.get("type") == "typosquat"]

    # Naive baseline treats every CVE as actionable and misses typosquats.
    baseline_cve_alerts = [f for f in findings if f.get("type") == "cve"]

    verified_fps = [
        {"package": v["package"], "status": v["status"], "notes": v.get("notes", "")}
        for v in (verifications or [])
        if v.get("status") in ("false_positive", "not_reachable")
    ]
    verified_tps = [
        v["package"]
        for v in (verifications or [])
        if v.get("status") in ("confirmed_reachable", "needs_upgrade", "mitigated")
    ]

    total_verified = len(verified_fps) + len(verified_tps)
    observed_precision = round(len(verified_tps) / total_verified, 4) if total_verified else None

    return {
        "session_id": session.get("session_id"),
        "filename": session.get("filename"),
        "ecosystem": session.get("ecosystem"),
        "total_security_findings": len(findings),
        "traceguard_actionable_alerts": len(reachable_alerts),
        "suppressed_dev_only_noise": len(suppressed_dev_only),
        "typosquats_caught": len(typosquats),
        "baseline_competitor_alerts": len(baseline_cve_alerts),
        "baseline_missed_typosquats": len(typosquats),
        "noise_reduction_vs_baseline": len(suppressed_dev_only),
        "verified_false_positives": verified_fps,
        "verified_count": len(ver_by_pkg),
        "observed_verified_precision": observed_precision,
    }


def _format_cli_report(report: dict[str, Any]) -> str:
    tg = report["traceguard"]
    base = report["baseline_competitor"]
    cmp = report["comparison"]
    lines = [
        f"TraceGuard Metric Evaluator ({report['total_cases']} benchmark cases)",
        "=" * 60,
        f"{'Metric':<24} {'TraceGuard':>12} {'Naive SCA':>12} {'Delta':>10}",
        "-" * 60,
        f"{'Precision':<24} {tg['precision']:>12.2%} {base['precision']:>12.2%} {cmp['precision_gain']:>+10.2%}",
        f"{'Recall':<24} {tg['recall']:>12.2%} {base['recall']:>12.2%} {tg['recall'] - base['recall']:>+10.2%}",
        f"{'F1 Score':<24} {tg['f1']:>12.2%} {base['f1']:>12.2%} {cmp['f1_gain']:>+10.2%}",
        f"{'False Positive Rate':<24} {tg['false_positive_rate']:>12.2%} {base['false_positive_rate']:>12.2%} {-cmp['fpr_reduction']:>+10.2%}",
        f"{'Typosquat Recall':<24} {tg['typosquat_recall']:>12.2%} {base['typosquat_recall']:>12.2%} {cmp['typosquat_recall_gain']:>+10.2%}",
        "-" * 60,
        f"False Positives ({len(report['false_positives'])}): {[fp['package'] for fp in report['false_positives']]}",
        f"False Negatives ({len(report['false_negatives'])}): {[fn['package'] for fn in report['false_negatives']]}",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate TraceGuard false positives and benchmark vs naive SCA.")
    parser.add_argument("--json", action="store_true", help="Output full JSON report.")
    args = parser.parse_args()
    res = evaluate_benchmark()
    print(json.dumps(res, indent=2) if args.json else _format_cli_report(res))

