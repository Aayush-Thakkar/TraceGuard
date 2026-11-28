import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any, Literal
import uuid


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

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from db import (
    get_investigations as db_get_investigations,
    get_session as db_get_session,
    get_verifications as db_get_verifications,
    init_db,
    list_sessions as db_list_sessions,
    save_investigation,
    save_session,
    save_verification,
)
from parsers import parse_manifest


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="TraceGuard API", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class TreeNode(BaseModel):
    id: str
    name: str
    version: str
    direct: bool = False
    dev: bool = False


class TreeEdge(BaseModel):
    source: str
    target: str


class DependencyTree(BaseModel):
    nodes: list[TreeNode]
    edges: list[TreeEdge]


class Finding(BaseModel):
    id: str
    package: str
    version: str
    type: str
    severity: str
    reachable: bool
    exposure_status: str | None = None
    summary: str
    fixed_version: str | None = None
    references: list[str] = Field(default_factory=list)
    registry: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)


class VerifyResponse(BaseModel):
    session_id: str
    package: str
    status: str
    notes: str
    updated_at: str


class SessionResponse(BaseModel):
    session_id: str
    filename: str
    ecosystem: str
    tree: DependencyTree
    findings: list[Finding]
    verifications: list[VerifyResponse] = Field(default_factory=list)


class InvestigateRequest(BaseModel):
    session_id: str
    package: str
    mode: Literal["explain", "challenge", "verify"]


class ChallengeQuestion(BaseModel):
    passage: str
    question: str
    options: list[str]
    correct_index: int
    explanation: str


class InvestigateResponse(BaseModel):
    session_id: str
    package: str
    mode: str
    verdict: str
    evidence: list[str]
    challenge: ChallengeQuestion | None = None


class SessionSummary(BaseModel):
    session_id: str
    filename: str
    ecosystem: str
    created_at: str


class InvestigationRecord(BaseModel):
    package: str
    mode: str
    verdict: str
    evidence: list[str]
    created_at: str


class VerifyRequest(BaseModel):
    session_id: str
    package: str
    status: Literal[
        "confirmed_reachable",
        "not_reachable",
        "mitigated",
        "false_positive",
        "needs_upgrade",
    ]
    notes: str = ""


class ReportResponse(BaseModel):
    session_id: str
    generated_at: str
    summary: str
    findings: list[Finding]
    investigations: list[InvestigationRecord] = Field(default_factory=list)
    verifications: list[VerifyResponse] = Field(default_factory=list)
    recommendations: list[str]


def _resolve_tree(ecosystem: str, tree: dict) -> dict:
    if ecosystem != "pypi":
        return tree
    try:
        from intelligence import resolve_pypi_tree  # type: ignore
    except ImportError:
        return tree
    return resolve_pypi_tree(tree)


def _run_intelligence(ecosystem: str, nodes: list[dict]) -> list[dict]:
    # shortcut: returns empty findings until Payash's intelligence module (osv_client/registry_client) is added
    try:
        from intelligence import analyze_packages  # type: ignore
    except ImportError:
        return []
    return analyze_packages(ecosystem, nodes)


MAX_UPLOAD_BYTES = 5 * 1024 * 1024


@app.post("/api/scan", response_model=SessionResponse)
async def scan_manifest(file: UploadFile = File(...)):
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 5 MB limit")
    filename = file.filename or "unknown"
    try:
        parsed = parse_manifest(filename, content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    session_id = uuid.uuid4().hex[:12]
    ecosystem = parsed["ecosystem"]
    tree = await asyncio.to_thread(_resolve_tree, ecosystem, parsed["tree"])
    findings = await asyncio.to_thread(_run_intelligence, ecosystem, tree["nodes"])

    save_session(session_id, filename, ecosystem, tree, findings)
    return {
        "session_id": session_id,
        "filename": filename,
        "ecosystem": ecosystem,
        "tree": tree,
        "findings": findings,
    }


@app.get("/api/sessions", response_model=list[SessionSummary])
async def list_sessions():
    return db_list_sessions()


@app.get("/api/sessions/{session_id}", response_model=SessionResponse)
async def get_session(session_id: str):
    session = db_get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


@app.post("/api/investigate", response_model=InvestigateResponse)
async def investigate_package(body: InvestigateRequest):
    session = db_get_session(body.session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    from intelligence import investigate_package_in_session
    try:
        result = await asyncio.to_thread(investigate_package_in_session, session, body.package, body.mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    save_investigation(
        result["session_id"],
        result["package"],
        result["mode"],
        result["verdict"],
        result["evidence"],
    )
    return result


@app.post("/api/verify", response_model=VerifyResponse)
async def verify_package(body: VerifyRequest):
    session = db_get_session(body.session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    updated_at = save_verification(body.session_id, body.package, body.status, body.notes)
    return {
        "session_id": body.session_id,
        "package": body.package,
        "status": body.status,
        "notes": body.notes,
        "updated_at": updated_at,
    }


def _format_report_markdown(report: dict[str, Any], filename: str, ecosystem: str) -> str:
    """Render an audit-ready Markdown decision dossier from a report payload."""
    lines = [
        f"# TraceGuard Audit Dossier — `{filename}` ({ecosystem})",
        "",
        f"- **Session ID:** `{report['session_id']}`",
        f"- **Generated At:** {report['generated_at']}",
        f"- **Summary:** {report['summary']}",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No security findings detected.")
    else:
        for f in report["findings"]:
            exposure = f.get("exposure_status") or ("reachable" if f.get("reachable") else "dev_only")
            fixed = f.get("fixed_version") or "N/A"
            lines.extend([
                f"### {f['package']}@{f['version']} — `{f['id']}` ({f['severity'].upper()})",
                f"- **Type:** {f['type']} | **Exposure:** {exposure} | **Fixed Version:** {fixed}",
                f"- **Summary:** {f['summary']}",
                "",
            ])

    lines.extend(["## Investigations (Explain / Challenge / Verify)", ""])
    if not report["investigations"]:
        lines.append("No investigations recorded.")
    else:
        for inv in report["investigations"]:
            lines.extend([
                f"### {inv['package']} — `{inv['mode'].upper()}`",
                f"**Verdict:** {inv['verdict']}",
                "",
            ])
            for item in inv["evidence"]:
                lines.append(f"- {item}")
            lines.append("")

    lines.extend(["## Developer Verification Sign-Offs", ""])
    if not report["verifications"]:
        lines.append("No developer verification sign-offs recorded.")
    else:
        for v in report["verifications"]:
            note_suffix = f" — {v['notes']}" if v.get("notes") else ""
            lines.append(f"- **{v['package']}**: `{v['status']}`{note_suffix} ({v['updated_at']})")
        lines.append("")

    lines.extend(["## Recommendations", ""])
    for rec in report["recommendations"]:
        lines.append(f"- {rec}")
    lines.append("")
    return "\n".join(lines)


@app.get("/api/report/{session_id}", response_model=ReportResponse)
async def get_report(
    session_id: str,
    format: Literal["json", "markdown"] = Query("json"),
):
    session = db_get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    findings = session["findings"]
    investigations = db_get_investigations(session_id)
    verifications = db_get_verifications(session_id)
    pkg_count = len(session["tree"].get("nodes", []))
    summary = (
        f"Scanned {session['filename']} ({session['ecosystem']}): "
        f"{pkg_count} packages, {len(findings)} findings, "
        f"{len(investigations)} investigations recorded, "
        f"{len(verifications)} verifications signed off."
    )
    recommendations = [
        f"Review {f['package']}@{f['version']} ({f['severity']}): {f['summary']}"
        for f in findings
    ] or ["No security findings detected."]

    report = {
        "session_id": session_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "findings": findings,
        "investigations": investigations,
        "verifications": verifications,
        "recommendations": recommendations,
    }
    if format == "markdown":
        md = _format_report_markdown(report, session["filename"], session["ecosystem"])
        return PlainTextResponse(
            md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="traceguard-report-{session_id}.md"'},
        )
    return report


@app.get("/api/evaluate")
async def evaluate_metrics(session_id: str | None = Query(None)):
    from evaluator import evaluate_benchmark, evaluate_session

    if session_id:
        session = db_get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        return await asyncio.to_thread(evaluate_session, session, db_get_verifications(session_id))
    return await asyncio.to_thread(evaluate_benchmark)
