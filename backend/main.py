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

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from db import (
    get_investigations as db_get_investigations,
    get_session as db_get_session,
    init_db,
    save_investigation,
    save_session,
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


class SessionResponse(BaseModel):
    session_id: str
    filename: str
    ecosystem: str
    tree: DependencyTree
    findings: list[Finding]


class InvestigateRequest(BaseModel):
    session_id: str
    package: str
    mode: Literal["explain", "challenge", "verify"]


class InvestigateResponse(BaseModel):
    session_id: str
    package: str
    mode: str
    verdict: str
    evidence: list[str]


class ReportResponse(BaseModel):
    session_id: str
    generated_at: str
    summary: str
    findings: list[Finding]
    recommendations: list[str]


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
    tree = parsed["tree"]
    findings = await asyncio.to_thread(_run_intelligence, ecosystem, tree["nodes"])

    save_session(session_id, filename, ecosystem, tree, findings)
    return {
        "session_id": session_id,
        "filename": filename,
        "ecosystem": ecosystem,
        "tree": tree,
        "findings": findings,
    }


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

@app.get("/api/report/{session_id}", response_model=ReportResponse)
async def get_report(session_id: str):
    session = db_get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    findings = session["findings"]
    investigations = db_get_investigations(session_id)
    pkg_count = len(session["tree"].get("nodes", []))
    summary = (
        f"Scanned {session['filename']} ({session['ecosystem']}): "
        f"{pkg_count} packages, {len(findings)} findings, "
        f"{len(investigations)} investigations recorded."
    )
    recommendations = [
        f"Review {f['package']}@{f['version']} ({f['severity']}): {f['summary']}"
        for f in findings
    ] or ["No security findings detected."]

    return {
        "session_id": session_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "findings": findings,
        "recommendations": recommendations,
    }
