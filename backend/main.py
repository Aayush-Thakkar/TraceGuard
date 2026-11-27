from fastapi import FastAPI, HTTPException, UploadFile, File
from pydantic import BaseModel

app = FastAPI(title="TraceGuard API")


class ScanResponse(BaseModel):
    session_id: str


class TreeNode(BaseModel):
    id: str
    name: str
    version: str
    direct: bool = False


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
    summary: str


class SessionResponse(BaseModel):
    session_id: str
    filename: str
    ecosystem: str
    tree: DependencyTree
    findings: list[Finding]


class InvestigateRequest(BaseModel):
    session_id: str
    package: str
    mode: str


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


@app.post("/api/scan", response_model=ScanResponse)
async def scan_manifest(file: UploadFile = File(...)):
    # shortcut: stubbed contract endpoint until SQLite + scanner lane is wired
    raise HTTPException(status_code=501, detail="Not implemented")


@app.get("/api/sessions/{session_id}", response_model=SessionResponse)
async def get_session(session_id: str):
    # shortcut: stubbed contract endpoint until SQLite + scanner lane is wired
    raise HTTPException(status_code=501, detail="Not implemented")


@app.post("/api/investigate", response_model=InvestigateResponse)
async def investigate_package(body: InvestigateRequest):
    # shortcut: stubbed contract endpoint until agent/investigation lane is wired
    raise HTTPException(status_code=501, detail="Not implemented")


@app.get("/api/report/{session_id}", response_model=ReportResponse)
async def get_report(session_id: str):
    # shortcut: stubbed contract endpoint until dossier generator lane is wired
    raise HTTPException(status_code=501, detail="Not implemented")
