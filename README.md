# TraceGuard

Dependency security investigator that parses `requirements.txt` or `package-lock.json`, enriches packages with OSV + PyPI/npm + typosquat signals, runs grounded Explain/Challenge/Verify investigations, and outputs an Audit Dossier.

## Structure
- `backend/` — FastAPI + SQLite + Intelligence Engine (`parsers.py`, `db.py`, `intelligence.py`, `main.py`)
- `frontend/` — React + Vite + Tailwind + React Flow UI
- `demo_manifests/` — Sample manifests (`unreachable-lodash`, `typosquat-crossenv`, `outdated-python`)

## Run Backend
```bash
cd backend
pip install -r requirements.txt
GEMINI_API_KEY="your-key" uvicorn main:app --reload
# Offline fallback (no network/API key required):
OFFLINE_MODE=true uvicorn main:app --reload
```
API docs: `http://127.0.0.1:8000/docs`

## Frozen API Contract

### 1. `POST /api/scan`
- **Request:** `multipart/form-data` with `file` (`requirements.txt` or `package-lock.json`)
- **Response (`200`):** Same `SessionResponse` shape as `GET /api/sessions/{id}` (includes `session_id`, `filename`, `ecosystem`, `tree`, `findings`).

### 2. `GET /api/sessions/{id}`
- **Response (`200`):**
  ```json
  {
    "session_id": "string",
    "filename": "string",
    "ecosystem": "npm | pypi",
    "tree": {
      "nodes": [{ "id": "string", "name": "string", "version": "string", "direct": true }],
      "edges": [{ "source": "string", "target": "string" }]
    },
    "findings": [
      {
        "id": "string",
        "package": "string",
        "version": "string",
        "type": "cve | typosquat | outdated",
        "severity": "critical | high | medium | low",
        "reachable": true,
        "summary": "string"
      }
    ]
  }
  ```

### 3. `POST /api/investigate`
- **Request:**
  ```json
  { "session_id": "string", "package": "string", "mode": "explain | challenge | verify" }
  ```
- **Response (`200`):**
  ```json
  {
    "session_id": "string",
    "package": "string",
    "mode": "string",
    "verdict": "string",
    "evidence": ["string"]
  }
  ```

### 4. `GET /api/report/{id}`
- **Response (`200`):**
  ```json
  {
    "session_id": "string",
    "generated_at": "ISO-8601 string",
    "summary": "string",
    "findings": [],
    "recommendations": ["string"]
  }
  ```
