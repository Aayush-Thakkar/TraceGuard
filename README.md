# TraceGuard

## Structure
- `backend/` — FastAPI + SQLite API
- `frontend/` — React + Vite + Tailwind + React Flow UI
- `demo_manifests/` — Sample manifests for demo scenarios

## Frozen API Contract

### 1. `POST /api/scan`
- **Request:** `multipart/form-data` with `file` (e.g. `package-lock.json` or `requirements.txt`)
- **Response (`200`):**
  ```json
  { "session_id": "string" }
  ```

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
  { "session_id": "string", "package": "string", "mode": "string" }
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

