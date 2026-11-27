# TraceGuard Backend Flow (Aayush's Lane)

## Request Flow
1. `POST /api/scan`
   - `parsers.parse_manifest(filename, bytes)` extracts `{ ecosystem, tree: { nodes, edges } }` (`400` on invalid/unsupported file).
   - `intelligence.analyze_packages(ecosystem, nodes)` enriches with OSV CVEs, PyPI/npm metadata, and typosquat checks (with `OFFLINE_MODE=true` fallback).
   - `db.save_session(...)` persists `sessions` + `packages` rows in SQLite (`backend/traceguard.db`).

2. `GET /api/sessions/{session_id}`
   - `db.get_session(session_id)` loads the saved session + findings from SQLite (`404` if missing).

3. `POST /api/investigate`
   - Loads session (`404` if missing), calls `intelligence.investigate_package_in_session(session, package, mode)` (`explain`, `challenge`, or `verify`).
   - `db.save_investigation(...)` persists `{ verdict, evidence }` to SQLite `investigations`.

4. `GET /api/report/{session_id}`
   - Loads session + `db.get_investigations(session_id)` from SQLite and returns the JSON Audit Dossier (`summary`, `findings`, `recommendations`).
