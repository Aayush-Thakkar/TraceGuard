const BASE = "/api";

async function jsonOrThrow(res) {
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

export async function scanManifest(file) {
  const form = new FormData();
  form.append("file", file);
  return jsonOrThrow(await fetch(`${BASE}/scan`, { method: "POST", body: form }));
}

export async function getSession(sessionId) {
  return jsonOrThrow(await fetch(`${BASE}/sessions/${encodeURIComponent(sessionId)}`));
}

export async function investigatePackage({ session_id, package: pkg, mode }) {
  return jsonOrThrow(
    await fetch(`${BASE}/investigate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id, package: pkg, mode }),
    })
  );
}

export async function getReport(sessionId) {
  return jsonOrThrow(await fetch(`${BASE}/report/${encodeURIComponent(sessionId)}`));
}

