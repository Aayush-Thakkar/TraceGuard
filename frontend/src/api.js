const BASE = "/api";

export const IS_MOCK_MODE =
  String(import.meta.env.VITE_USE_MOCK || "").toLowerCase() === "true";

const MOCK_STORE_KEY = "traceguard_mock_sessions_v1";

function loadMockStore() {
  try {
    const raw = sessionStorage.getItem(MOCK_STORE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

function saveMockSession(session) {
  const store = loadMockStore();
  store[session.session_id] = session;
  try {
    sessionStorage.setItem(MOCK_STORE_KEY, JSON.stringify(store));
  } catch {
    // Ignore storage errors
  }
}

function parseMockManifest(filename, text) {
  const lower = (filename || "").toLowerCase();
  const nodes = [];
  const edges = [];

  if (lower.endsWith(".txt") || lower.includes("requirements")) {
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.split("#")[0].split(";")[0].trim();
      if (!line || line.startsWith("-")) continue;
      const m = line.match(/^([A-Za-z0-9._-]+)(?:[=<>~!]+([^\s]+))?/);
      if (m) {
        const name = m[1];
        const version = m[2] || "unspecified";
        nodes.push({ id: `${name}@${version}`, name, version, direct: true });
      }
    }
    if (nodes.length === 0) throw new Error("No dependencies found in requirements.txt");
    return { ecosystem: "pypi", tree: { nodes, edges } };
  }

  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("Invalid JSON in package-lock.json");
  }

  if (data && typeof data.packages === "object") {
    const root = data.packages[""] || {};
    const directNames = new Set([
      ...Object.keys(root.dependencies || {}),
      ...Object.keys(root.devDependencies || {}),
    ]);
    const idByName = new Map();
    const pendingDeps = [];

    for (const [pkgPath, meta] of Object.entries(data.packages)) {
      if (!pkgPath || !meta || typeof meta !== "object") continue;
      const parts = pkgPath.split("node_modules/");
      const name = meta.name || parts[parts.length - 1];
      const version = meta.version || "unspecified";
      const id = `${name}@${version}`;
      const direct = directNames.has(name) && parts.length === 2;
      if (!nodes.some((n) => n.id === id)) {
        nodes.push({ id, name, version, direct });
      }
      if (!idByName.has(name)) idByName.set(name, id);
      if (meta.dependencies) pendingDeps.push([id, meta.dependencies]);
    }

    for (const [src, depObj] of pendingDeps) {
      for (const depName of Object.keys(depObj)) {
        const tgt = idByName.get(depName);
        if (tgt && !edges.some((e) => e.source === src && e.target === tgt)) {
          edges.push({ source: src, target: tgt });
        }
      }
    }
    if (nodes.length === 0) throw new Error("No packages found in package-lock.json");
    return { ecosystem: "npm", tree: { nodes, edges } };
  }

  throw new Error("Unsupported manifest format");
}

function buildMockFindings(ecosystem, nodes) {
  const findings = [];
  for (const n of nodes) {
    const name = n.name.toLowerCase();
    if (name === "crossenv") {
      findings.push({
        id: "TYPOSQUAT-crossenv",
        package: n.name,
        version: n.version,
        type: "TYPOSQUAT",
        severity: "CRITICAL",
        reachable: true,
        summary:
          "Matches popular npm package 'cross-env' with separator removed (typosquat signal).",
      });
    } else if (name === "lodash" && n.version.startsWith("4.17.1")) {
      findings.push({
        id: "GHSA-35jh-r3h4-6jhm",
        package: n.name,
        version: n.version,
        type: "CVE",
        severity: "HIGH",
        reachable: Boolean(n.direct),
        summary:
          "Lodash < 4.17.21 allows command injection via _.template() variable option.",
      });
    } else if (name === "requests" && n.version.startsWith("2.25")) {
      findings.push({
        id: "GHSA-j8r2-6x86-q33q",
        package: n.name,
        version: n.version,
        type: "CVE",
        severity: "MEDIUM",
        reachable: true,
        summary:
          "Requests < 2.31.0 can leak Proxy-Authorization headers on cross-origin redirects.",
      });
    } else if (name === "urllib3" && n.version.startsWith("1.26.4")) {
      findings.push({
        id: "GHSA-v845-jxx5-vc9f",
        package: n.name,
        version: n.version,
        type: "CVE",
        severity: "LOW",
        reachable: true,
        summary:
          "urllib3 < 1.26.18 retains HTTP request body on POST-to-GET 303 redirects.",
      });
    } else if (name === "fastapi" && ecosystem === "pypi") {
      findings.push({
        id: "OUTDATED-fastapi",
        package: n.name,
        version: n.version,
        type: "OUTDATED",
        severity: "LOW",
        reachable: true,
        summary: "Pinned release trails newer upstream minor maintenance releases.",
      });
    }
  }
  return findings;
}

const DEFAULT_MOCK_SESSION = {
  session_id: "demo-session",
  filename: "package-lock.json",
  ecosystem: "npm",
  tree: {
    nodes: [
      { id: "express@4.21.1", name: "express", version: "4.21.1", direct: true },
      { id: "accepts@1.3.8", name: "accepts", version: "1.3.8", direct: false },
      { id: "mocha@10.2.0", name: "mocha", version: "10.2.0", direct: true },
      { id: "lodash@4.17.15", name: "lodash", version: "4.17.15", direct: false },
      { id: "crossenv@1.0.1", name: "crossenv", version: "1.0.1", direct: true },
    ],
    edges: [
      { source: "express@4.21.1", target: "accepts@1.3.8" },
      { source: "mocha@10.2.0", target: "lodash@4.17.15" },
    ],
  },
  findings: [
    {
      id: "TYPOSQUAT-crossenv",
      package: "crossenv",
      version: "1.0.1",
      type: "TYPOSQUAT",
      severity: "CRITICAL",
      reachable: true,
      summary: "Impersonates 'cross-env' with separator stripped; executes install lifecycle risk.",
    },
    {
      id: "GHSA-35jh-r3h4-6jhm",
      package: "lodash",
      version: "4.17.15",
      type: "CVE",
      severity: "HIGH",
      reachable: false,
      summary: "Command injection in _.template(); pulled in only via devDependency mocha.",
    },
    {
      id: "OUTDATED-accepts",
      package: "accepts",
      version: "1.3.8",
      type: "OUTDATED",
      severity: "LOW",
      reachable: true,
      summary: "Pinned minor version lags latest upstream maintenance release.",
    },
  ],
};

async function jsonOrThrow(res) {
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

export async function scanManifest(file) {
  if (IS_MOCK_MODE) {
    const text = await file.text();
    const parsed = parseMockManifest(file.name || "manifest", text);
    const session = {
      session_id: `mock-${Math.random().toString(36).slice(2, 10)}`,
      filename: file.name || "manifest",
      ecosystem: parsed.ecosystem,
      tree: parsed.tree,
      findings: buildMockFindings(parsed.ecosystem, parsed.tree.nodes),
    };
    saveMockSession(session);
    return session;
  }

  const form = new FormData();
  form.append("file", file);
  return jsonOrThrow(await fetch(`${BASE}/scan`, { method: "POST", body: form }));
}

export async function getSession(sessionId) {
  if (IS_MOCK_MODE) {
    const store = loadMockStore();
    if (store[sessionId]) return store[sessionId];
    if (sessionId === DEFAULT_MOCK_SESSION.session_id) return DEFAULT_MOCK_SESSION;
    throw new Error(`404 Session '${sessionId}' not found`);
  }
  return jsonOrThrow(await fetch(`${BASE}/sessions/${encodeURIComponent(sessionId)}`));
}

export async function investigatePackage({ session_id, package: pkg, mode }) {
  if (IS_MOCK_MODE) {
    const session = await getSession(session_id);
    const finding = (session.findings || []).find(
      (f) => f.package.toLowerCase() === String(pkg).toLowerCase()
    );
    if (!finding) {
      return {
        session_id,
        package: pkg,
        mode,
        verdict: `No vulnerabilities or typosquat signals were flagged for ${pkg} in this scan.`,
        evidence: [
          `Package ${pkg} passed OSV advisory and typosquat similarity checks.`,
          `No remediations required for current manifest pin.`,
        ],
      };
    }

    if (mode === "challenge") {
      const isTypo = String(finding.type || "").toLowerCase() === "typosquat";
      return {
        session_id,
        package: pkg,
        mode,
        verdict: finding.reachable
          ? `${pkg} is directly referenced; verify whether untrusted input reaches the flagged behavior before upgrading.`
          : `${pkg} is non-reachable in production (transitive dev dependency); immediate runtime exploitability is low.`,
        evidence: [
          `Reachability check: ${finding.reachable ? "Direct manifest entry" : "Transitive / dev-only path"}.`,
          `Inspect imports of '${pkg}' across application source before applying breaking upgrades.`,
          `Validate lockfile provenance via git history to rule out unintended additions.`,
        ],
        challenge: isTypo
          ? {
              passage: `A teammate suggests ignoring '${pkg}' because no application file imports it directly.`,
              question: `Why is 'never imported' unsafe to assume for a suspected typosquat like '${pkg}'?`,
              options: [
                "Package install hooks (postinstall / setup.py) can execute arbitrary code during installation.",
                "Typosquats only execute when production traffic reaches an HTTP route.",
                "Lockfiles automatically block typosquatted install scripts.",
                "Transitive dependencies cannot run install hooks.",
              ],
              correct_index: 0,
              explanation: "Install lifecycle scripts run during npm/pip install even if app code never imports the package.",
            }
          : {
              passage: `${pkg}@${finding.version} triggered ${finding.id} (${finding.severity}). It is currently marked ${finding.reachable ? "reachable in production" : "dev-only / non-reachable"}.`,
              question: `What is the best next verification step before pushing an emergency upgrade of ${pkg}?`,
              options: [
                finding.reachable
                  ? `Trace whether untrusted input reaches the vulnerable API in '${pkg}' before testing an upgrade.`
                  : `Confirm '${pkg}' is excluded from production builds and not exposed via CI scripts.`,
                "Always force-upgrade immediately without tests because every CVE executes on startup.",
                "Ignore the alert permanently because pinned lockfiles prevent exploitation.",
                `Remove '${pkg}' blindly from the manifest without checking dependents.`,
              ],
              correct_index: 0,
              explanation: "Confirming real call-site reachability avoids both unverified exposure and breaking blind upgrades.",
            },
      };
    }

    if (mode === "verify") {
      return {
        session_id,
        package: pkg,
        mode,
        verdict: `Before modifying ${pkg}@${finding.version}, confirm runtime reachability and input exposure to turn ${finding.id} into a verified audit decision.`,
        evidence: [
          `Checkpoint 1: Have you confirmed whether '${pkg}' executes in production (not just dev/test scripts)?`,
          `Checkpoint 2: Does untrusted user input reach the flagged functionality in '${pkg}'?`,
          `Verified fact: Manifest pins ${pkg}@${finding.version} (${finding.severity}).`,
        ],
      };
    }

    return {
      session_id,
      package: pkg,
      mode,
      verdict: finding.summary,
      evidence: [
        `Finding classification: ${finding.type} (${finding.severity}).`,
        `Manifest version: ${finding.version}.`,
        `Reachability status: ${finding.reachable ? "Reachable" : "Not reachable"}.`,
      ],
    };
  }

  return jsonOrThrow(
    await fetch(`${BASE}/investigate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id, package: pkg, mode }),
    })
  );
}

export async function listSessions() {
  if (IS_MOCK_MODE) return [];
  return jsonOrThrow(await fetch(`${BASE}/sessions`));
}

export async function verifyPackage({ session_id, package: pkg, status, notes = "" }) {
  if (IS_MOCK_MODE) {
    const record = {
      session_id,
      package: pkg,
      status,
      notes,
      updated_at: new Date().toISOString(),
    };
    const store = loadMockStore();
    const sess = store[session_id];
    if (sess) {
      const existing = (sess.verifications || []).filter(
        (v) => v.package.toLowerCase() !== String(pkg).toLowerCase()
      );
      sess.verifications = [...existing, record];
      saveMockSession(sess);
    }
    return record;
  }
  return jsonOrThrow(
    await fetch(`${BASE}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id, package: pkg, status, notes }),
    })
  );
}

export async function getReport(sessionId) {
  if (IS_MOCK_MODE) {
    const session = await getSession(sessionId);
    const findings = session.findings || [];
    const verifications = session.verifications || [];
    return {
      session_id: sessionId,
      generated_at: new Date().toISOString(),
      summary: `Scanned ${session.filename} (${session.ecosystem}): ${
        session.tree?.nodes?.length || 0
      } packages, ${findings.length} findings, ${verifications.length} verifications signed off.`,
      findings,
      investigations: [],
      verifications,
      recommendations:
        findings.length > 0
          ? findings.map(
              (f) => `Review ${f.package}@${f.version} (${f.severity}): ${f.summary}`
            )
          : ["No security findings detected."],
    };
  }
  return jsonOrThrow(await fetch(`${BASE}/report/${encodeURIComponent(sessionId)}`));
}
