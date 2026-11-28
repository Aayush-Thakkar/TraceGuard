/**
 * Topology classification, verification helpers, severity bucketing, lineage tracing,
 * and deterministic DAG layout for TraceGuard dependency graphs.
 */

export const ROOT_NODE_ID = "__manifest_root__";

export const STATUS_META = {
  vulnerable: {
    key: "vulnerable",
    label: "Vulnerable",
    color: "#EF4444",
    priority: 4,
  },
  typosquat: {
    key: "typosquat",
    label: "Typosquat",
    color: "#F59E0B",
    priority: 3,
  },
  verified: {
    key: "verified",
    label: "Verified",
    color: "#22C55E",
    priority: 2,
  },
  normal: {
    key: "normal",
    label: "Outdated",
    color: "#38BDF8",
    priority: 1,
  },
};

export const SEVERITY_GROUPS = [
  { key: "critical", label: "Critical", color: "#EF4444" },
  { key: "high", label: "High", color: "#F59E0B" },
  { key: "medium", label: "Medium", color: "#EAB308" },
  { key: "warning", label: "Low / Info", color: "#38BDF8" },
];

export const VERIFICATION_LABELS = {
  not_reachable: "Not reachable",
  mitigated: "Mitigated",
  false_positive: "False positive",
  confirmed_reachable: "Confirmed reachable",
  needs_upgrade: "Needs upgrade",
};

export function isSafeVerificationStatus(status) {
  return status === "not_reachable" || status === "mitigated" || status === "false_positive";
}

export function getPackageVerification(verifications = {}, pkgName = "") {
  if (!pkgName || !verifications) return null;
  const exact = verifications[pkgName];
  if (exact) return exact;
  const lower = String(pkgName).toLowerCase();
  return verifications[lower] || null;
}

export function getVerificationDecision(entry) {
  if (!entry) return null;
  if (typeof entry === "string") return entry;
  return entry.decision || (isSafeVerificationStatus(entry.status) ? "verified_safe" : entry.status);
}

export function getVerificationLabel(entry) {
  if (!entry) return null;
  const raw = typeof entry === "string" ? entry : entry.status;
  return VERIFICATION_LABELS[raw] || (raw === "verified_safe" ? "Verified safe" : raw);
}

export function normalizeType(rawType) {
  return String(rawType || "").trim().toUpperCase();
}

export function normalizeSeverity(rawSeverity) {
  return String(rawSeverity || "LOW").trim().toUpperCase();
}

export function getTypeLabel(rawType) {
  const t = normalizeType(rawType);
  if (t === "TYPOSQUAT") return "Typosquat";
  if (t === "OUTDATED") return "Outdated";
  return "CVE";
}

export function getSeverityBucket(finding) {
  const sev = normalizeSeverity(finding?.severity);
  const type = normalizeType(finding?.type);
  if (sev === "CRITICAL") return "critical";
  if (sev === "HIGH") return "high";
  if (sev === "MEDIUM") return "medium";
  if (type === "OUTDATED" || sev === "LOW" || sev === "WARNING") return "warning";
  return "warning";
}

/**
 * Classifies a package node into:
 * - vulnerable (#EF4444)
 * - typosquat (#F59E0B)
 * - verified (#22C55E) when explicitly verified safe or unflagged
 * - normal (#38BDF8) for outdated/other non-critical findings
 */
export function classifyPackageStatus(findings = [], verificationEntry = null) {
  const decision = getVerificationDecision(verificationEntry);
  if (decision === "verified_safe") {
    return STATUS_META.verified;
  }

  let hasCve = false;
  let hasTyposquat = false;

  for (const f of findings) {
    const t = normalizeType(f.type);
    if (t === "TYPOSQUAT") hasTyposquat = true;
    else if (t === "CVE") hasCve = true;
  }

  if (hasCve) return STATUS_META.vulnerable;
  if (hasTyposquat) return STATUS_META.typosquat;
  if (decision === "confirmed_reachable" || decision === "needs_upgrade") {
    return STATUS_META.vulnerable;
  }
  if (findings.length === 0) return STATUS_META.verified;
  return STATUS_META.normal;
}

export function getHighestSeverity(findings = []) {
  const rank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  let best = null;
  let bestRank = 0;
  for (const f of findings) {
    const sev = normalizeSeverity(f.severity);
    if ((rank[sev] || 0) > bestRank) {
      bestRank = rank[sev] || 0;
      best = sev;
    }
  }
  return best;
}

export function groupFindingsByPackage(findings = []) {
  const map = new Map();
  for (const f of findings) {
    const key = String(f.package || "").toLowerCase();
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(f);
  }
  return map;
}

export function computeLineage(selectedId, nodes, edges) {
  const highlightedNodes = new Set();
  const highlightedEdges = new Set();

  if (!selectedId) {
    return { highlightedNodes, highlightedEdges };
  }

  highlightedNodes.add(selectedId);

  const parentsMap = new Map();
  const childrenMap = new Map();

  for (const e of edges) {
    if (!parentsMap.has(e.target)) parentsMap.set(e.target, []);
    parentsMap.get(e.target).push(e);

    if (!childrenMap.has(e.source)) childrenMap.set(e.source, []);
    childrenMap.get(e.source).push(e);
  }

  const upQueue = [selectedId];
  const seenUp = new Set([selectedId]);
  while (upQueue.length > 0) {
    const curr = upQueue.shift();
    for (const edge of parentsMap.get(curr) || []) {
      highlightedEdges.add(`${edge.source}__${edge.target}`);
      if (!seenUp.has(edge.source)) {
        seenUp.add(edge.source);
        highlightedNodes.add(edge.source);
        upQueue.push(edge.source);
      }
    }
  }

  const downQueue = [selectedId];
  const seenDown = new Set([selectedId]);
  while (downQueue.length > 0) {
    const curr = downQueue.shift();
    for (const edge of childrenMap.get(curr) || []) {
      highlightedEdges.add(`${edge.source}__${edge.target}`);
      if (!seenDown.has(edge.target)) {
        seenDown.add(edge.target);
        highlightedNodes.add(edge.target);
        downQueue.push(edge.target);
      }
    }
  }

  return { highlightedNodes, highlightedEdges };
}

export function getDependencyPath(targetId, nodes, edges) {
  if (!targetId || targetId === ROOT_NODE_ID) return [];
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const parentsMap = new Map();
  for (const e of edges) {
    if (!parentsMap.has(e.target)) parentsMap.set(e.target, []);
    parentsMap.get(e.target).push(e.source);
  }

  const queue = [[targetId]];
  const visited = new Set([targetId]);
  while (queue.length > 0) {
    const path = queue.shift();
    const head = path[0];
    const headNode = nodeById.get(head);
    if (headNode?.direct) {
      return path.map((id) => nodeById.get(id)?.name || id);
    }
    const parents = parentsMap.get(head) || [];
    if (parents.length === 0) {
      return path.map((id) => nodeById.get(id)?.name || id);
    }
    for (const p of parents) {
      if (!visited.has(p)) {
        visited.add(p);
        queue.push([p, ...path]);
      }
    }
  }
  return [nodeById.get(targetId)?.name || targetId];
}

export function buildTopologyGraph({
  session,
  selectedNodeId,
  verifications = {},
  riskOnly = false,
}) {
  const treeNodes = session?.tree?.nodes || [];
  const treeEdges = session?.tree?.edges || [];
  const findingsByPkg = groupFindingsByPackage(session?.findings || []);

  const childrenMap = new Map();
  const incomingCount = new Map();
  for (const n of treeNodes) {
    childrenMap.set(n.id, []);
    incomingCount.set(n.id, 0);
  }
  for (const e of treeEdges) {
    if (childrenMap.has(e.source) && incomingCount.has(e.target)) {
      childrenMap.get(e.source).push(e.target);
      incomingCount.set(e.target, (incomingCount.get(e.target) || 0) + 1);
    }
  }

  let activeNodeIds = new Set(treeNodes.map((n) => n.id));
  if (riskOnly) {
    const riskIds = new Set();
    for (const n of treeNodes) {
      const fList = findingsByPkg.get(String(n.name).toLowerCase()) || [];
      if (fList.length > 0) riskIds.add(n.id);
    }
    if (riskIds.size > 0) {
      const kept = new Set();
      for (const rid of riskIds) {
        const { highlightedNodes } = computeLineage(rid, treeNodes, treeEdges);
        for (const id of highlightedNodes) kept.add(id);
      }
      if (selectedNodeId && selectedNodeId !== ROOT_NODE_ID) {
        kept.add(selectedNodeId);
      }
      activeNodeIds = kept;
    }
  }

  const visibleNodes = treeNodes.filter((n) => activeNodeIds.has(n.id));
  const visibleEdges = treeEdges.filter(
    (e) => activeNodeIds.has(e.source) && activeNodeIds.has(e.target)
  );

  const entryNodes = visibleNodes.filter(
    (n) => n.direct || (incomingCount.get(n.id) || 0) === 0
  );

  const depthMap = new Map();
  const queue = [];
  for (const n of entryNodes) {
    depthMap.set(n.id, 1);
    queue.push(n.id);
  }
  while (queue.length > 0) {
    const curr = queue.shift();
    const currDepth = depthMap.get(curr) || 1;
    for (const childId of childrenMap.get(curr) || []) {
      if (!activeNodeIds.has(childId)) continue;
      const nextDepth = currDepth + 1;
      if (!depthMap.has(childId) || (depthMap.get(childId) < nextDepth && nextDepth <= 8)) {
        depthMap.set(childId, nextDepth);
        queue.push(childId);
      }
    }
  }
  for (const n of visibleNodes) {
    if (!depthMap.has(n.id)) depthMap.set(n.id, 1);
  }

  const layers = new Map();
  for (const n of visibleNodes) {
    const d = depthMap.get(n.id) || 1;
    if (!layers.has(d)) layers.set(d, []);
    layers.get(d).push(n);
  }

  for (const [d, list] of layers.entries()) {
    list.sort((a, b) => {
      const sa = classifyPackageStatus(
        findingsByPkg.get(String(a.name).toLowerCase()) || [],
        getPackageVerification(verifications, a.name)
      ).priority;
      const sb = classifyPackageStatus(
        findingsByPkg.get(String(b.name).toLowerCase()) || [],
        getPackageVerification(verifications, b.name)
      ).priority;
      if (sb !== sa) return sb - sa;
      if (Boolean(b.direct) !== Boolean(a.direct)) return b.direct ? 1 : -1;
      return a.name.localeCompare(b.name);
    });
    layers.set(d, list);
  }

  const allLogicalEdges = [
    ...entryNodes.map((n) => ({ source: ROOT_NODE_ID, target: n.id, virtual: true })),
    ...visibleEdges.map((e) => ({ ...e, virtual: false })),
  ];

  const { highlightedNodes, highlightedEdges } = computeLineage(
    selectedNodeId,
    [{ id: ROOT_NODE_ID, name: session?.filename }, ...visibleNodes],
    allLogicalEdges
  );
  const hasSelection = Boolean(selectedNodeId);

  const X_STEP = 285;
  const Y_STEP = 118;

  const isFlat = layers.size === 1 && (layers.get(1)?.length || 0) > 6;
  const positions = new Map();

  if (isFlat) {
    const flatList = layers.get(1) || [];
    const cols = Math.min(3, Math.ceil(flatList.length / 4));
    const rowsPerCol = Math.ceil(flatList.length / cols);
    const totalH = (rowsPerCol - 1) * Y_STEP;
    positions.set(ROOT_NODE_ID, { x: 0, y: totalH / 2 });

    flatList.forEach((n, idx) => {
      const col = Math.floor(idx / rowsPerCol);
      const row = idx % rowsPerCol;
      positions.set(n.id, {
        x: 270 + col * 265,
        y: row * Y_STEP,
      });
    });
  } else {
    let maxLayerHeight = 0;
    for (const list of layers.values()) {
      maxLayerHeight = Math.max(maxLayerHeight, (list.length - 1) * Y_STEP);
    }

    positions.set(ROOT_NODE_ID, { x: 0, y: maxLayerHeight / 2 });

    const sortedDepths = Array.from(layers.keys()).sort((a, b) => a - b);
    for (const d of sortedDepths) {
      const list = layers.get(d);
      const layerHeight = (list.length - 1) * Y_STEP;
      const startY = (maxLayerHeight - layerHeight) / 2;
      list.forEach((n, idx) => {
        positions.set(n.id, {
          x: d * X_STEP,
          y: startY + idx * Y_STEP,
        });
      });
    }
  }

  const rfNodes = [
    {
      id: ROOT_NODE_ID,
      type: "manifestRoot",
      position: positions.get(ROOT_NODE_ID) || { x: 0, y: 0 },
      data: {
        filename: session?.filename || "manifest",
        ecosystem: session?.ecosystem || "unknown",
        totalPackages: treeNodes.length,
        findingsCount: (session?.findings || []).length,
        selected: selectedNodeId === ROOT_NODE_ID,
        dimmed: hasSelection && !highlightedNodes.has(ROOT_NODE_ID),
      },
    },
    ...visibleNodes.map((n) => {
      const pkgFindings = findingsByPkg.get(String(n.name).toLowerCase()) || [];
      const verification = getPackageVerification(verifications, n.name);
      const verificationDecision = getVerificationDecision(verification);
      const status = classifyPackageStatus(pkgFindings, verification);
      const severity = getHighestSeverity(pkgFindings);
      const hasUnreachableOnly =
        pkgFindings.length > 0 && pkgFindings.every((f) => f.reachable === false);

      return {
        id: n.id,
        type: "packageNode",
        position: positions.get(n.id) || { x: X_STEP, y: 0 },
        data: {
          ...n,
          findings: pkgFindings,
          status,
          severity,
          verification,
          verificationDecision,
          unreachableOnly: hasUnreachableOnly,
          selected: selectedNodeId === n.id,
          highlighted: highlightedNodes.has(n.id),
          dimmed: hasSelection && !highlightedNodes.has(n.id),
        },
      };
    }),
  ];

  const rfEdges = allLogicalEdges.map((e) => {
    const key = `${e.source}__${e.target}`;
    const isHighlighted = highlightedEdges.has(key);
    const strokeColor = isHighlighted
      ? "#10B981"
      : e.virtual
      ? "#1E293B"
      : "#334155";

    return {
      id: `edge_${key}`,
      source: e.source,
      target: e.target,
      type: "smoothstep",
      animated: false,
      style: {
        stroke: strokeColor,
        strokeWidth: isHighlighted ? 2.25 : 1.25,
        strokeDasharray: e.virtual ? "4 4" : undefined,
        opacity: hasSelection && !isHighlighted ? 0.25 : 1,
      },
    };
  });

  return { nodes: rfNodes, edges: rfEdges };
}
