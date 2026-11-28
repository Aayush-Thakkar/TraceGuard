import { useMemo } from "react";
import {
  classifyPackageStatus,
  getDependencyPath,
  getPackageVerification,
  getTypeLabel,
  getVerificationDecision,
  getVerificationLabel,
  groupFindingsByPackage,
  normalizeSeverity,
  normalizeType,
  ROOT_NODE_ID,
} from "../utils/topology";

function severityStyle(sev) {
  const s = normalizeSeverity(sev);
  if (s === "CRITICAL") {
    return { color: "#EF4444", borderColor: "rgba(239, 68, 68, 0.4)" };
  }
  if (s === "HIGH") {
    return { color: "#F59E0B", borderColor: "rgba(245, 158, 11, 0.4)" };
  }
  if (s === "MEDIUM") {
    return { color: "#EAB308", borderColor: "rgba(234, 179, 8, 0.4)" };
  }
  return { color: "#38BDF8", borderColor: "rgba(56, 189, 248, 0.4)" };
}

function getTypeBadgeClasses(rawType) {
  const t = normalizeType(rawType);
  if (t === "TYPOSQUAT") {
    return "bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30";
  }
  if (t === "OUTDATED") {
    return "bg-[#38BDF8]/15 text-[#38BDF8] border border-[#38BDF8]/30";
  }
  return "bg-[#EF4444]/15 text-[#EF4444] border border-[#EF4444]/30";
}

export function PackageInspector({
  session,
  selectedNodeId,
  onSelectNode,
  verifications,
  filter,
  onChangeFilter,
  search,
  onChangeSearch,
  onBackToFindings,
  onViewInGraph,
  onInvestigate,
}) {
  const nodes = session?.tree?.nodes || [];
  const edges = session?.tree?.edges || [];
  const findings = session?.findings || [];

  const findingsByPkg = useMemo(() => groupFindingsByPackage(findings), [findings]);

  const selectedNode = useMemo(() => {
    if (!selectedNodeId || selectedNodeId === ROOT_NODE_ID) return null;
    return nodes.find((n) => n.id === selectedNodeId) || null;
  }, [nodes, selectedNodeId]);

  const selectedFindings = useMemo(() => {
    if (!selectedNode) return [];
    return findingsByPkg.get(String(selectedNode.name).toLowerCase()) || [];
  }, [selectedNode, findingsByPkg]);

  const selectedPath = useMemo(() => {
    if (!selectedNode) return [];
    return getDependencyPath(selectedNode.id, nodes, edges);
  }, [selectedNode, nodes, edges]);

  const incomingParents = useMemo(() => {
    if (!selectedNode) return [];
    const nodeById = new Map(nodes.map((n) => [n.id, n]));
    return edges
      .filter((e) => e.target === selectedNode.id)
      .map((e) => nodeById.get(e.source))
      .filter(Boolean);
  }, [selectedNode, nodes, edges]);

  const outgoingChildren = useMemo(() => {
    if (!selectedNode) return [];
    const nodeById = new Map(nodes.map((n) => [n.id, n]));
    return edges
      .filter((e) => e.source === selectedNode.id)
      .map((e) => nodeById.get(e.target))
      .filter(Boolean);
  }, [selectedNode, nodes, edges]);

  const inventory = useMemo(() => {
    return nodes
      .map((n) => {
        const pkgFindings = findingsByPkg.get(String(n.name).toLowerCase()) || [];
        const verification = getPackageVerification(verifications, n.name);
        const status = classifyPackageStatus(pkgFindings, verification);
        return { node: n, findings: pkgFindings, status, verification };
      })
      .filter((item) => {
        if (filter === "Flagged" && item.findings.length === 0) return false;
        if (filter === "Verified" && !item.verification && item.status.key !== "verified") {
          return false;
        }
        if (search.trim()) {
          return item.node.name.toLowerCase().includes(search.trim().toLowerCase());
        }
        return true;
      })
      .sort((a, b) => {
        if (b.status.priority !== a.status.priority) {
          return b.status.priority - a.status.priority;
        }
        return a.node.name.localeCompare(b.node.name);
      });
  }, [nodes, findingsByPkg, verifications, filter, search]);

  const selectedVerification = selectedNode
    ? getPackageVerification(verifications, selectedNode.name)
    : null;
  const selectedStatus = selectedNode
    ? classifyPackageStatus(selectedFindings, selectedVerification)
    : null;

  return (
    <div className="mx-auto flex h-full w-full max-w-[1280px] flex-col gap-4 overflow-x-hidden px-5 py-5">
      {onBackToFindings && (
        <div className="shrink-0">
          <button
            type="button"
            onClick={onBackToFindings}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0E1420] px-3 py-1.5 text-[13px] font-medium text-[#94A3B8] transition-colors hover:border-white/20 hover:bg-[#151D2E] hover:text-[#F8FAFC]"
          >
            ← Back to findings
          </button>
        </div>
      )}

      <div className="flex min-h-0 flex-1 flex-col gap-6 lg:flex-row">
        {/* Left Column (~35%): Packages List */}
        <section className="flex min-h-[280px] w-full flex-col rounded-xl border border-white/[0.08] bg-[#0E1420] p-4 lg:h-full lg:w-[35%] lg:shrink-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[13px] font-semibold text-[#94A3B8]">
              Packages ({inventory.length})
            </span>
            <div className="flex items-center gap-1">
              {["All", "Flagged", "Verified"].map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => onChangeFilter(tab)}
                  className={`rounded-md border px-2.5 py-1 text-[12px] font-medium transition-colors ${
                    filter === tab
                      ? "border-[#10B981] bg-[#10B981] font-semibold text-[#04100B]"
                      : "border-transparent text-[#94A3B8] hover:text-[#F8FAFC]"
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          <search>
            <input
              type="search"
              aria-label="Filter packages"
              value={search}
              onChange={(e) => onChangeSearch(e.target.value)}
              placeholder="Filter packages..."
              className="mt-3 w-full rounded-lg border border-white/[0.1] bg-[#070A10] px-3 py-2 text-[14px] text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
            />
          </search>

          <div className="mt-3 min-h-0 flex-1 space-y-1.5 overflow-y-auto pr-1">
            {inventory.map(({ node, findings: pkgFindings, status, verification }) => {
              const isSelected = selectedNodeId === node.id;
              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => onSelectNode(node.id)}
                  className={`flex w-full items-center justify-between gap-2 rounded-lg border px-3 py-2.5 text-left transition-colors ${
                    isSelected
                      ? "border-[#10B981] bg-[#151D2E]"
                      : "border-white/[0.06] bg-[#070A10]/60 hover:border-white/15 hover:bg-[#151D2E]"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span
                      style={{ backgroundColor: status.color }}
                      className="h-2.5 w-2.5 shrink-0 rounded-full"
                    />
                    <span className="truncate text-[14px] font-medium text-[#F8FAFC]">
                      {node.name}
                    </span>
                    {verification && (
                      <span
                        title={`Signed off: ${getVerificationLabel(verification)}`}
                        className="shrink-0 rounded bg-[#22C55E]/15 px-1.5 py-0.5 text-[10px] font-semibold text-[#4ADE80]"
                      >
                        ✓
                      </span>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-2.5 font-mono text-[12px]">
                    <span className="text-[#94A3B8]">{node.version}</span>
                    {pkgFindings.length > 0 && (
                      <span style={{ color: status.color }} className="font-semibold">
                        {pkgFindings.length}
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
            {inventory.length === 0 && (
              <div className="rounded-lg border border-white/[0.06] bg-[#070A10]/60 px-3 py-4 text-[14px] text-[#94A3B8]">
                No packages match the current filter.
              </div>
            )}
          </div>
        </section>

        {/* Right Column (~65%) */}
        <section className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto pr-0.5">
          {selectedNode ? (
            <>
              {/* Package Metadata Card */}
              <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] p-5">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-medium uppercase tracking-wider text-[#94A3B8]">
                    Package metadata
                  </span>
                  <span className="text-[12px] text-[#94A3B8]">
                    {selectedNode.direct ? "Direct dependency" : "Transitive dependency"}
                  </span>
                </div>

                <div className="mt-3 flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h2 className="truncate text-[20px] font-semibold text-[#F8FAFC]">
                      {selectedNode.name}
                    </h2>
                    <p className="mt-1 font-mono text-[14px] text-[#94A3B8]">
                      {selectedNode.version} · {session.ecosystem}
                    </p>
                  </div>
                  <span
                    style={{
                      color:
                        selectedStatus.color === "#475569"
                          ? "#94A3B8"
                          : selectedStatus.color,
                      borderColor: `${selectedStatus.color}66`,
                    }}
                    className="shrink-0 rounded-md border bg-[#070A10] px-2.5 py-1 text-[12px] font-semibold"
                  >
                    {selectedStatus.label}
                  </span>
                </div>

                {selectedVerification && (
                  <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#22C55E]/30 bg-[#22C55E]/[0.08] px-3.5 py-2.5 text-[13px]">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-[#4ADE80]">
                        ✓ Developer sign-off:{" "}
                        {getVerificationLabel(selectedVerification)}
                      </span>
                      {typeof selectedVerification === "object" &&
                        selectedVerification.notes && (
                          <span className="text-[#CBD5E1]">
                            — {selectedVerification.notes}
                          </span>
                        )}
                    </div>
                    {getVerificationDecision(selectedVerification) !== "verified_safe" && (
                      <span className="text-[12px] font-medium text-[#FBBF24]">
                        Action required
                      </span>
                    )}
                  </div>
                )}
              </div>

              {/* Dependency Path Card */}
              <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] p-5">
                <div className="text-[12px] font-medium uppercase tracking-wider text-[#94A3B8]">
                  Dependency path
                </div>
                <div className="mt-2.5 flex flex-wrap items-center gap-1.5 font-mono text-[13px] text-[#F8FAFC]">
                  <span className="text-[#94A3B8]">{session.filename}</span>
                  {selectedPath.map((segment, idx) => (
                    <span key={`${segment}-${idx}`} className="flex items-center gap-1.5">
                      <span className="text-[#64748B]">→</span>
                      <span
                        className={
                          idx === selectedPath.length - 1
                            ? "font-semibold text-[#34D399]"
                            : "text-[#94A3B8]"
                        }
                      >
                        {segment}
                      </span>
                    </span>
                  ))}
                </div>
                <div className="mt-3.5 flex flex-wrap items-center gap-6 border-t border-white/[0.08] pt-3 text-[13px] text-[#94A3B8]">
                  <span>Parents: {incomingParents.length}</span>
                  <span>Deps: {outgoingChildren.length}</span>
                  <span>{selectedNode.direct ? "Direct" : "Transitive"}</span>
                </div>
              </div>

              {/* Vulnerability Details Card */}
              <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] p-5">
                <div className="mb-3 text-[12px] font-medium uppercase tracking-wider text-[#94A3B8]">
                  Vulnerability details
                </div>

                {selectedFindings.length === 0 ? (
                  <div className="rounded-lg border border-white/[0.08] bg-[#070A10]/60 px-4 py-3 text-[14px] text-[#4ADE80]">
                    No security findings recorded for {selectedNode.name}.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {selectedFindings.map((f) => {
                      const sevStyle = severityStyle(f.severity);
                      return (
                        <div
                          key={f.id}
                          className="rounded-lg border border-white/[0.08] bg-[#070A10]/70 p-4"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span
                              className={`rounded px-2 py-0.5 text-[12px] font-semibold ${getTypeBadgeClasses(
                                f.type
                              )}`}
                            >
                              {getTypeLabel(f.type)}
                            </span>
                            <span
                              style={sevStyle}
                              className="rounded border px-2 py-0.5 text-[12px] font-semibold"
                            >
                              {normalizeSeverity(f.severity)}
                            </span>
                          </div>
                          <div className="mt-2 font-mono text-[12px] text-[#94A3B8]">
                            {f.id}
                          </div>
                          <p className="mt-1.5 text-[14px] leading-relaxed text-[#F8FAFC]">
                            {f.summary}
                          </p>
                          <div className="mt-2.5 text-[13px]">
                            {f.reachable ? (
                              <span className="flex items-center gap-1.5 font-medium text-[#F59E0B]">
                                <span className="h-2 w-2 rounded-full bg-[#F59E0B]" />
                                Reachable
                              </span>
                            ) : (
                              <span className="text-[#94A3B8]">Not reachable</span>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Action Buttons */}
              <div className="flex flex-wrap items-center gap-3 pb-2">
                <button
                  type="button"
                  onClick={onViewInGraph}
                  className="rounded-lg border border-white/[0.1] bg-[#0E1420] px-4 py-2 text-[14px] font-medium text-[#F8FAFC] transition-colors hover:border-white/20 hover:bg-[#151D2E]"
                >
                  View in graph
                </button>
                <button
                  type="button"
                  onClick={onInvestigate}
                  className="rounded-lg bg-[#10B981] px-4 py-2 text-[14px] font-semibold text-[#04100B] transition-colors hover:bg-[#34D399]"
                >
                  Investigate &amp; Verify
                </button>
              </div>
            </>
          ) : (
            <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] p-6">
              <p className="text-[15px] font-medium text-[#F8FAFC]">{session.filename}</p>
              <p className="mt-1.5 text-[14px] text-[#94A3B8]">
                Select any package from the list on the left to inspect metadata, dependency
                paths, and vulnerability details.
              </p>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
