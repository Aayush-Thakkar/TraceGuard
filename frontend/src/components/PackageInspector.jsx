import { useMemo } from "react";
import {
  classifyPackageStatus,
  getDependencyPath,
  getTypeLabel,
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
        const status = classifyPackageStatus(pkgFindings, verifications[n.name]);
        return { node: n, findings: pkgFindings, status };
      })
      .filter((item) => {
        if (filter === "Flagged" && item.findings.length === 0) return false;
        if (filter === "Verified" && item.status.key !== "verified") return false;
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

  const selectedStatus = selectedNode
    ? classifyPackageStatus(selectedFindings, verifications[selectedNode.name])
    : null;

  return (
    <div className="mx-auto flex h-full w-full max-w-[1280px] flex-col gap-4 overflow-x-hidden px-5 py-5">
      {onBackToFindings && (
        <div className="shrink-0">
          <button
            type="button"
            onClick={onBackToFindings}
            className="inline-flex items-center gap-1.5 rounded border border-[#384152] bg-[#1E2837]/80 px-3 py-1.5 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:border-[#4A5670] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
          >
            ← Back to findings
          </button>
        </div>
      )}

      <div className="flex min-h-0 flex-1 flex-col gap-6 lg:flex-row">
      {/* Left Column (~35%): Packages List */}
      <section className="flex min-h-[280px] w-full flex-col rounded border border-[#384152] bg-[#1E2837] p-4 lg:h-full lg:w-[35%] lg:shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[13px] font-medium text-[#9AA7BD]">
            Packages ({inventory.length})
          </span>
          <div className="flex items-center gap-1">
            {["All", "Flagged", "Verified"].map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => onChangeFilter(tab)}
                className={`rounded border px-2.5 py-1 text-[12px] font-medium transition-colors ${
                  filter === tab
                    ? "border-[#FF6B2C] bg-[#FF6B2C] font-semibold text-[#131928]"
                    : "border-transparent text-[#9AA7BD] hover:text-[#F1F5F9]"
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
        </div>

        <input
          type="text"
          value={search}
          onChange={(e) => onChangeSearch(e.target.value)}
          placeholder="Filter packages..."
          className="mt-3 w-full rounded border border-[#384152] bg-[#131928] px-3 py-2 text-[14px] text-[#F1F5F9] placeholder-[#9AA7BD] focus:border-[#FF6B2C] focus:outline-none"
        />

        <div className="mt-3 min-h-0 flex-1 space-y-1.5 overflow-y-auto pr-1">
          {inventory.map(({ node, findings: pkgFindings, status }) => {
            const isSelected = selectedNodeId === node.id;
            return (
              <button
                key={node.id}
                type="button"
                onClick={() => onSelectNode(node.id)}
                className={`flex w-full items-center justify-between gap-2 rounded border px-3 py-2.5 text-left transition-colors ${
                  isSelected
                    ? "border-[#FF6B2C] bg-[#2A3547]"
                    : "border-[#384152] bg-[#131928] hover:bg-[#2A3547]"
                }`}
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <span
                    style={{ backgroundColor: status.color }}
                    className="h-2.5 w-2.5 shrink-0 rounded-full"
                  />
                  <span className="truncate text-[15px] text-[#F1F5F9]">{node.name}</span>
                </div>
                <div className="flex shrink-0 items-center gap-2.5 font-mono text-[12px]">
                  <span className="text-[#9AA7BD]">{node.version}</span>
                  {pkgFindings.length > 0 && (
                    <span style={{ color: status.color }} className="font-medium">
                      {pkgFindings.length}
                    </span>
                  )}
                </div>
              </button>
            );
          })}
          {inventory.length === 0 && (
            <div className="rounded border border-[#384152] bg-[#131928] px-3 py-4 text-[14px] text-[#9AA7BD]">
              No packages match the current filter.
            </div>
          )}
        </div>
      </section>

      {/* Right Column (~65%): Selected Package Metadata, Dependency Path, Vulnerability Details */}
      <section className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto pr-0.5">
        {selectedNode ? (
          <>
            {/* Package Metadata Card */}
            <div className="rounded border border-[#384152] bg-[#1E2837] p-5">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-medium text-[#9AA7BD]">
                  Package metadata
                </span>
                <span className="text-[12px] text-[#9AA7BD]">
                  {selectedNode.direct ? "Direct" : "Transitive"}
                </span>
              </div>

              <div className="mt-3 flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <h2 className="truncate text-[20px] font-medium text-[#F1F5F9]">
                    {selectedNode.name}
                  </h2>
                  <p className="mt-1 font-mono text-[14px] text-[#9AA7BD]">
                    {selectedNode.version} · {session.ecosystem}
                  </p>
                </div>
                <span
                  style={{
                    color: selectedStatus.color === "#4A5670" ? "#9AA7BD" : selectedStatus.color,
                    borderColor: `${selectedStatus.color}66`,
                  }}
                  className="shrink-0 rounded border bg-[#131928] px-2.5 py-1 text-[12px] font-medium"
                >
                  {selectedStatus.label}
                </span>
              </div>
            </div>

            {/* Dependency Path Card */}
            <div className="rounded border border-[#384152] bg-[#1E2837] p-5">
              <div className="text-[12px] font-medium text-[#9AA7BD]">
                Dependency path
              </div>
              <div className="mt-2.5 flex flex-wrap items-center gap-1.5 font-mono text-[13px] text-[#F1F5F9]">
                <span className="text-[#9AA7BD]">{session.filename}</span>
                {selectedPath.map((segment, idx) => (
                  <span key={`${segment}-${idx}`} className="flex items-center gap-1.5">
                    <span className="text-[#9AA7BD]">→</span>
                    <span
                      className={
                        idx === selectedPath.length - 1
                          ? "font-medium text-[#FF6B2C]"
                          : "text-[#9AA7BD]"
                      }
                    >
                      {segment}
                    </span>
                  </span>
                ))}
              </div>
              <div className="mt-3.5 flex flex-wrap items-center gap-6 border-t border-[#384152] pt-3 text-[13px] text-[#9AA7BD]">
                <span>Parents: {incomingParents.length}</span>
                <span>Deps: {outgoingChildren.length}</span>
                <span>
                  {selectedNode.direct ? "Direct" : "Transitive"}
                </span>
              </div>
            </div>

            {/* Vulnerability Details Card */}
            <div className="rounded border border-[#384152] bg-[#1E2837] p-5">
              <div className="mb-3 text-[12px] font-medium text-[#9AA7BD]">
                Vulnerability details
              </div>

              {selectedFindings.length === 0 ? (
                <div className="rounded border border-[#384152] bg-[#131928] px-4 py-3 text-[15px] text-[#22C55E]">
                  No security findings recorded for {selectedNode.name}.
                </div>
              ) : (
                <div className="space-y-3">
                  {selectedFindings.map((f) => {
                    const sevStyle = severityStyle(f.severity);
                    return (
                      <div
                        key={f.id}
                        className="rounded border border-[#384152] bg-[#131928] p-4"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span
                            className={`rounded px-2 py-0.5 text-[12px] font-medium ${getTypeBadgeClasses(
                              f.type
                            )}`}
                          >
                            {getTypeLabel(f.type)}
                          </span>
                          <span
                            style={sevStyle}
                            className="rounded border px-2 py-0.5 text-[12px] font-medium"
                          >
                            {normalizeSeverity(f.severity)}
                          </span>
                        </div>
                        <div className="mt-2 font-mono text-[12px] text-[#9AA7BD]">
                          {f.id}
                        </div>
                        <p className="mt-1.5 text-[15px] leading-relaxed text-[#F1F5F9]">
                          {f.summary}
                        </p>
                        <div className="mt-2.5 text-[13px]">
                          {f.reachable ? (
                            <span className="flex items-center gap-1.5 text-[#FF6B2C]">
                              <span className="h-2 w-2 rounded-full bg-[#FF6B2C]" />
                              Reachable
                            </span>
                          ) : (
                            <span className="text-[#9AA7BD]">Not reachable</span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Action Buttons under the right column */}
            <div className="flex flex-wrap items-center gap-3 pb-2">
              <button
                type="button"
                onClick={onViewInGraph}
                className="rounded border border-[#384152] bg-[#1E2837] px-4 py-2 text-[14px] font-medium text-[#F1F5F9] transition-colors hover:bg-[#2A3547]"
              >
                View in graph
              </button>
              <button
                type="button"
                onClick={onInvestigate}
                className="rounded bg-[#FF6B2C] px-4 py-2 text-[14px] font-semibold text-[#131928] transition-colors hover:bg-[#FF8A57]"
              >
                Investigate
              </button>
            </div>
          </>
        ) : (
          <div className="rounded border border-[#384152] bg-[#1E2837] p-6">
            <p className="text-[15px] text-[#F1F5F9]">{session.filename}</p>
            <p className="mt-1.5 text-[15px] text-[#9AA7BD]">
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
