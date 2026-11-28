import { memo, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  buildTopologyGraph,
  getVerificationLabel,
  ROOT_NODE_ID,
} from "../utils/topology";

const ManifestRootNode = memo(function ManifestRootNode({ data }) {
  const { filename, ecosystem, totalPackages, findingsCount, selected, dimmed } = data;
  return (
    <div
      className={`relative w-[210px] rounded-lg border px-3.5 py-3 transition-opacity duration-150 ${
        selected
          ? "border-[#10B981] bg-[#151D2E]"
          : "border-[#334155] bg-[#0E1420] hover:bg-[#151D2E]"
      } ${dimmed ? "opacity-35" : "opacity-100"}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[12px] font-medium text-[#94A3B8]">Manifest</span>
        <span className="rounded border border-white/[0.1] bg-[#070A10] px-2 py-0.5 font-mono text-[11px] text-[#F8FAFC]">
          {ecosystem}
        </span>
      </div>

      <div
        className="mt-1.5 truncate font-mono text-[14px] font-semibold text-[#F8FAFC]"
        title={filename}
      >
        {filename}
      </div>

      <div className="mt-2 flex items-center justify-between border-t border-white/[0.08] pt-2 text-[12px] text-[#94A3B8]">
        <span>{totalPackages} pkgs</span>
        <span className={findingsCount > 0 ? "text-[#F59E0B]" : "text-[#4ADE80]"}>
          {findingsCount} findings
        </span>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!h-2 !w-2 !rounded-full !border !border-[#475569] !bg-[#070A10]"
      />
    </div>
  );
});

const PackageNode = memo(function PackageNode({ data }) {
  const {
    name,
    version,
    direct,
    findings,
    status,
    severity,
    verification,
    verificationDecision,
    unreachableOnly,
    selected,
    dimmed,
  } = data;

  const isFlagged = findings && findings.length > 0;
  const isVerifiedOverride = verificationDecision === "verified_safe";
  const borderColor = selected
    ? "#10B981"
    : isFlagged && !isVerifiedOverride
    ? status.color
    : status.key === "verified"
    ? "#22C55E"
    : "#334155";

  let badgeText = status.label;
  if (isVerifiedOverride) {
    badgeText = `✓ ${getVerificationLabel(verification) || "Verified"}`;
  } else if (verification) {
    badgeText = getVerificationLabel(verification) || status.label;
  } else if (status.key === "vulnerable") {
    badgeText = unreachableOnly ? "Not reachable" : `CVE · ${severity || "HIGH"}`;
  } else if (status.key === "typosquat") {
    badgeText = "Typosquat";
  } else if (isFlagged) {
    badgeText = "Outdated";
  } else {
    badgeText = "Clean";
  }

  return (
    <div
      style={{
        borderColor,
        backgroundColor: selected ? "#151D2E" : "#0E1420",
      }}
      className={`relative w-[236px] rounded-lg border px-3.5 py-3 transition-opacity duration-150 ${
        unreachableOnly && !isVerifiedOverride ? "border-dashed" : ""
      } ${dimmed ? "opacity-30" : "opacity-100"}`}
    >
      <span
        style={{ backgroundColor: status.color }}
        className="pointer-events-none absolute bottom-0 left-0 top-0 w-[3px] rounded-l-lg"
      />

      <Handle
        type="target"
        position={Position.Left}
        className="!h-2 !w-2 !rounded-full !border !border-[#475569] !bg-[#070A10]"
      />

      <div className="flex items-center justify-between gap-2 pl-1">
        <div className="flex min-w-0 items-center gap-2">
          <span
            style={{ backgroundColor: status.color }}
            className="h-2.5 w-2.5 shrink-0 rounded-full"
          />
          <span
            className="truncate text-[14px] font-semibold text-[#F8FAFC]"
            title={name}
          >
            {name}
          </span>
        </div>
        <span className="shrink-0 rounded border border-white/[0.08] bg-[#070A10] px-1.5 py-0.5 text-[11px] text-[#94A3B8]">
          {direct ? "Direct" : "Trans"}
        </span>
      </div>

      <div className="mt-2 flex items-center justify-between gap-2 border-t border-white/[0.08] pl-1 pt-2">
        <span className="truncate font-mono text-[12px] text-[#94A3B8]" title={version}>
          {version}
        </span>
        <span
          style={{
            color: status.color === "#475569" ? "#94A3B8" : status.color,
            borderColor: `${status.color}55`,
          }}
          className="shrink-0 rounded border bg-[#070A10] px-2 py-0.5 text-[11px] font-semibold"
        >
          {badgeText}
        </span>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!h-2 !w-2 !rounded-full !border !border-[#475569] !bg-[#070A10]"
      />
    </div>
  );
});

const nodeTypes = {
  manifestRoot: ManifestRootNode,
  packageNode: PackageNode,
};

function TopologyCanvasInner({
  session,
  selectedNodeId,
  onSelectNode,
  verifications,
  focusTrigger,
  onBackToPackage,
  onOpenInvestigate,
  onOpenPackageDetails,
}) {
  const [riskOnly, setRiskOnly] = useState(false);
  const { fitView } = useReactFlow();
  const lastFittedSessionRef = useRef(null);

  const computed = useMemo(
    () =>
      buildTopologyGraph({
        session,
        selectedNodeId,
        verifications,
        riskOnly,
      }),
    [session, selectedNodeId, verifications, riskOnly]
  );

  const [nodes, setNodes, onNodesChange] = useNodesState(computed.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(computed.edges);

  useEffect(() => {
    setNodes((prev) => {
      const posMap = new Map(prev.map((n) => [n.id, n.position]));
      const sameStructure =
        prev.length === computed.nodes.length &&
        computed.nodes.every((n) => posMap.has(n.id));
      if (!sameStructure) return computed.nodes;
      return computed.nodes.map((n) => ({
        ...n,
        position: posMap.get(n.id) || n.position,
      }));
    });
    setEdges(computed.edges);
  }, [computed, setNodes, setEdges]);

  useEffect(() => {
    setNodes(computed.nodes);
    setEdges(computed.edges);
    if (lastFittedSessionRef.current !== session?.session_id || riskOnly) {
      lastFittedSessionRef.current = session?.session_id;
      const t = setTimeout(() => {
        fitView({ padding: 0.18, duration: 220 });
      }, 40);
      return () => clearTimeout(t);
    }
  }, [session?.session_id, riskOnly]);

  useEffect(() => {
    if (!focusTrigger || !selectedNodeId) return;
    const t = setTimeout(() => {
      fitView({
        nodes: [{ id: selectedNodeId }],
        padding: 0.5,
        duration: 240,
        maxZoom: 1.15,
      });
    }, 50);
    return () => clearTimeout(t);
  }, [focusTrigger]);

  const selectedPackageNode = useMemo(() => {
    if (!selectedNodeId || selectedNodeId === ROOT_NODE_ID) return null;
    return computed.nodes.find((n) => n.id === selectedNodeId) || null;
  }, [computed.nodes, selectedNodeId]);

  const minimapNodeColor = (node) => {
    if (node.id === ROOT_NODE_ID) return "#475569";
    return node.data?.status?.color || "#475569";
  };

  return (
    <div className="relative h-full w-full bg-[#070A10]">
      {/* Top-Left Back Navigation + Legend */}
      <div className="absolute left-3 top-3 z-10 flex flex-col items-start gap-2">
        {onBackToPackage && (
          <button
            type="button"
            onClick={onBackToPackage}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0E1420] px-3 py-1.5 text-[13px] font-medium text-[#94A3B8] transition-colors hover:border-white/20 hover:bg-[#151D2E] hover:text-[#F8FAFC]"
          >
            ← Back to package
          </button>
        )}
        <div className="pointer-events-none flex flex-wrap items-center gap-3 rounded-lg border border-white/[0.08] bg-[#0E1420]/95 px-3 py-1.5 text-[12px] text-[#94A3B8]">
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#EF4444]" />
            Vulnerable
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#F59E0B]" />
            Typosquat
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#22C55E]" />
            Verified / Clean
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#38BDF8]" />
            Outdated
          </span>
        </div>
      </div>

      {/* Canvas Toolbar + Floating Selected Package Card */}
      <div className="absolute right-3 top-3 z-10 flex flex-col items-end gap-2.5">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setRiskOnly((v) => !v)}
            className={`rounded-lg border px-2.5 py-1.5 text-[12px] font-medium transition-colors ${
              riskOnly
                ? "border-[#10B981] bg-[#10B981] font-semibold text-[#04100B]"
                : "border-white/[0.1] bg-[#0E1420] text-[#94A3B8] hover:bg-[#151D2E] hover:text-[#F8FAFC]"
            }`}
          >
            {riskOnly ? "Risk paths" : "All nodes"}
          </button>
          <button
            type="button"
            onClick={() => fitView({ padding: 0.18, duration: 240 })}
            className="rounded-lg border border-white/[0.1] bg-[#0E1420] px-2.5 py-1.5 text-[12px] font-medium text-[#94A3B8] transition-colors hover:bg-[#151D2E] hover:text-[#F8FAFC]"
          >
            Fit view
          </button>
        </div>

        {selectedPackageNode && (
          <div className="w-[272px] rounded-xl border border-white/[0.1] bg-[#0E1420] p-3.5 shadow-xl shadow-black/40">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="truncate text-[15px] font-semibold text-[#F8FAFC]">
                  {selectedPackageNode.data.name}
                </div>
                <div className="mt-0.5 font-mono text-[12px] text-[#94A3B8]">
                  {selectedPackageNode.data.version}
                </div>
              </div>
              <span
                style={{
                  color:
                    selectedPackageNode.data.status.color === "#475569"
                      ? "#94A3B8"
                      : selectedPackageNode.data.status.color,
                  borderColor: `${selectedPackageNode.data.status.color}55`,
                }}
                className="shrink-0 rounded border bg-[#070A10] px-2 py-0.5 text-[11px] font-semibold"
              >
                {selectedPackageNode.data.status.label}
              </span>
            </div>

            <div className="mt-3 flex items-center gap-2">
              <button
                type="button"
                onClick={onOpenInvestigate}
                className="flex-1 rounded-lg bg-[#10B981] px-2.5 py-1.5 text-[13px] font-semibold text-[#04100B] transition-colors hover:bg-[#34D399]"
              >
                Investigate
              </button>
              <button
                type="button"
                onClick={onOpenPackageDetails}
                className="flex-1 rounded-lg border border-white/[0.1] bg-[#070A10] px-2.5 py-1.5 text-[13px] font-medium text-[#F8FAFC] transition-colors hover:bg-[#151D2E]"
              >
                Package details
              </button>
            </div>
          </div>
        )}
      </div>

      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, node) => onSelectNode(node.id)}
        onPaneClick={() => onSelectNode(null)}
        minZoom={0.25}
        maxZoom={1.8}
        proOptions={{ hideAttribution: true }}
      >
        <Background variant="dots" gap={24} size={1} color="#1E293B" />
        <Controls showInteractive={false} />
        <MiniMap
          nodeColor={minimapNodeColor}
          maskColor="rgba(7, 10, 16, 0.72)"
          pannable
          zoomable
        />
      </ReactFlow>
    </div>
  );
}

export function TopologyGraph(props) {
  return (
    <ReactFlowProvider>
      <TopologyCanvasInner {...props} />
    </ReactFlowProvider>
  );
}
