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
import { buildTopologyGraph, ROOT_NODE_ID } from "../utils/topology";

const ManifestRootNode = memo(function ManifestRootNode({ data }) {
  const { filename, ecosystem, totalPackages, findingsCount, selected, dimmed } = data;
  return (
    <div
      className={`relative w-[210px] rounded border px-3.5 py-3 transition-opacity duration-150 ${
        selected
          ? "border-[#FF6B2C] bg-[#2A3547]"
          : "border-[#4A5670] bg-[#1E2837] hover:bg-[#2A3547]"
      } ${dimmed ? "opacity-35" : "opacity-100"}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[12px] font-medium text-[#9AA7BD]">Manifest</span>
        <span className="rounded border border-[#384152] bg-[#131928] px-2 py-0.5 font-mono text-[12px] text-[#F1F5F9]">
          {ecosystem}
        </span>
      </div>

      <div
        className="mt-1.5 truncate font-mono text-[14px] font-medium text-[#F1F5F9]"
        title={filename}
      >
        {filename}
      </div>

      <div className="mt-2 flex items-center justify-between border-t border-[#384152] pt-2 text-[12px] text-[#9AA7BD]">
        <span>{totalPackages} pkgs</span>
        <span className={findingsCount > 0 ? "text-[#F59E0B]" : "text-[#22C55E]"}>
          {findingsCount} findings
        </span>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!h-2 !w-2 !rounded-full !border !border-[#4A5670] !bg-[#131928]"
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
    verificationDecision,
    unreachableOnly,
    selected,
    dimmed,
  } = data;

  const isFlagged = findings && findings.length > 0;
  const isVerifiedOverride = verificationDecision === "verified_safe";
  const borderColor = selected
    ? "#FF6B2C"
    : isFlagged && !isVerifiedOverride
    ? status.color
    : status.key === "verified"
    ? "#22C55E"
    : "#4A5670";

  let badgeText = status.label;
  if (isVerifiedOverride) {
    badgeText = "Verified";
  } else if (status.key === "vulnerable") {
    badgeText = unreachableOnly ? "Not reachable" : `CVE · ${severity || "HIGH"}`;
  } else if (status.key === "typosquat") {
    badgeText = "Typosquat";
  } else if (isFlagged) {
    badgeText = "Outdated";
  } else {
    badgeText = "Verified";
  }

  return (
    <div
      style={{
        borderColor,
        backgroundColor: selected ? "#2A3547" : "#1E2837",
      }}
      className={`relative w-[236px] rounded border px-3.5 py-3 transition-opacity duration-150 ${
        unreachableOnly && !isVerifiedOverride ? "border-dashed" : ""
      } ${dimmed ? "opacity-30" : "opacity-100"}`}
    >
      <span
        style={{ backgroundColor: status.color }}
        className="pointer-events-none absolute bottom-0 left-0 top-0 w-[3px] rounded-l"
      />

      <Handle
        type="target"
        position={Position.Left}
        className="!h-2 !w-2 !rounded-full !border !border-[#4A5670] !bg-[#131928]"
      />

      <div className="flex items-center justify-between gap-2 pl-1">
        <div className="flex min-w-0 items-center gap-2">
          <span
            style={{ backgroundColor: status.color }}
            className="h-2.5 w-2.5 shrink-0 rounded-full"
          />
          <span
            className="truncate text-[15px] font-medium text-[#F1F5F9]"
            title={name}
          >
            {name}
          </span>
        </div>
        <span className="shrink-0 rounded border border-[#384152] bg-[#131928] px-1.5 py-0.5 text-[12px] text-[#9AA7BD]">
          {direct ? "Direct" : "Trans"}
        </span>
      </div>

      <div className="mt-2 flex items-center justify-between gap-2 border-t border-[#384152] pl-1 pt-2">
        <span className="truncate font-mono text-[12px] text-[#9AA7BD]" title={version}>
          {version}
        </span>
        <span
          style={{
            color: status.color === "#4A5670" ? "#9AA7BD" : status.color,
            borderColor: `${status.color}55`,
          }}
          className="shrink-0 rounded border bg-[#131928] px-2 py-0.5 text-[12px] font-medium"
        >
          {badgeText}
        </span>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!h-2 !w-2 !rounded-full !border !border-[#4A5670] !bg-[#131928]"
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

  // Focus selected node when triggered explicitly from Package view ("View in graph")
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
    if (node.id === ROOT_NODE_ID) return "#4A5670";
    return node.data?.status?.color || "#4A5670";
  };

  return (
    <div className="relative h-full w-full bg-[#131928]">
      {/* Top-Left Back Navigation + Small Legend */}
      <div className="absolute left-3 top-3 z-10 flex flex-col items-start gap-2">
        {onBackToPackage && (
          <button
            type="button"
            onClick={onBackToPackage}
            className="inline-flex items-center gap-1.5 rounded border border-[#384152] bg-[#1E2837] px-3 py-1.5 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:border-[#4A5670] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
          >
            ← Back to package
          </button>
        )}
        <div className="pointer-events-none flex flex-wrap items-center gap-3 rounded border border-[#384152] bg-[#1E2837] px-3 py-1.5 text-[12px] text-[#9AA7BD]">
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
            Verified
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#4A5670]" />
            Normal
          </span>
        </div>
      </div>

      {/* Canvas Toolbar + Floating Selected Package Card at Top-Right */}
      <div className="absolute right-3 top-3 z-10 flex flex-col items-end gap-2.5">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setRiskOnly((v) => !v)}
            className={`rounded border px-2.5 py-1.5 text-[12px] font-medium transition-colors ${
              riskOnly
                ? "border-[#FF6B2C] bg-[#FF6B2C] font-semibold text-[#131928]"
                : "border-[#384152] bg-[#1E2837] text-[#9AA7BD] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
            }`}
          >
            {riskOnly ? "Risk paths" : "All nodes"}
          </button>
          <button
            type="button"
            onClick={() => fitView({ padding: 0.18, duration: 240 })}
            className="rounded border border-[#384152] bg-[#1E2837] px-2.5 py-1.5 text-[12px] font-medium text-[#9AA7BD] transition-colors hover:bg-[#2A3547] hover:text-[#F1F5F9]"
          >
            Fit view
          </button>
        </div>

        {selectedPackageNode && (
          <div className="w-[272px] rounded border border-[#384152] bg-[#1E2837] p-3.5">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="truncate text-[15px] font-medium text-[#F1F5F9]">
                  {selectedPackageNode.data.name}
                </div>
                <div className="mt-0.5 font-mono text-[12px] text-[#9AA7BD]">
                  {selectedPackageNode.data.version}
                </div>
              </div>
              <span
                style={{
                  color:
                    selectedPackageNode.data.status.color === "#4A5670"
                      ? "#9AA7BD"
                      : selectedPackageNode.data.status.color,
                  borderColor: `${selectedPackageNode.data.status.color}55`,
                }}
                className="shrink-0 rounded border bg-[#131928] px-2 py-0.5 text-[12px] font-medium"
              >
                {selectedPackageNode.data.status.label}
              </span>
            </div>

            <div className="mt-3 flex items-center gap-2">
              <button
                type="button"
                onClick={onOpenInvestigate}
                className="flex-1 rounded bg-[#FF6B2C] px-2.5 py-1.5 text-[13px] font-semibold text-[#131928] transition-colors hover:bg-[#FF8A57]"
              >
                Investigate
              </button>
              <button
                type="button"
                onClick={onOpenPackageDetails}
                className="flex-1 rounded border border-[#384152] bg-[#131928] px-2.5 py-1.5 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:bg-[#2A3547]"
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
        <Background variant="dots" gap={24} size={1} color="#384152" />
        <Controls showInteractive={false} />
        <MiniMap
          nodeColor={minimapNodeColor}
          maskColor="rgba(19, 25, 40, 0.72)"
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
