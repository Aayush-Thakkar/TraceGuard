import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  getReport,
  getSession,
  investigatePackage,
  IS_MOCK_MODE,
  scanManifest,
} from "./api";
import { AuditDossierModal } from "./components/AuditDossierModal";
import { BrandLockup } from "./components/BrandLockup";
import { EvidenceTrailBar } from "./components/EvidenceTrailBar";
import { FindingsDashboard } from "./components/FindingsDashboard";
import { InvestigationPanel } from "./components/InvestigationPanel";
import { ManifestUploadView } from "./components/ManifestUploadView";
import { PackageInspector } from "./components/PackageInspector";
import { TopologyGraph } from "./components/TopologyGraph";
import {
  classifyPackageStatus,
  groupFindingsByPackage,
  ROOT_NODE_ID,
} from "./utils/topology";

const RECENT_STORAGE_KEY = "traceguard_recent_sessions_v1";
const VALID_DEEP_VIEWS = new Set(["package", "graph", "investigate"]);

const DEEP_DIVE_TABS = [
  { id: "package", label: "Package" },
  { id: "graph", label: "Graph" },
  { id: "investigate", label: "Investigate" },
];

function nowStamp() {
  return new Date().toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function parseRouteFromLocation() {
  const rawHash = window.location.hash.replace(/^#/, "");
  const hashParams = new URLSearchParams(rawHash);
  const hashSession = hashParams.get("session");
  const hashPkg = hashParams.get("pkg");
  const hashView = hashParams.get("view");

  const searchParams = new URLSearchParams(window.location.search);
  const querySession = searchParams.get("session");
  const pathMatch = window.location.pathname.match(/^\/sessions?\/([A-Za-z0-9_-]+)/);

  const sessionId = hashSession || querySession || (pathMatch ? pathMatch[1] : null);
  const deepView = VALID_DEEP_VIEWS.has(hashView) ? hashView : null;

  return {
    sessionId,
    pkg: hashPkg || null,
    deepView,
  };
}

function writeRouteToLocation({ sessionId, pkg = null, deepView = null }) {
  if (!sessionId) {
    if (window.location.pathname !== "/" || window.location.hash) {
      window.history.replaceState(null, "", "/");
    }
    return;
  }

  const params = new URLSearchParams();
  params.set("session", sessionId);
  if (deepView && VALID_DEEP_VIEWS.has(deepView)) {
    if (pkg) params.set("pkg", pkg);
    params.set("view", deepView);
  }
  const nextHash = `#${params.toString()}`;
  const targetPath = `/sessions/${encodeURIComponent(sessionId)}`;
  const nextUrl = `${targetPath}${nextHash}`;
  if (`${window.location.pathname}${window.location.hash}` !== nextUrl) {
    window.history.replaceState({ sessionId, pkg, deepView }, "", nextUrl);
  }
}

function pickInitialNodeId(sessionData) {
  const nodes = sessionData?.tree?.nodes || [];
  if (nodes.length === 0) return ROOT_NODE_ID;
  const findingsByPkg = groupFindingsByPackage(sessionData.findings || []);
  let bestNode = nodes[0];
  let bestPriority = -1;
  for (const n of nodes) {
    const fList = findingsByPkg.get(String(n.name).toLowerCase()) || [];
    const status = classifyPackageStatus(fList, null);
    if (status.priority > bestPriority) {
      bestPriority = status.priority;
      bestNode = n;
    }
  }
  return bestNode.id;
}

export default function App() {
  const fileInputRef = useRef(null);
  const sessionRef = useRef(null);

  const [session, setSession] = useState(null);
  const [view, setView] = useState("dashboard"); // "dashboard" | "deepdive"
  const [deepDiveTab, setDeepDiveTab] = useState("package"); // "package" | "graph" | "investigate"
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [activeMode, setActiveMode] = useState("explain");
  const [graphFocusTrigger, setGraphFocusTrigger] = useState(0);

  // Shared Package view filters
  const [packageFilter, setPackageFilter] = useState("All");
  const [packageSearch, setPackageSearch] = useState("");

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState(null);

  const [investigationCache, setInvestigationCache] = useState({});
  const [loadingInvKey, setLoadingInvKey] = useState(null);
  const [invError, setInvError] = useState(null);

  const [verifications] = useState({});
  const [trail, setTrail] = useState([]);

  const [recentSessions, setRecentSessions] = useState(() => {
    try {
      const raw = localStorage.getItem(RECENT_STORAGE_KEY);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });

  const [dossierOpen, setDossierOpen] = useState(false);
  const [dossierReport, setDossierReport] = useState(null);
  const [dossierLoading, setDossierLoading] = useState(false);
  const [dossierError, setDossierError] = useState(null);

  const [sessionLookupOpen, setSessionLookupOpen] = useState(false);
  const [sessionLookupValue, setSessionLookupValue] = useState("");

  useEffect(() => {
    sessionRef.current = session;
  }, [session]);

  const rememberSession = useCallback((sess) => {
    setRecentSessions((prev) => {
      const filtered = prev.filter((item) => item.session_id !== sess.session_id);
      const next = [
        {
          session_id: sess.session_id,
          filename: sess.filename,
          ecosystem: sess.ecosystem,
        },
        ...filtered,
      ].slice(0, 8);
      try {
        localStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }, []);

  const appendTrail = useCallback((entry) => {
    setTrail((prev) => [
      {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: nowStamp(),
        ...entry,
      },
      ...prev,
    ]);
  }, []);

  const runInvestigation = useCallback(
    async (pkgName, mode, force = false, sessionOverride = null) => {
      const activeSession = sessionOverride || session;
      if (!activeSession || !pkgName || mode === "verify") return;

      const key = `${activeSession.session_id}::${pkgName}::${mode}`;
      if (!force && investigationCache[key]) {
        setInvError(null);
        return;
      }

      setLoadingInvKey(key);
      setInvError(null);
      try {
        const res = await investigatePackage({
          session_id: activeSession.session_id,
          package: pkgName,
          mode,
        });
        setInvestigationCache((prev) => ({ ...prev, [key]: res }));
        appendTrail({
          mode,
          package: pkgName,
          nodeId:
            activeSession.tree?.nodes?.find((n) => n.name === pkgName)?.id || null,
          summary: res.verdict,
        });
      } catch (err) {
        setInvError(err.message || "Failed to query investigation API");
      } finally {
        setLoadingInvKey((curr) => (curr === key ? null : curr));
      }
    },
    [session, investigationCache, appendTrail]
  );

  const hydrateSession = useCallback(
    (sess, originLabel = "scan", routeOverrides = {}) => {
      setSession(sess);
      setScanError(null);
      setInvError(null);
      setDossierReport(null);
      setPackageFilter("All");
      setPackageSearch("");
      rememberSession(sess);

      const requestedPkg = routeOverrides.pkg;
      const requestedNode = requestedPkg
        ? sess.tree?.nodes?.find(
            (n) => n.name.toLowerCase() === String(requestedPkg).toLowerCase()
          )
        : null;

      const initialId = requestedNode ? requestedNode.id : pickInitialNodeId(sess);
      const initialNode = sess.tree?.nodes?.find((n) => n.id === initialId) || null;
      const requestedTab = routeOverrides.deepView;
      const openDeepDive = Boolean(requestedTab || requestedNode);
      const nextTab = requestedTab || "package";

      setSelectedNodeId(initialId);
      setActiveMode("explain");
      setView(openDeepDive ? "deepdive" : "dashboard");
      setDeepDiveTab(nextTab);

      writeRouteToLocation({
        sessionId: sess.session_id,
        pkg: openDeepDive ? initialNode?.name || null : null,
        deepView: openDeepDive ? nextTab : null,
      });

      const pkgCount = sess.tree?.nodes?.length || 0;
      const findingCount = sess.findings?.length || 0;
      setTrail([
        {
          id: `${Date.now()}-scan`,
          timestamp: nowStamp(),
          mode: "scan",
          package: sess.filename,
          nodeId: initialId,
          summary: `${originLabel === "loaded" ? "Loaded" : "Scanned"} ${sess.filename} (${sess.ecosystem}): ${pkgCount} packages, ${findingCount} findings.`,
        },
      ]);

      if (openDeepDive && nextTab === "investigate" && initialNode) {
        runInvestigation(initialNode.name, "explain", false, sess);
      }
    },
    [rememberSession, runInvestigation]
  );

  const handleUploadFile = useCallback(
    async (file) => {
      setScanning(true);
      setScanError(null);
      try {
        const data = await scanManifest(file);
        hydrateSession(data, "scan");
      } catch (err) {
        setScanError(err.message || "Failed to scan manifest");
      } finally {
        setScanning(false);
      }
    },
    [hydrateSession]
  );

  const handleLoadSessionId = useCallback(
    async (sessionId, routeOverrides = {}) => {
      setScanning(true);
      setScanError(null);
      try {
        const data = await getSession(sessionId);
        hydrateSession(data, "loaded", routeOverrides);
        setSessionLookupOpen(false);
        setSessionLookupValue("");
      } catch (err) {
        setScanError(err.message || `Session '${sessionId}' not found`);
      } finally {
        setScanning(false);
      }
    },
    [hydrateSession]
  );

  useEffect(() => {
    const route = parseRouteFromLocation();
    if (route.sessionId) {
      handleLoadSessionId(route.sessionId, route);
    }

    const syncFromUrl = () => {
      const next = parseRouteFromLocation();
      if (!next.sessionId) {
        setSession(null);
        setSelectedNodeId(null);
        return;
      }
      const currentSess = sessionRef.current;
      if (currentSess && currentSess.session_id === next.sessionId) {
        if (next.pkg) {
          const matchNode = currentSess.tree?.nodes?.find(
            (n) => n.name.toLowerCase() === next.pkg.toLowerCase()
          );
          if (matchNode) setSelectedNodeId(matchNode.id);
        }
        if (next.deepView) {
          setView("deepdive");
          setDeepDiveTab(next.deepView);
        } else {
          setView("dashboard");
        }
      } else {
        handleLoadSessionId(next.sessionId, next);
      }
    };

    window.addEventListener("popstate", syncFromUrl);
    window.addEventListener("hashchange", syncFromUrl);
    return () => {
      window.removeEventListener("popstate", syncFromUrl);
      window.removeEventListener("hashchange", syncFromUrl);
    };
  }, []);

  useEffect(() => {
    if (!dossierOpen) return;
    const onKeyDown = (e) => {
      if (e.key === "Escape") setDossierOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [dossierOpen]);

  const selectedNode = useMemo(() => {
    if (!session || !selectedNodeId || selectedNodeId === ROOT_NODE_ID) return null;
    return session.tree?.nodes?.find((n) => n.id === selectedNodeId) || null;
  }, [session, selectedNodeId]);

  const selectedStatus = useMemo(() => {
    if (!session || !selectedNode) return null;
    const findingsByPkg = groupFindingsByPackage(session.findings || []);
    const pkgFindings = findingsByPkg.get(String(selectedNode.name).toLowerCase()) || [];
    return classifyPackageStatus(pkgFindings, verifications[selectedNode.name]);
  }, [session, selectedNode, verifications]);

  // Keep URL hash synced with current deep-dive view & selected package
  useEffect(() => {
    if (!session) return;
    if (view === "deepdive") {
      writeRouteToLocation({
        sessionId: session.session_id,
        pkg: selectedNode?.name || null,
        deepView: deepDiveTab,
      });
    } else {
      writeRouteToLocation({
        sessionId: session.session_id,
        pkg: null,
        deepView: null,
      });
    }
  }, [session, view, deepDiveTab, selectedNode]);

  const handleSelectNode = useCallback(
    (nodeId) => {
      setSelectedNodeId(nodeId);
      setInvError(null);
      if (!session || !nodeId || nodeId === ROOT_NODE_ID) return;
      const node = session.tree?.nodes?.find((n) => n.id === nodeId);
      if (node && deepDiveTab === "investigate") {
        runInvestigation(node.name, activeMode === "verify" ? "explain" : activeMode, false);
      }
    },
    [session, deepDiveTab, activeMode, runInvestigation]
  );

  const handleSwitchDeepDiveTab = useCallback(
    (nextTab) => {
      setDeepDiveTab(nextTab);
      if (nextTab === "investigate" && selectedNode) {
        runInvestigation(
          selectedNode.name,
          activeMode === "verify" ? "explain" : activeMode,
          false
        );
      }
    },
    [selectedNode, activeMode, runInvestigation]
  );

  const handleSelectMode = useCallback(
    (mode) => {
      if (mode === "verify") return;
      setActiveMode(mode);
      setInvError(null);
      if (selectedNode) {
        runInvestigation(selectedNode.name, mode, false);
      }
    },
    [selectedNode, runInvestigation]
  );

  const handleOpenFinding = useCallback(
    (finding) => {
      if (!session) return;
      const node =
        session.tree?.nodes?.find(
          (n) => n.name.toLowerCase() === String(finding.package).toLowerCase()
        ) || null;
      const targetId = node ? node.id : pickInitialNodeId(session);
      setSelectedNodeId(targetId);
      setActiveMode("explain");
      setDeepDiveTab("package");
      setView("deepdive");
    },
    [session]
  );

  const handleOpenTopology = useCallback(() => {
    if (!session) return;
    const targetId = selectedNodeId || pickInitialNodeId(session);
    setSelectedNodeId(targetId);
    setDeepDiveTab("graph");
    setView("deepdive");
  }, [session, selectedNodeId]);

  const handleOpenDossier = useCallback(async () => {
    if (!session) return;
    setDossierOpen(true);
    setDossierLoading(true);
    setDossierError(null);
    try {
      const report = await getReport(session.session_id);
      setDossierReport(report);
    } catch (err) {
      setDossierError(err.message || "Failed to generate report");
    } finally {
      setDossierLoading(false);
    }
  }, [session]);

  const investigatedPackagesCount = useMemo(() => {
    if (!session) return 0;
    const prefix = `${session.session_id}::`;
    const pkgs = new Set();
    for (const key of Object.keys(investigationCache)) {
      if (key.startsWith(prefix)) {
        const parts = key.split("::");
        if (parts[1]) pkgs.add(parts[1]);
      }
    }
    return pkgs.size;
  }, [session, investigationCache]);

  const handleSelectTrailEntry = useCallback(
    (entry) => {
      if (entry.nodeId) setSelectedNodeId(entry.nodeId);
      if (entry.mode === "explain" || entry.mode === "challenge") {
        setActiveMode(entry.mode);
      }
    },
    []
  );

  if (!session) {
    return (
      <ManifestUploadView
        onUploadFile={handleUploadFile}
        onLoadSessionId={handleLoadSessionId}
        recentSessions={recentSessions}
        scanning={scanning}
        error={scanError}
      />
    );
  }

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-[#131928] text-[15px] text-[#F1F5F9]">
      {/* Consistent Top Header */}
      <header className="relative z-20 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-[#384152] bg-[#1E2837] px-5">
        <div className="flex min-w-0 items-center gap-4">
          <button
            type="button"
            onClick={() => {
              setSession(null);
              setSelectedNodeId(null);
              writeRouteToLocation({ sessionId: null });
            }}
            className="shrink-0 text-left focus:outline-none"
            title="Upload another manifest"
          >
            <BrandLockup size="header" />
          </button>

          <div className="hidden h-5 w-px bg-[#384152] md:block" />

          <div className="hidden min-w-0 items-center gap-2 text-[13px] md:flex">
            <span className="truncate font-mono text-[#F1F5F9]">{session.filename}</span>
            <span className="rounded border border-[#384152] bg-[#131928] px-2 py-0.5 font-mono text-[12px] text-[#9AA7BD]">
              {session.ecosystem}
            </span>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          {view === "deepdive" && (
            <button
              type="button"
              onClick={() => setView("dashboard")}
              className="rounded border border-[#384152] bg-[#131928] px-3 py-1.5 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:bg-[#2A3547]"
            >
              Back to findings
            </button>
          )}

          <div className="relative">
            <button
              type="button"
              onClick={() => setSessionLookupOpen((v) => !v)}
              className="rounded border border-[#384152] bg-[#131928] px-3 py-1.5 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:bg-[#2A3547] hover:text-[#F1F5F9]"
            >
              Load session
            </button>
            {sessionLookupOpen && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (sessionLookupValue.trim()) {
                    handleLoadSessionId(sessionLookupValue.trim());
                  }
                }}
                className="absolute right-0 top-full z-30 mt-1.5 flex w-64 gap-1.5 rounded border border-[#384152] bg-[#1E2837] p-2"
              >
                <input
                  type="text"
                  value={sessionLookupValue}
                  onChange={(e) => setSessionLookupValue(e.target.value)}
                  placeholder="Session ID..."
                  autoFocus
                  className="min-w-0 flex-1 rounded border border-[#384152] bg-[#131928] px-2.5 py-1 font-mono text-[13px] text-[#F1F5F9] placeholder-[#9AA7BD] focus:border-[#FF6B2C] focus:outline-none"
                />
                <button
                  type="submit"
                  className="rounded bg-[#FF6B2C] px-3 py-1 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
                >
                  Go
                </button>
              </form>
            )}
          </div>

          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.txt,application/json,text/plain"
            className="hidden"
            onChange={(e) => {
              if (e.target.files?.[0]) {
                handleUploadFile(e.target.files[0]);
                e.target.value = "";
              }
            }}
          />
          <button
            type="button"
            disabled={scanning}
            onClick={() => fileInputRef.current?.click()}
            className="rounded border border-[#384152] bg-[#131928] px-3 py-1.5 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:bg-[#2A3547] disabled:opacity-50"
          >
            {scanning ? "Scanning..." : "Upload manifest"}
          </button>

          <button
            type="button"
            onClick={handleOpenDossier}
            className="rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] transition-colors hover:bg-[#FF8A57]"
          >
            Audit dossier
          </button>
        </div>
      </header>

      {view === "dashboard" ? (
        <div className="flex min-h-0 flex-1 flex-col overflow-y-auto">
          <div className="flex-1">
            <FindingsDashboard
              session={session}
              onOpenFinding={handleOpenFinding}
              onOpenTopology={handleOpenTopology}
            />
          </div>
          <footer className="mx-auto flex w-full max-w-[960px] items-center justify-between border-t border-[#384152] px-6 py-4 text-[12px] text-[#9AA7BD]">
            <span>Session {session.session_id}</span>
            {IS_MOCK_MODE && <span className="text-[12px] text-[#9AA7BD]">Demo data</span>}
          </footer>
        </div>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          {/* Sub-header Bar: Segmented View Control + Selected Package Chip */}
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-[#384152] bg-[#131928] px-5 py-2.5">
            <div className="inline-flex rounded border border-[#384152] bg-[#1E2837] p-0.5">
              {DEEP_DIVE_TABS.map((tab) => {
                const isActive = deepDiveTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => handleSwitchDeepDiveTab(tab.id)}
                    className={`rounded px-4 py-1.5 text-[13px] transition-colors ${
                      isActive
                        ? "bg-[#FF6B2C] font-semibold text-[#131928]"
                        : "font-medium text-[#9AA7BD] hover:text-[#F1F5F9]"
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-3 rounded border border-[#384152] bg-[#1E2837] px-3 py-1.5 text-[13px]">
              {selectedNode && selectedStatus ? (
                <>
                  <span
                    style={{ backgroundColor: selectedStatus.color }}
                    className="h-2.5 w-2.5 shrink-0 rounded-full"
                  />
                  <span className="max-w-[180px] truncate font-medium text-[#F1F5F9]">
                    {selectedNode.name}
                  </span>
                  <span className="font-mono text-[12px] text-[#9AA7BD]">
                    {selectedNode.version}
                  </span>
                </>
              ) : (
                <span className="text-[#9AA7BD]">No package selected</span>
              )}
              <button
                type="button"
                onClick={() => handleSwitchDeepDiveTab("package")}
                className="border-l border-[#384152] pl-3 text-[12px] font-medium text-[#FF6B2C] hover:text-[#FF8A57]"
              >
                Change
              </button>
            </div>
          </div>

          {/* Three Separate Views Container (Graph stays mounted to preserve viewport) */}
          <div className="relative min-h-0 flex-1 overflow-hidden">
            {/* VIEW 2: GRAPH (always mounted so pan/zoom viewport persists) */}
            <div
              aria-hidden={deepDiveTab !== "graph"}
              className={
                deepDiveTab === "graph"
                  ? "relative z-10 h-full w-full"
                  : "pointer-events-none invisible absolute inset-0 -z-10 h-full w-full"
              }
            >
              <TopologyGraph
                session={session}
                selectedNodeId={selectedNodeId}
                onSelectNode={handleSelectNode}
                verifications={verifications}
                focusTrigger={graphFocusTrigger}
                onOpenInvestigate={() => handleSwitchDeepDiveTab("investigate")}
                onOpenPackageDetails={() => handleSwitchDeepDiveTab("package")}
              />
            </div>

            {/* VIEW 1: PACKAGE */}
            {deepDiveTab === "package" && (
              <div className="relative z-10 h-full w-full overflow-y-auto overflow-x-hidden">
                <PackageInspector
                  session={session}
                  selectedNodeId={selectedNodeId}
                  onSelectNode={handleSelectNode}
                  verifications={verifications}
                  filter={packageFilter}
                  onChangeFilter={setPackageFilter}
                  search={packageSearch}
                  onChangeSearch={setPackageSearch}
                  onViewInGraph={() => {
                    setGraphFocusTrigger((n) => n + 1);
                    handleSwitchDeepDiveTab("graph");
                  }}
                  onInvestigate={() => handleSwitchDeepDiveTab("investigate")}
                />
              </div>
            )}

            {/* VIEW 3: INVESTIGATE */}
            {deepDiveTab === "investigate" && (
              <div className="relative z-10 h-full w-full overflow-y-auto overflow-x-hidden">
                <div className="mx-auto flex min-h-full w-full max-w-[900px] flex-col gap-6 px-5 py-6">
                  <InvestigationPanel
                    session={session}
                    selectedNode={selectedNode}
                    activeMode={activeMode}
                    onSelectMode={handleSelectMode}
                    investigationCache={investigationCache}
                    loadingKey={loadingInvKey}
                    error={invError}
                    onRunInvestigation={runInvestigation}
                    onBackToGraph={() => handleSwitchDeepDiveTab("graph")}
                    onPackageDetails={() => handleSwitchDeepDiveTab("package")}
                  />

                  <EvidenceTrailBar
                    session={session}
                    trail={trail}
                    investigatedPackagesCount={investigatedPackagesCount}
                    isInvestigating={Boolean(loadingInvKey)}
                    onSelectTrailEntry={handleSelectTrailEntry}
                  />
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {dossierOpen && (
        <AuditDossierModal
          report={dossierReport}
          session={session}
          loading={dossierLoading}
          error={dossierError}
          onClose={() => setDossierOpen(false)}
        />
      )}
    </div>
  );
}
