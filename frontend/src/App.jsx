import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  getReport,
  getSession,
  investigatePackage,
  listSessions,
  scanManifest,
  verifyPackage,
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
  getPackageVerification,
  groupFindingsByPackage,
  isSafeVerificationStatus,
  ROOT_NODE_ID,
} from "./utils/topology";

const RECENT_STORAGE_KEY = "traceguard_recent_sessions_v1";
const ACTIVE_SESSION_STORAGE_KEY = "traceguard_active_session_v1";
const VALID_DEEP_VIEWS = new Set(["package", "graph", "investigate"]);
const VALID_STEPS = new Set(["explain", "challenge", "verify"]);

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

function buildVerificationMap(list = []) {
  const map = {};
  for (const item of list) {
    if (!item?.package) continue;
    const key = String(item.package).toLowerCase();
    map[key] = {
      package: item.package,
      status: item.status,
      decision: isSafeVerificationStatus(item.status) ? "verified_safe" : item.status,
      notes: item.notes || "",
      updated_at: item.updated_at || "",
    };
  }
  return map;
}

function parseRouteFromLocation() {
  const rawHash = window.location.hash.replace(/^#/, "");
  const hashParams = new URLSearchParams(rawHash);
  const hashSession = hashParams.get("session");
  const hashPkg = hashParams.get("pkg");
  const hashView = hashParams.get("view");
  const hashStep = hashParams.get("step");

  const searchParams = new URLSearchParams(window.location.search);
  const querySession = searchParams.get("session");
  const queryPkg = searchParams.get("pkg");
  const pathMatch = window.location.pathname.match(
    /^\/sessions?\/([A-Za-z0-9_-]+)(?:\/(package|graph|investigate))?/
  );

  const sessionId = (pathMatch ? pathMatch[1] : null) || hashSession || querySession;
  const pathView = pathMatch?.[2] || null;
  const deepView = VALID_DEEP_VIEWS.has(pathView)
    ? pathView
    : VALID_DEEP_VIEWS.has(hashView)
    ? hashView
    : null;
  const step = VALID_STEPS.has(hashStep) ? hashStep : "explain";

  let view = "dashboard";
  if (hashView === "upload") view = "upload";
  else if (deepView) view = "deepdive";

  return {
    sessionId,
    view,
    pkg: queryPkg || hashPkg || null,
    deepView,
    step,
  };
}

function buildRouteHash({ sessionId, view = "dashboard", pkg = null, deepView = null, step = null }) {
  if (!sessionId) return "";
  const params = new URLSearchParams();
  params.set("session", sessionId);
  if (view === "upload") {
    params.set("view", "upload");
    return `#${params.toString()}`;
  }
  if (view === "deepdive" && deepView && VALID_DEEP_VIEWS.has(deepView)) {
    if (pkg) params.set("pkg", pkg);
    params.set("view", deepView);
    if (deepView === "investigate") {
      params.set("step", VALID_STEPS.has(step) ? step : "explain");
    }
    return `#${params.toString()}`;
  }
  params.set("view", "findings");
  return `#${params.toString()}`;
}

function writeRouteToLocation(route, { replace = false } = {}) {
  const nextHash = buildRouteHash(route);
  const nextUrl = `${window.location.pathname}${window.location.search}${nextHash}`;
  const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  if (currentUrl === nextUrl) return;
  if (replace) {
    window.history.replaceState(route, "", nextUrl);
  } else {
    window.history.pushState(route, "", nextUrl);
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
  const navStateRef = useRef({
    view: "upload",
    deepDiveTab: "package",
    selectedNodeId: null,
    activeMode: "explain",
  });
  const cacheRef = useRef({});

  const [session, setSession] = useState(null);
  const [view, setView] = useState("upload"); // "upload" | "dashboard" | "deepdive"
  const [deepDiveTab, setDeepDiveTab] = useState("package"); // "package" | "graph" | "investigate"
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [activeMode, setActiveMode] = useState("explain");
  const [graphFocusTrigger, setGraphFocusTrigger] = useState(0);

  const [packageFilter, setPackageFilter] = useState("All");
  const [packageSearch, setPackageSearch] = useState("");

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState(null);

  const [investigationCache, setInvestigationCache] = useState({});
  const [loadingInvKeys, setLoadingInvKeys] = useState({});
  const [invErrors, setInvErrors] = useState({});

  const [verifications, setVerifications] = useState({});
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

  useEffect(() => {
    sessionRef.current = session;
  }, [session]);

  useEffect(() => {
    navStateRef.current = { view, deepDiveTab, selectedNodeId, activeMode };
  }, [view, deepDiveTab, selectedNodeId, activeMode]);

  useEffect(() => {
    cacheRef.current = investigationCache;
  }, [investigationCache]);

  const rememberSession = useCallback((sess) => {
    try {
      localStorage.setItem(ACTIVE_SESSION_STORAGE_KEY, sess.session_id);
    } catch {
      // Ignore storage errors
    }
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
      const activeSession = sessionOverride || sessionRef.current;
      if (!activeSession || !pkgName) return;

      const key = `${activeSession.session_id}::${pkgName}::${mode}`;
      if (!force && cacheRef.current[key]) {
        setInvErrors((prev) => {
          if (!prev[key]) return prev;
          const next = { ...prev };
          delete next[key];
          return next;
        });
        return;
      }

      setLoadingInvKeys((prev) => ({ ...prev, [key]: true }));
      setInvErrors((prev) => {
        if (!prev[key]) return prev;
        const next = { ...prev };
        delete next[key];
        return next;
      });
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
        setInvErrors((prev) => ({
          ...prev,
          [key]: err.message || "Failed to query investigation API",
        }));
      } finally {
        setLoadingInvKeys((prev) => {
          const next = { ...prev };
          delete next[key];
          return next;
        });
      }
    },
    [appendTrail]
  );

  const triggerStepInvestigations = useCallback(
    (pkgName, mode, sessionOverride = null) => {
      if (!pkgName) return;
      runInvestigation(pkgName, mode, false, sessionOverride);
      if (mode === "challenge") {
        runInvestigation(pkgName, "explain", false, sessionOverride);
      }
    },
    [runInvestigation]
  );

  const navigateTo = useCallback(
    (patch, { replace = false } = {}) => {
      const activeSession = sessionRef.current;
      const curr = navStateRef.current;
      const nextView = patch.view !== undefined ? patch.view : curr.view;
      const nextTab = patch.deepDiveTab !== undefined ? patch.deepDiveTab : curr.deepDiveTab;
      const nextNodeId =
        patch.selectedNodeId !== undefined ? patch.selectedNodeId : curr.selectedNodeId;
      const nextMode = patch.activeMode !== undefined ? patch.activeMode : curr.activeMode;

      navStateRef.current = {
        view: nextView,
        deepDiveTab: nextTab,
        selectedNodeId: nextNodeId,
        activeMode: nextMode,
      };

      setView(nextView);
      setDeepDiveTab(nextTab);
      setSelectedNodeId(nextNodeId);
      setActiveMode(nextMode);

      if (activeSession) {
        const node =
          nextNodeId && nextNodeId !== ROOT_NODE_ID
            ? activeSession.tree?.nodes?.find((n) => n.id === nextNodeId) || null
            : null;
        writeRouteToLocation(
          {
            sessionId: activeSession.session_id,
            view: nextView,
            pkg: nextView === "deepdive" ? node?.name || null : null,
            deepView: nextView === "deepdive" ? nextTab : null,
            step: nextView === "deepdive" && nextTab === "investigate" ? nextMode : null,
          },
          { replace }
        );
        if (nextView === "deepdive" && nextTab === "investigate" && node) {
          triggerStepInvestigations(node.name, nextMode, activeSession);
        }
      }
    },
    [triggerStepInvestigations]
  );

  const hydrateSession = useCallback(
    (sess, originLabel = "scan", routeOverrides = {}) => {
      sessionRef.current = sess;
      setSession(sess);
      setVerifications(buildVerificationMap(sess.verifications || []));
      setScanError(null);
      setInvErrors({});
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
      const nextView =
        routeOverrides.view === "upload"
          ? "upload"
          : openDeepDive
          ? "deepdive"
          : "dashboard";
      const nextTab = requestedTab || "package";
      const nextStep = VALID_STEPS.has(routeOverrides.step) ? routeOverrides.step : "explain";

      navStateRef.current = {
        view: nextView,
        deepDiveTab: nextTab,
        selectedNodeId: initialId,
        activeMode: nextStep,
      };
      setSelectedNodeId(initialId);
      setActiveMode(nextStep);
      setView(nextView);
      setDeepDiveTab(nextTab);

      writeRouteToLocation(
        {
          sessionId: sess.session_id,
          view: nextView,
          pkg: nextView === "deepdive" ? initialNode?.name || null : null,
          deepView: nextView === "deepdive" ? nextTab : null,
          step: nextView === "deepdive" && nextTab === "investigate" ? nextStep : null,
        },
        { replace: originLabel === "url" }
      );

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

      if (nextView === "deepdive" && nextTab === "investigate" && initialNode) {
        triggerStepInvestigations(initialNode.name, nextStep, sess);
      }
    },
    [rememberSession, triggerStepInvestigations]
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
    async (sessionId, routeOverrides = {}, originLabel = "loaded") => {
      setScanning(true);
      setScanError(null);
      try {
        const data = await getSession(sessionId);
        hydrateSession(data, originLabel, routeOverrides);
      } catch (err) {
        setScanError(err.message || `Session '${sessionId}' not found`);
      } finally {
        setScanning(false);
      }
    },
    [hydrateSession]
  );

  useEffect(() => {
    listSessions()
      .then((serverSessions) => {
        if (!Array.isArray(serverSessions) || serverSessions.length === 0) return;
        setRecentSessions((prev) => {
          const seen = new Set(serverSessions.map((s) => s.session_id));
          return [...serverSessions, ...prev.filter((s) => !seen.has(s.session_id))].slice(0, 8);
        });
      })
      .catch(() => {});

    const route = parseRouteFromLocation();
    if (route.sessionId) {
      handleLoadSessionId(route.sessionId, route, "url");
    }

    const syncFromUrl = () => {
      const next = parseRouteFromLocation();
      if (!next.sessionId) {
        setView("upload");
        navStateRef.current = { ...navStateRef.current, view: "upload" };
        return;
      }

      const currentSess = sessionRef.current;
      if (currentSess && currentSess.session_id === next.sessionId) {
        const matchNode = next.pkg
          ? currentSess.tree?.nodes?.find(
              (n) => n.name.toLowerCase() === next.pkg.toLowerCase()
            )
          : null;
        const nextNodeId = next.pkg
          ? matchNode?.id || navStateRef.current.selectedNodeId
          : next.deepView === "graph"
          ? null
          : navStateRef.current.selectedNodeId;
        const nextView =
          next.view === "upload" ? "upload" : next.deepView ? "deepdive" : "dashboard";
        const nextTab = next.deepView || navStateRef.current.deepDiveTab;
        const nextStep = next.step || "explain";

        navStateRef.current = {
          view: nextView,
          deepDiveTab: nextTab,
          selectedNodeId: nextNodeId,
          activeMode: nextStep,
        };
        setSelectedNodeId(nextNodeId);
        setView(nextView);
        setDeepDiveTab(nextTab);
        setActiveMode(nextStep);

        if (nextView === "deepdive" && nextTab === "investigate" && matchNode) {
          triggerStepInvestigations(matchNode.name, nextStep, currentSess);
        }
      } else {
        handleLoadSessionId(next.sessionId, next, "url");
      }
    };

    window.addEventListener("popstate", syncFromUrl);
    window.addEventListener("hashchange", syncFromUrl);
    return () => {
      window.removeEventListener("popstate", syncFromUrl);
      window.removeEventListener("hashchange", syncFromUrl);
    };
  }, [handleLoadSessionId, triggerStepInvestigations]);

  const selectedNode = useMemo(() => {
    if (!session || !selectedNodeId || selectedNodeId === ROOT_NODE_ID) return null;
    return session.tree?.nodes?.find((n) => n.id === selectedNodeId) || null;
  }, [session, selectedNodeId]);

  const selectedVerification = useMemo(() => {
    if (!selectedNode) return null;
    return getPackageVerification(verifications, selectedNode.name);
  }, [selectedNode, verifications]);

  const selectedStatus = useMemo(() => {
    if (!session || !selectedNode) return null;
    const findingsByPkg = groupFindingsByPackage(session.findings || []);
    const pkgFindings = findingsByPkg.get(String(selectedNode.name).toLowerCase()) || [];
    return classifyPackageStatus(pkgFindings, selectedVerification);
  }, [session, selectedNode, selectedVerification]);

  const handleSelectNode = useCallback(
    (nodeId) => {
      navigateTo({ selectedNodeId: nodeId });
    },
    [navigateTo]
  );

  const handleSwitchDeepDiveTab = useCallback(
    (nextTab) => {
      navigateTo({ view: "deepdive", deepDiveTab: nextTab });
    },
    [navigateTo]
  );

  const handleSelectMode = useCallback(
    (mode) => {
      navigateTo({
        view: "deepdive",
        deepDiveTab: "investigate",
        activeMode: mode,
      });
    },
    [navigateTo]
  );

  const handleSaveVerification = useCallback(
    async (pkgName, status, notes = "") => {
      if (!session || !pkgName) return;
      const res = await verifyPackage({
        session_id: session.session_id,
        package: pkgName,
        status,
        notes,
      });
      const safe = isSafeVerificationStatus(status);
      const key = String(pkgName).toLowerCase();
      setVerifications((prev) => ({
        ...prev,
        [key]: {
          package: pkgName,
          status,
          decision: safe ? "verified_safe" : status,
          notes,
          updated_at: res?.updated_at || new Date().toISOString(),
        },
      }));
      setDossierReport(null);
      appendTrail({
        mode: "verify",
        package: pkgName,
        nodeId: session.tree?.nodes?.find((n) => n.name === pkgName)?.id || null,
        summary: `Verified ${pkgName}: ${status}${notes ? ` (${notes})` : ""}`,
      });
    },
    [session, appendTrail]
  );

  const handleOpenPackageByName = useCallback(
    (pkgName) => {
      if (!session || !pkgName) return;
      const node =
        session.tree?.nodes?.find(
          (n) => n.name.toLowerCase() === String(pkgName).toLowerCase()
        ) || null;
      const targetId = node ? node.id : pickInitialNodeId(session);
      navigateTo({
        view: "deepdive",
        deepDiveTab: "package",
        selectedNodeId: targetId,
        activeMode: "explain",
      });
    },
    [session, navigateTo]
  );

  const handleOpenFinding = useCallback(
    (finding) => {
      handleOpenPackageByName(finding?.package);
    },
    [handleOpenPackageByName]
  );

  const handleOpenTopology = useCallback(() => {
    if (!session) return;
    const targetId = selectedNodeId || pickInitialNodeId(session);
    navigateTo({
      view: "deepdive",
      deepDiveTab: "graph",
      selectedNodeId: targetId,
    });
  }, [session, selectedNodeId, navigateTo]);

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
      const patch = {};
      if (entry.nodeId) patch.selectedNodeId = entry.nodeId;
      if (entry.mode === "explain" || entry.mode === "challenge" || entry.mode === "verify") {
        patch.view = "deepdive";
        patch.deepDiveTab = "investigate";
        patch.activeMode = entry.mode;
      }
      navigateTo(patch);
    },
    [navigateTo]
  );

  if (!session || view === "upload") {
    return (
      <ManifestUploadView
        onUploadFile={handleUploadFile}
        onLoadSessionId={handleLoadSessionId}
        recentSessions={recentSessions}
        hasSession={Boolean(session)}
        onBackToFindings={() => navigateTo({ view: "dashboard" })}
        scanning={scanning}
        error={scanError}
      />
    );
  }

  return (
    <div className="flex h-screen w-full flex-col overflow-hidden bg-[#070A10] text-[15px] text-[#F8FAFC]">
      {/* Consistent Top Workspace Header */}
      <header className="relative z-20 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-white/[0.08] bg-[#0E1420] px-5 print:hidden">
        <div className="flex min-w-0 items-center gap-4">
          <button
            type="button"
            onClick={() => navigateTo({ view: "upload" })}
            className="shrink-0 text-left focus:outline-none"
            title="Return to landing & scanner"
          >
            <BrandLockup size="header" />
          </button>

          <div className="hidden h-5 w-px bg-white/[0.1] md:block" />

          <div className="hidden min-w-0 items-center gap-2 text-[13px] md:flex">
            <span className="truncate font-mono text-[#F8FAFC]">{session.filename}</span>
            <span className="rounded border border-white/[0.1] bg-[#070A10] px-2 py-0.5 font-mono text-[11px] text-[#94A3B8]">
              {session.ecosystem}
            </span>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          {view === "deepdive" && (
            <button
              type="button"
              onClick={() => navigateTo({ view: "dashboard" })}
              className="rounded-lg border border-white/[0.1] bg-[#070A10] px-3 py-1.5 text-[13px] font-medium text-[#F8FAFC] transition-colors hover:bg-[#151D2E]"
            >
              Back to findings
            </button>
          )}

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
            className="rounded-lg border border-white/[0.1] bg-[#070A10] px-3 py-1.5 text-[13px] font-medium text-[#F8FAFC] transition-colors hover:bg-[#151D2E] disabled:opacity-50"
          >
            {scanning ? "Scanning..." : "Upload manifest"}
          </button>

          <button
            type="button"
            onClick={handleOpenDossier}
            className="rounded-lg bg-[#10B981] px-3.5 py-1.5 text-[13px] font-semibold text-[#04100B] transition-colors hover:bg-[#34D399]"
          >
            Audit dossier
          </button>
        </div>
      </header>

      {view === "dashboard" ? (
        <div className="flex min-h-0 flex-1 flex-col overflow-y-auto print:hidden">
          <main className="flex-1">
            <FindingsDashboard
              session={session}
              verifications={verifications}
              onBackToUpload={() => navigateTo({ view: "upload" })}
              onOpenFinding={handleOpenFinding}
              onOpenPackageByName={handleOpenPackageByName}
              onOpenTopology={handleOpenTopology}
            />
          </main>
          <footer className="mx-auto flex w-full max-w-5xl items-center justify-between border-t border-white/[0.08] px-6 py-4 text-[12px] text-[#94A3B8]">
            <span>
              {session.filename} · {session.ecosystem}
            </span>
            <span>TraceGuard Security Audit</span>
          </footer>
        </div>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden print:hidden">
          {/* Sub-header Bar */}
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-white/[0.08] bg-[#070A10] px-5 py-2.5">
            <div className="inline-flex rounded-lg border border-white/[0.08] bg-[#0E1420] p-0.5">
              {DEEP_DIVE_TABS.map((tab) => {
                const isActive = deepDiveTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => handleSwitchDeepDiveTab(tab.id)}
                    className={`rounded-md px-4 py-1.5 text-[13px] transition-colors ${
                      isActive
                        ? "bg-[#10B981] font-semibold text-[#04100B]"
                        : "font-medium text-[#94A3B8] hover:text-[#F8FAFC]"
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-3 rounded-lg border border-white/[0.08] bg-[#0E1420] px-3 py-1.5 text-[13px]">
              {selectedNode && selectedStatus ? (
                <>
                  <span
                    style={{ backgroundColor: selectedStatus.color }}
                    className="h-2.5 w-2.5 shrink-0 rounded-full"
                  />
                  <span className="max-w-[180px] truncate font-medium text-[#F8FAFC]">
                    {selectedNode.name}
                  </span>
                  <span className="font-mono text-[12px] text-[#94A3B8]">
                    {selectedNode.version}
                  </span>
                  {selectedVerification && (
                    <span className="rounded bg-[#22C55E]/15 px-1.5 py-0.5 text-[11px] font-semibold text-[#4ADE80]">
                      ✓ Verified
                    </span>
                  )}
                </>
              ) : (
                <span className="text-[#94A3B8]">No package selected</span>
              )}
              <button
                type="button"
                onClick={() => handleSwitchDeepDiveTab("package")}
                className="border-l border-white/[0.1] pl-3 text-[12px] font-medium text-[#34D399] hover:text-[#6EE7B7]"
              >
                Change
              </button>
            </div>
          </div>

          {/* Three Views Container (Graph stays mounted to preserve viewport) */}
          <div className="relative min-h-0 flex-1 overflow-hidden">
            {/* VIEW 2: GRAPH */}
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
                onBackToPackage={() => handleSwitchDeepDiveTab("package")}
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
                  onBackToFindings={() => navigateTo({ view: "dashboard" })}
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
                    loadingKeys={loadingInvKeys}
                    errors={invErrors}
                    onRunInvestigation={runInvestigation}
                    onSaveVerification={handleSaveVerification}
                    verification={selectedVerification}
                    onBackToGraph={() => handleSwitchDeepDiveTab("graph")}
                    onPackageDetails={() => handleSwitchDeepDiveTab("package")}
                    onBackToFindings={() => navigateTo({ view: "dashboard" })}
                  />

                  <EvidenceTrailBar
                    session={session}
                    trail={trail}
                    investigatedPackagesCount={investigatedPackagesCount}
                    isInvestigating={Object.keys(loadingInvKeys).length > 0}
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
