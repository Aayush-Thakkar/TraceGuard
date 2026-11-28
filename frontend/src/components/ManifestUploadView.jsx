import { useRef, useState } from "react";
import { BrandLockup } from "./BrandLockup";

const DEMO_MANIFESTS = [
  {
    id: "unreachable-lodash",
    label: "unreachable-lodash",
    filename: "package-lock.json",
    ecosystem: "npm",
    description: "Transitive devDependency lodash@4.17.15 CVE under mocha vs direct express.",
    content: JSON.stringify(
      {
        name: "traceguard-demo-unreachable-lodash",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": {
            name: "traceguard-demo-unreachable-lodash",
            version: "1.0.0",
            dependencies: { express: "^4.21.1" },
            devDependencies: { mocha: "^10.2.0" },
          },
          "node_modules/express": {
            version: "4.21.1",
            dependencies: { accepts: "~1.3.8", cookie: "0.7.1" },
          },
          "node_modules/accepts": { version: "1.3.8" },
          "node_modules/cookie": { version: "0.7.1" },
          "node_modules/mocha": {
            version: "10.2.0",
            dev: true,
            dependencies: { lodash: "4.17.15" },
          },
          "node_modules/lodash": { version: "4.17.15", dev: true },
        },
      },
      null,
      2
    ),
  },
  {
    id: "typosquat-crossenv",
    label: "typosquat-crossenv",
    filename: "package-lock.json",
    ecosystem: "npm",
    description: "Supply-chain typosquat 'crossenv' alongside legitimate 'cross-env'.",
    content: JSON.stringify(
      {
        name: "traceguard-demo-typosquat",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": {
            name: "traceguard-demo-typosquat",
            version: "1.0.0",
            dependencies: {
              "cross-env": "^7.0.3",
              crossenv: "^1.0.1",
              dotenv: "^16.4.5",
            },
          },
          "node_modules/cross-env": {
            version: "7.0.3",
            dependencies: { "cross-spawn": "^7.0.1" },
          },
          "node_modules/cross-spawn": { version: "7.0.3" },
          "node_modules/crossenv": { version: "1.0.1" },
          "node_modules/dotenv": { version: "16.4.5" },
        },
      },
      null,
      2
    ),
  },
  {
    id: "outdated-python",
    label: "outdated-python",
    filename: "requirements.txt",
    ecosystem: "pypi",
    description: "Pinned Python manifest with requests==2.25.0 and urllib3==1.26.4 CVEs.",
    content: [
      "fastapi==0.115.0",
      "pydantic==2.9.2",
      "requests==2.25.0",
      "urllib3==1.26.4",
      "uvicorn==0.32.0",
      "",
    ].join("\n"),
  },
];

const CAPABILITIES = [
  {
    step: "01",
    title: "Reachability-First Triage",
    description:
      "Separate production-reachable vulnerabilities from isolated dev-only or unreached transitive dependencies before scheduling emergency upgrades.",
    accent: "text-[#10B981] border-[#10B981]/25 bg-[#10B981]/10",
  },
  {
    step: "02",
    title: "Typosquat & Advisory Signals",
    description:
      "Cross-reference npm and PyPI manifests against OSV advisories, registry metadata, and edit-distance typosquat heuristics in one pass.",
    accent: "text-[#22D3EE] border-[#22D3EE]/25 bg-[#22D3EE]/10",
  },
  {
    step: "03",
    title: "Developer Sign-Off & Dossier",
    description:
      "Challenge reachability assumptions, record verifiable engineering sign-offs with audit notes, and export Markdown, JSON, or PDF dossiers.",
    accent: "text-[#22C55E] border-[#22C55E]/25 bg-[#22C55E]/10",
  },
];

const WORKFLOW_STEPS = [
  {
    num: "1",
    name: "Ingest manifest",
    detail: "Drop a package-lock.json or requirements.txt file. TraceGuard resolves direct and transitive dependency edges into an interactive DAG.",
  },
  {
    num: "2",
    name: "Trace exposure paths",
    detail: "Inspect flagged nodes, isolate risk paths on the topology canvas, and distinguish dev-only noise from active runtime paths.",
  },
  {
    num: "3",
    name: "Verify & sign off",
    detail: "Run Explain and Challenge checks, save a formal developer verification decision, and see verified status across the dashboard and dossier.",
  },
];

export function ManifestUploadView({
  onUploadFile,
  onLoadSessionId,
  recentSessions,
  hasSession = false,
  onBackToFindings,
  scanning,
  error,
}) {
  const inputRef = useRef(null);
  const scannerRef = useRef(null);
  const [dragActive, setDragActive] = useState(false);

  const handleFiles = (files) => {
    if (!files || files.length === 0 || scanning) return;
    onUploadFile(files[0]);
  };

  const handleDemo = (demo) => {
    if (scanning) return;
    const blob = new Blob([demo.content], {
      type: demo.filename.endsWith(".json") ? "application/json" : "text/plain",
    });
    const file = new File([blob], demo.filename, { type: blob.type });
    onUploadFile(file);
  };

  const scrollToScanner = () => {
    scannerRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
  };

  return (
    <div className="relative flex min-h-screen flex-col bg-[#070A10] text-[15px] text-[#F8FAFC]">
      {/* Subtle top-edge radial ambient light */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-[480px] opacity-60"
        style={{
          background:
            "radial-gradient(ellipse 70% 55% at 50% -10%, rgba(16, 185, 129, 0.16), rgba(34, 211, 238, 0.06) 55%, transparent 100%)",
        }}
      />

      {/* Sticky SaaS Navbar */}
      <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-[#070A10]/85 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-6">
          <a href="#top" className="shrink-0 focus:outline-none">
            <BrandLockup size="header" />
          </a>

          <nav aria-label="Primary" className="hidden items-center gap-7 text-[14px] font-medium text-[#94A3B8] md:flex">
            <a href="#scanner" className="transition-colors hover:text-[#F8FAFC]">
              Scanner
            </a>
            <a href="#capabilities" className="transition-colors hover:text-[#F8FAFC]">
              Capabilities
            </a>
            <a href="#workflow" className="transition-colors hover:text-[#F8FAFC]">
              Workflow
            </a>
          </nav>

          <div className="flex items-center gap-3">
            {hasSession && onBackToFindings && (
              <button
                type="button"
                onClick={onBackToFindings}
                className="rounded-lg border border-white/[0.12] bg-[#0E1420] px-3.5 py-2 text-[13px] font-medium text-[#F8FAFC] transition-colors hover:border-white/25 hover:bg-[#151D2E]"
              >
                Active findings →
              </button>
            )}
            <button
              type="button"
              onClick={() => inputRef.current?.click()}
              disabled={scanning}
              className="rounded-lg bg-[#10B981] px-4 py-2 text-[13px] font-semibold text-[#04100B] transition-colors hover:bg-[#34D399] disabled:opacity-50"
            >
              {scanning ? "Scanning..." : "Scan manifest"}
            </button>
          </div>
        </div>
      </header>

      <main id="top" className="relative z-10 flex-1">
        {/* Hero Section */}
        <section className="mx-auto max-w-6xl px-6 pb-16 pt-12 lg:pb-24 lg:pt-20">
          <div className="grid grid-cols-1 items-start gap-12 lg:grid-cols-12 lg:gap-10">
            {/* Hero Copy */}
            <div className="lg:col-span-6 lg:pt-4">
              <div className="inline-flex items-center gap-2 rounded-full border border-[#10B981]/30 bg-[#10B981]/10 px-3 py-1 text-[12px] font-medium text-[#34D399]">
                <span className="h-1.5 w-1.5 rounded-full bg-[#10B981]" />
                npm &amp; PyPI Supply-Chain Verification
              </div>

              <h1 className="mt-5 text-[36px] font-bold leading-[1.12] tracking-tight text-[#F8FAFC] sm:text-[46px]">
                Know which vulnerabilities actually{" "}
                <span className="bg-gradient-to-r from-[#34D399] to-[#22D3EE] bg-clip-text text-transparent">
                  reach production.
                </span>
              </h1>

              <p className="mt-5 max-w-xl text-[16px] leading-relaxed text-[#94A3B8]">
                TraceGuard parses dependency lockfiles, maps transitive lineage, detects
                supply-chain typosquats, and lets engineers verify reachability and sign
                off findings in an auditable dossier.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-3.5">
                <button
                  type="button"
                  onClick={() => inputRef.current?.click()}
                  disabled={scanning}
                  className="rounded-lg bg-[#10B981] px-5 py-2.5 text-[14px] font-semibold text-[#04100B] transition-colors hover:bg-[#34D399] disabled:opacity-50"
                >
                  {scanning ? "Scanning manifest..." : "Upload manifest file"}
                </button>
                <button
                  type="button"
                  onClick={scrollToScanner}
                  className="rounded-lg border border-white/[0.12] bg-[#0E1420] px-5 py-2.5 text-[14px] font-medium text-[#F8FAFC] transition-colors hover:border-white/25 hover:bg-[#151D2E]"
                >
                  Try sample manifest
                </button>
              </div>
            </div>

            {/* Hero Interactive Scanner Card */}
            <div id="scanner" ref={scannerRef} className="lg:col-span-6">
              <div className="rounded-xl border border-white/[0.1] bg-[#0E1420] p-5 shadow-2xl shadow-black/40">
                <div className="mb-3.5 flex items-center justify-between">
                  <span className="text-[13px] font-semibold text-[#F8FAFC]">
                    Manifest Scanner
                  </span>
                  <span className="rounded border border-white/[0.08] bg-[#070A10] px-2 py-0.5 font-mono text-[11px] text-[#94A3B8]">
                    .json · .txt
                  </span>
                </div>

                {/* Dropzone */}
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragActive(true);
                  }}
                  onDragLeave={() => setDragActive(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragActive(false);
                    handleFiles(e.dataTransfer.files);
                  }}
                  onClick={() => !scanning && inputRef.current?.click()}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      inputRef.current?.click();
                    }
                  }}
                  className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-9 text-center transition-colors ${
                    dragActive
                      ? "border-[#10B981] bg-[#10B981]/10"
                      : "border-[#334155] bg-[#070A10]/70 hover:border-[#10B981]/60 hover:bg-[#151D2E]/60"
                  }`}
                >
                  <input
                    ref={inputRef}
                    type="file"
                    accept=".json,.txt,application/json,text/plain"
                    className="hidden"
                    onChange={(e) => handleFiles(e.target.files)}
                  />
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-white/[0.08] bg-[#0E1420] text-[#10B981]">
                    <svg
                      aria-hidden="true"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.75"
                      className="h-5 w-5"
                    >
                      <path
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        d="M12 16V4m0 0-4 4m4-4 4 4M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"
                      />
                    </svg>
                  </div>
                  <p className="mt-3 text-[15px] font-medium text-[#F8FAFC]">
                    {scanning
                      ? "Parsing dependency graph & advisories..."
                      : "Drop package-lock.json or requirements.txt"}
                  </p>
                  <p className="mt-1 text-[13px] text-[#94A3B8]">
                    or click to select a manifest from your workspace
                  </p>
                </div>

                {error && (
                  <div
                    role="alert"
                    className="mt-3 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 px-3.5 py-2.5 text-[13px] text-[#FCA5A5]"
                  >
                    {error}
                  </div>
                )}

                {/* Sample Manifests */}
                <div className="mt-5">
                  <div className="mb-2.5 flex items-center justify-between">
                    <h2 className="text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Sample manifests
                    </h2>
                    <span className="text-[12px] text-[#94A3B8]">1-click scan</span>
                  </div>
                  <div className="space-y-2">
                    {DEMO_MANIFESTS.map((demo) => (
                      <button
                        key={demo.id}
                        type="button"
                        disabled={scanning}
                        onClick={() => handleDemo(demo)}
                        className="group flex w-full items-start justify-between gap-3 rounded-lg border border-white/[0.07] bg-[#070A10]/60 px-3.5 py-2.5 text-left transition-colors hover:border-[#10B981]/50 hover:bg-[#151D2E] disabled:opacity-50"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[13px] font-medium text-[#F8FAFC] group-hover:text-[#34D399]">
                              {demo.label}
                            </span>
                            <span className="rounded border border-white/[0.08] bg-[#0E1420] px-1.5 py-0.5 font-mono text-[11px] text-[#94A3B8]">
                              {demo.ecosystem}
                            </span>
                          </div>
                          <p className="mt-0.5 truncate text-[12px] text-[#94A3B8]">
                            {demo.description}
                          </p>
                        </div>
                        <span className="mt-1 shrink-0 text-[12px] font-medium text-[#10B981]">
                          Scan →
                        </span>
                      </button>
                    ))}
                  </div>
                </div>

                {/* Recent Scans if present */}
                {recentSessions.length > 0 && (
                  <div className="mt-5 border-t border-white/[0.08] pt-4">
                    <h2 className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Recent scans
                    </h2>
                    <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                      {recentSessions.slice(0, 4).map((item) => (
                        <button
                          key={item.session_id}
                          type="button"
                          disabled={scanning}
                          onClick={() => onLoadSessionId(item.session_id)}
                          className="flex items-center justify-between gap-2 rounded-md border border-white/[0.06] bg-[#070A10]/60 px-3 py-2 text-left text-[12px] transition-colors hover:border-white/20 hover:bg-[#151D2E] disabled:opacity-50"
                        >
                          <span className="truncate font-mono text-[#F8FAFC]">
                            {item.filename}
                          </span>
                          <span className="shrink-0 font-mono text-[11px] text-[#94A3B8]">
                            {item.ecosystem}
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* Capabilities Section */}
        <section
          id="capabilities"
          className="border-t border-white/[0.08] bg-[#0B0F19] py-16 lg:py-20"
        >
          <div className="mx-auto max-w-6xl px-6">
            <div className="max-w-2xl">
              <h2 className="text-[24px] font-semibold tracking-tight text-[#F8FAFC] sm:text-[28px]">
                Built for security review without alert fatigue
              </h2>
              <p className="mt-2.5 text-[15px] leading-relaxed text-[#94A3B8]">
                Flat CVE lists flood teams with unexploitable dev dependencies. TraceGuard
                connects advisories to real dependency paths and human verification.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-5 md:grid-cols-3">
              {CAPABILITIES.map((cap) => (
                <article
                  key={cap.step}
                  className="rounded-xl border border-white/[0.08] bg-[#0E1420] p-6 transition-colors hover:border-white/[0.16]"
                >
                  <span
                    className={`inline-flex rounded-md border px-2.5 py-1 font-mono text-[12px] font-semibold ${cap.accent}`}
                  >
                    {cap.step}
                  </span>
                  <h3 className="mt-4 text-[17px] font-semibold text-[#F8FAFC]">
                    {cap.title}
                  </h3>
                  <p className="mt-2 text-[14px] leading-relaxed text-[#94A3B8]">
                    {cap.description}
                  </p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* Workflow Section */}
        <section id="workflow" className="border-t border-white/[0.08] py-16 lg:py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <h2 className="text-[24px] font-semibold tracking-tight text-[#F8FAFC] sm:text-[28px]">
                  From raw lockfile to verified sign-off
                </h2>
                <p className="mt-2 text-[15px] text-[#94A3B8]">
                  Every investigation ends in a concrete package verdict persisted to your session dossier.
                </p>
              </div>
              <button
                type="button"
                onClick={scrollToScanner}
                className="rounded-lg border border-[#10B981]/40 bg-[#10B981]/10 px-4 py-2 text-[13px] font-medium text-[#34D399] transition-colors hover:bg-[#10B981]/20"
              >
                Start scanning ↑
              </button>
            </div>

            <ol className="mt-10 grid grid-cols-1 gap-5 md:grid-cols-3">
              {WORKFLOW_STEPS.map((step) => (
                <li
                  key={step.num}
                  className="rounded-xl border border-white/[0.08] bg-[#0E1420] p-6"
                >
                  <div className="flex items-center gap-3">
                    <span className="flex h-7 w-7 items-center justify-center rounded-full border border-[#10B981]/40 bg-[#10B981]/15 font-mono text-[12px] font-semibold text-[#34D399]">
                      {step.num}
                    </span>
                    <h3 className="text-[16px] font-semibold text-[#F8FAFC]">
                      {step.name}
                    </h3>
                  </div>
                  <p className="mt-3 text-[14px] leading-relaxed text-[#94A3B8]">
                    {step.detail}
                  </p>
                </li>
              ))}
            </ol>
          </div>
        </section>
      </main>

      <footer className="border-t border-white/[0.08] bg-[#070A10] py-7 text-[13px] text-[#94A3B8]">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6">
          <div className="flex items-center gap-3">
            <BrandLockup size="header" />
            <span className="text-white/20">·</span>
            <span>Dependency reachability &amp; audit verification</span>
          </div>
          <span>Supports npm (package-lock.json) &amp; PyPI (requirements.txt)</span>
        </div>
      </footer>
    </div>
  );
}
