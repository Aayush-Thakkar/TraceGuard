import { useRef, useState } from "react";
import { IS_MOCK_MODE } from "../api";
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

export function ManifestUploadView({
  onUploadFile,
  onLoadSessionId,
  recentSessions,
  scanning,
  error,
}) {
  const inputRef = useRef(null);
  const [dragActive, setDragActive] = useState(false);
  const [sessionInput, setSessionInput] = useState("");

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

  const handleSessionSubmit = (e) => {
    e.preventDefault();
    const trimmed = sessionInput.trim();
    if (!trimmed || scanning) return;
    onLoadSessionId(trimmed);
  };

  return (
    <div className="flex min-h-screen flex-col justify-between bg-[#0B0D14] px-6 py-10 text-[15px] text-[#F1F5F9]">
      <main className="mx-auto my-auto w-full max-w-[960px]">
        {/* Hero with single optional soft blurred glow behind logo & heading only */}
        <div className="relative mb-10 flex flex-col items-center">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute left-1/2 top-1/2 h-[260px] w-[520px] -translate-x-1/2 -translate-y-1/2 blur-[140px]"
            style={{
              background:
                "radial-gradient(ellipse at center, rgba(255, 107, 44, 0.35) 0%, rgba(229, 56, 59, 0.25) 55%, rgba(11, 13, 20, 0) 100%)",
            }}
          />

          <div className="relative z-10 flex flex-col items-center">
            <BrandLockup size="hero" />
            <h1 className="mt-6 text-center text-[24px] font-medium tracking-tight text-[#F1F5F9]">
              {scanning ? "Scanning manifest..." : "Upload a dependency manifest"}
            </h1>
            <p className="mt-2 max-w-xl text-center text-[15px] text-[#9AA7BD]">
              Inspect direct and transitive packages, reachability, and security signals across{" "}
              <span className="font-mono text-[14px] text-[#F1F5F9]">package-lock.json</span> and{" "}
              <span className="font-mono text-[14px] text-[#F1F5F9]">requirements.txt</span>.
            </p>
          </div>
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
          className={`flex cursor-pointer flex-col items-center justify-center rounded border px-6 py-10 text-center transition-colors ${
            dragActive
              ? "border-[#FF6B2C] bg-[#2A3547]"
              : "border-[#384152] bg-[#1E2837] hover:bg-[#2A3547]"
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".json,.txt,application/json,text/plain"
            className="hidden"
            onChange={(e) => handleFiles(e.target.files)}
          />
          <p className="text-[15px] text-[#F1F5F9]">
            {scanning
              ? "Parsing dependency tree and enriching advisories..."
              : "Drop package-lock.json or requirements.txt here"}
          </p>
          <p className="mt-1.5 text-[13px] text-[#9AA7BD]">
            or click to browse a file from disk
          </p>
          <span className="mt-5 inline-block rounded bg-[#FF6B2C] px-4 py-2 text-[14px] font-semibold text-[#131928] transition-colors hover:bg-[#FF8A57]">
            {scanning ? "Scanning..." : "Select manifest file"}
          </span>
        </div>

        {error && (
          <div className="mt-4 rounded border border-[#E5383B]/50 bg-[#1E2837] px-4 py-3 text-[14px] text-[#E5383B]">
            {error}
          </div>
        )}

        {/* Reference Manifests & Resume Session */}
        <div className="mt-8 grid grid-cols-1 gap-6 md:grid-cols-2">
          <div>
            <h2 className="mb-3 text-[15px] font-medium text-[#F1F5F9]">
              Sample manifests
            </h2>
            <div className="space-y-2.5">
              {DEMO_MANIFESTS.map((demo) => (
                <button
                  key={demo.id}
                  type="button"
                  disabled={scanning}
                  onClick={() => handleDemo(demo)}
                  className="flex w-full flex-col rounded border border-[#384152] bg-[#1E2837] px-4 py-3 text-left transition-colors hover:bg-[#2A3547] disabled:opacity-50"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[14px] font-medium text-[#F1F5F9]">
                      {demo.label}
                    </span>
                    <span className="rounded border border-[#384152] px-2 py-0.5 font-mono text-[12px] text-[#9AA7BD]">
                      {demo.ecosystem}
                    </span>
                  </div>
                  <p className="mt-1 text-[13px] text-[#9AA7BD]">{demo.description}</p>
                </button>
              ))}
            </div>
          </div>

          <div>
            <h2 className="mb-3 text-[15px] font-medium text-[#F1F5F9]">
              Resume session
            </h2>
            <form onSubmit={handleSessionSubmit} className="flex gap-2">
              <input
                type="text"
                value={sessionInput}
                onChange={(e) => setSessionInput(e.target.value)}
                placeholder="Enter session ID..."
                className="min-w-0 flex-1 rounded border border-[#384152] bg-[#1E2837] px-3.5 py-2 font-mono text-[14px] text-[#F1F5F9] placeholder-[#9AA7BD] focus:border-[#FF6B2C] focus:outline-none"
              />
              <button
                type="submit"
                disabled={scanning || !sessionInput.trim()}
                className="rounded bg-[#FF6B2C] px-4 py-2 text-[14px] font-semibold text-[#131928] transition-colors hover:bg-[#FF8A57] disabled:opacity-40"
              >
                Load
              </button>
            </form>

            {recentSessions.length > 0 && (
              <div className="mt-4 rounded border border-[#384152] bg-[#1E2837] p-3">
                <div className="mb-2 text-[12px] font-medium text-[#9AA7BD]">
                  Recent sessions
                </div>
                <div className="space-y-1">
                  {recentSessions.slice(0, 4).map((item) => (
                    <button
                      key={item.session_id}
                      type="button"
                      onClick={() => onLoadSessionId(item.session_id)}
                      className="flex w-full items-center justify-between rounded px-2.5 py-1.5 text-left text-[13px] transition-colors hover:bg-[#2A3547]"
                    >
                      <span className="truncate text-[#F1F5F9]">
                        {item.filename} ({item.ecosystem})
                      </span>
                      <span className="shrink-0 font-mono text-[12px] text-[#9AA7BD]">
                        {item.session_id}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </main>

      <footer className="mx-auto mt-10 flex w-full max-w-[960px] items-center justify-between border-t border-[#384152] pt-4 text-[12px] text-[#9AA7BD]">
        <span>Supports requirements.txt and package-lock.json</span>
        {IS_MOCK_MODE && <span className="text-[12px] text-[#9AA7BD]">Demo data</span>}
      </footer>
    </div>
  );
}
