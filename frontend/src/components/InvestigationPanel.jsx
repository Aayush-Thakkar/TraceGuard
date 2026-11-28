import { ROOT_NODE_ID } from "../utils/topology";

const MODES = [
  {
    id: "explain",
    label: "Explain",
    subtitle: "Grounded threat mechanics & advisory breakdown",
    disabled: false,
  },
  {
    id: "challenge",
    label: "Challenge",
    subtitle: "Adversarial reachability & false-positive audit",
    disabled: false,
  },
  {
    id: "verify",
    label: "Verify",
    subtitle: "Verification checkpoints (disabled)",
    disabled: true,
  },
];

export function InvestigationPanel({
  session,
  selectedNode,
  activeMode,
  onSelectMode,
  investigationCache,
  loadingKey,
  error,
  onRunInvestigation,
  onBackToGraph,
  onPackageDetails,
}) {
  const pkgName = selectedNode && selectedNode.id !== ROOT_NODE_ID ? selectedNode.name : null;
  const cacheKey = pkgName ? `${session.session_id}::${pkgName}::${activeMode}` : null;
  const result = cacheKey ? investigationCache[cacheKey] : null;
  const isLoading = Boolean(cacheKey && loadingKey === cacheKey);

  const activeModeMeta = MODES.find((m) => m.id === activeMode) || MODES[0];

  return (
    <div className="w-full">
      {/* Navigation Links Above Panel */}
      <div className="mb-3 flex flex-wrap items-center gap-4 text-[13px]">
        <button
          type="button"
          onClick={onBackToGraph}
          className="text-[#9AA7BD] transition-colors hover:text-[#FF6B2C]"
        >
          ← Back to graph
        </button>
        <button
          type="button"
          onClick={onPackageDetails}
          className="text-[#9AA7BD] transition-colors hover:text-[#FF6B2C]"
        >
          Package details
        </button>
      </div>

      {/* Main Investigation Card */}
      <section className="flex flex-col rounded border border-[#384152] bg-[#1E2837]">
        {/* Header */}
        <div className="border-b border-[#384152] px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 items-baseline gap-2.5">
              <h2 className="truncate text-[18px] font-medium text-[#F1F5F9]">
                {pkgName ? pkgName : "No package selected"}
              </h2>
              {selectedNode && pkgName && (
                <span className="shrink-0 font-mono text-[14px] text-[#9AA7BD]">
                  {selectedNode.version}
                </span>
              )}
            </div>

            {pkgName && (
              <button
                type="button"
                onClick={() => onRunInvestigation(pkgName, activeMode, true)}
                disabled={isLoading}
                className="rounded border border-[#384152] bg-[#131928] px-3 py-1.5 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:bg-[#2A3547] hover:text-[#F1F5F9] disabled:opacity-40"
              >
                {isLoading ? "Running..." : "Re-run"}
              </button>
            )}
          </div>

          {/* Explain / Challenge / Verify (disabled) Tabs */}
          <div className="mt-3.5 grid grid-cols-3 gap-2">
            {MODES.map((m) => {
              const active = activeMode === m.id && !m.disabled;
              return (
                <button
                  key={m.id}
                  type="button"
                  disabled={m.disabled}
                  onClick={() => !m.disabled && onSelectMode(m.id)}
                  title={m.disabled ? "Verify mode is disabled" : undefined}
                  className={`rounded border px-3 py-2 text-[14px] transition-colors ${
                    m.disabled
                      ? "cursor-not-allowed border-[#384152] bg-[#131928] font-medium text-[#9AA7BD]/40"
                      : active
                      ? "border-[#FF6B2C] bg-[#FF6B2C] font-semibold text-[#131928]"
                      : "border-[#384152] bg-[#131928] font-medium text-[#9AA7BD] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
                  }`}
                >
                  {m.label}
                </button>
              );
            })}
          </div>
          <p className="mt-2.5 text-[13px] text-[#9AA7BD]">{activeModeMeta.subtitle}</p>
        </div>

        {/* Body */}
        <div className="p-5">
          {!pkgName ? (
            <div className="rounded border border-[#384152] bg-[#131928] p-4">
              <p className="text-[15px] leading-relaxed text-[#9AA7BD]">
                Select any package node in Package or Graph view to examine{" "}
                <span className="text-[#F1F5F9]">Explain</span> or{" "}
                <span className="text-[#F1F5F9]">Challenge</span> analysis.
              </p>
            </div>
          ) : isLoading && !result ? (
            <div className="space-y-3 rounded border border-[#384152] bg-[#131928] p-4">
              <div className="text-[14px] text-[#FF6B2C]">
                Running {activeModeMeta.label} analysis...
              </div>
              <div className="h-2.5 w-4/5 rounded bg-[#2A3547]" />
              <div className="h-2.5 w-3/5 rounded bg-[#2A3547]" />
            </div>
          ) : error ? (
            <div className="rounded border border-[#E5383B]/50 bg-[#131928] p-4">
              <div className="text-[13px] font-medium text-[#E5383B]">
                Investigation error
              </div>
              <p className="mt-1 text-[15px] text-[#F1F5F9]">{error}</p>
              <button
                type="button"
                onClick={() => onRunInvestigation(pkgName, activeMode, true)}
                className="mt-3 rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
              >
                Retry
              </button>
            </div>
          ) : !result ? (
            <div className="rounded border border-[#384152] bg-[#131928] p-4">
              <p className="text-[15px] text-[#9AA7BD]">
                No {activeModeMeta.label} output yet for {pkgName}.
              </p>
              <button
                type="button"
                onClick={() => onRunInvestigation(pkgName, activeMode, true)}
                className="mt-3 rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
              >
                Run {activeModeMeta.label}
              </button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="rounded border border-[#384152] border-l-2 border-l-[#FF6B2C] bg-[#131928] p-4">
                <div className="text-[12px] font-medium text-[#9AA7BD]">
                  {activeModeMeta.label} verdict
                </div>
                <p className="mt-2 text-[15px] leading-relaxed text-[#F1F5F9]">
                  {result.verdict}
                </p>
              </div>

              <div>
                <div className="mb-2 text-[12px] font-medium text-[#9AA7BD]">
                  Evidence ({(result.evidence || []).length})
                </div>
                <div className="space-y-2">
                  {(result.evidence || []).map((item, idx) => (
                    <div
                      key={idx}
                      className="rounded border border-[#384152] bg-[#131928] px-4 py-3"
                    >
                      <div className="flex items-start gap-3">
                        <span className="mt-0.5 shrink-0 font-mono text-[12px] text-[#9AA7BD]">
                          {String(idx + 1).padStart(2, "0")}
                        </span>
                        <p className="text-[15px] leading-relaxed text-[#F1F5F9]">
                          {item}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
