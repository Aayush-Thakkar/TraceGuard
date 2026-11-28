import { useState } from "react";
import { normalizeType } from "../utils/topology";

export function EvidenceTrailBar({
  session,
  trail,
  investigatedPackagesCount,
  isInvestigating,
  onSelectTrailEntry,
}) {
  const [collapsed, setCollapsed] = useState(false);

  const nodes = session?.tree?.nodes || [];
  const findings = session?.findings || [];
  const cveCount = findings.filter((f) => normalizeType(f.type) === "CVE").length;
  const typoCount = findings.filter((f) => normalizeType(f.type) === "TYPOSQUAT").length;
  const outdatedCount = findings.filter((f) => normalizeType(f.type) === "OUTDATED").length;

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-xl border border-white/[0.08] bg-[#0E1420]">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.08] px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-4 text-[12px] text-[#94A3B8]">
          <span className="font-semibold text-[#F8FAFC]">Evidence trail</span>
          <span className="flex items-center gap-1.5 text-[#F8FAFC]">
            <span
              className={`h-2 w-2 rounded-full ${
                isInvestigating ? "bg-[#F59E0B]" : "bg-[#22C55E]"
              }`}
            />
            {isInvestigating ? "Investigating" : "Ready"}
          </span>
          <span>{nodes.length} packages</span>
          <span className={cveCount > 0 ? "text-[#EF4444]" : ""}>
            {cveCount} CVE
          </span>
          <span className={typoCount > 0 ? "text-[#F59E0B]" : ""}>
            {typoCount} Typosquat
          </span>
          <span className={outdatedCount > 0 ? "text-[#38BDF8]" : ""}>
            {outdatedCount} Outdated
          </span>
          <span>{investigatedPackagesCount} investigated</span>
        </div>

        <button
          type="button"
          onClick={() => setCollapsed((v) => !v)}
          className="text-[12px] font-medium text-[#94A3B8] hover:text-[#F8FAFC]"
        >
          {collapsed ? "Show trail" : "Hide trail"}
        </button>
      </div>

      {!collapsed && (
        <div className="min-h-[150px] flex-1 overflow-y-auto bg-[#070A10]/60 px-4 py-2.5">
          {trail.length === 0 ? (
            <div className="py-3 text-[13px] text-[#94A3B8]">
              No investigation events recorded yet.
            </div>
          ) : (
            <div className="space-y-1.5">
              {trail.map((entry) => {
                const modeColor =
                  entry.mode === "challenge"
                    ? "#F59E0B"
                    : entry.mode === "verify"
                    ? "#22C55E"
                    : entry.mode === "explain"
                    ? "#22D3EE"
                    : "#94A3B8";

                return (
                  <button
                    key={entry.id}
                    type="button"
                    onClick={() => onSelectTrailEntry(entry)}
                    className="flex w-full items-baseline gap-3 rounded-lg px-2.5 py-1.5 text-left transition-colors hover:bg-[#151D2E]"
                  >
                    <span className="shrink-0 font-mono text-[12px] text-[#64748B]">
                      {entry.timestamp}
                    </span>
                    <span
                      style={{ color: modeColor }}
                      className="w-[78px] shrink-0 text-[12px] font-semibold capitalize"
                    >
                      {entry.mode}
                    </span>
                    <span className="w-[100px] shrink-0 truncate font-mono text-[13px] text-[#F8FAFC] sm:w-[150px]">
                      {entry.package}
                    </span>
                    <span className="min-w-0 flex-1 truncate text-[13px] text-[#94A3B8]">
                      {entry.summary}
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
