import { useMemo, useState } from "react";
import {
  getSeverityBucket,
  getTypeLabel,
  normalizeType,
  SEVERITY_GROUPS,
} from "../utils/topology";

const FILTER_PILLS = [
  { key: "all", label: "All" },
  { key: "critical", label: "Critical" },
  { key: "high", label: "High" },
  { key: "medium", label: "Medium" },
  { key: "warning", label: "Warning" },
];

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

export function FindingsDashboard({
  session,
  onBackToUpload,
  onOpenFinding,
  onOpenTopology,
}) {
  const [activeFilter, setActiveFilter] = useState("all");

  const nodes = session?.tree?.nodes || [];
  const findings = session?.findings || [];

  const counts = useMemo(() => {
    const map = {
      all: findings.length,
      critical: 0,
      high: 0,
      medium: 0,
      warning: 0,
    };
    for (const f of findings) {
      const bucket = getSeverityBucket(f);
      map[bucket] = (map[bucket] || 0) + 1;
    }
    return map;
  }, [findings]);

  const reachableCount = useMemo(
    () => findings.filter((f) => Boolean(f.reachable)).length,
    [findings]
  );

  const groupedFindings = useMemo(() => {
    const filtered =
      activeFilter === "all"
        ? findings
        : findings.filter((f) => getSeverityBucket(f) === activeFilter);

    return SEVERITY_GROUPS.map((group) => ({
      ...group,
      items: filtered.filter((f) => getSeverityBucket(f) === group.key),
    })).filter((g) => g.items.length > 0);
  }, [findings, activeFilter]);

  return (
    <div className="mx-auto w-full max-w-[960px] px-6 py-8">
      {onBackToUpload && (
        <div className="mb-4">
          <button
            type="button"
            onClick={onBackToUpload}
            className="inline-flex items-center gap-1.5 rounded border border-[#384152] bg-[#1E2837]/80 px-3 py-1.5 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:border-[#4A5670] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
          >
            ← Back to upload
          </button>
        </div>
      )}

      {/* Calm Summary Line + Graph Shortcut */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <p className="text-[15px] text-[#9AA7BD]">
          {nodes.length} packages scanned · {findings.length} findings · {reachableCount} reachable
        </p>
        <button
          type="button"
          onClick={onOpenTopology}
          className="rounded border border-[#384152] bg-[#1E2837] px-3.5 py-1.5 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:bg-[#2A3547]"
        >
          View dependency graph
        </button>
      </div>

      {/* Filter Pills */}
      <div className="mt-5 flex flex-wrap items-center gap-2">
        {FILTER_PILLS.map((pill) => {
          const isActive = activeFilter === pill.key;
          return (
            <button
              key={pill.key}
              type="button"
              onClick={() => setActiveFilter(pill.key)}
              className={`rounded-full border px-3.5 py-1.5 text-[13px] font-medium transition-colors ${
                isActive
                  ? "border-[#FF6B2C] bg-[#FF6B2C] font-semibold text-[#131928]"
                  : "border-[#384152] bg-[#1E2837] text-[#9AA7BD] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
              }`}
            >
              {pill.label} ({counts[pill.key] ?? 0})
            </button>
          );
        })}
      </div>

      {/* Grouped Findings List */}
      <div className="mt-8 space-y-7">
        {findings.length === 0 ? (
          <div className="rounded border border-[#384152] bg-[#1E2837] px-5 py-6">
            <div className="flex items-center gap-2.5 text-[15px] font-medium text-[#F1F5F9]">
              <span className="h-2.5 w-2.5 rounded-full bg-[#22C55E]" />
              No security findings detected
            </div>
            <p className="mt-2 text-[15px] text-[#9AA7BD]">
              All {nodes.length} packages in {session.filename} passed OSV and typosquat checks.
            </p>
          </div>
        ) : groupedFindings.length === 0 ? (
          <div className="rounded border border-[#384152] bg-[#1E2837] px-5 py-6 text-[15px] text-[#9AA7BD]">
            No findings match this severity filter.
          </div>
        ) : (
          groupedFindings.map((group) => (
            <section key={group.key}>
              <div className="mb-3 flex items-center gap-2.5">
                <span
                  style={{ backgroundColor: group.color }}
                  className="h-2.5 w-2.5 rounded-full"
                />
                <h2 className="text-[15px] font-medium text-[#F1F5F9]">
                  {group.label}
                </h2>
              </div>

              <div className="space-y-2.5">
                {group.items.map((finding) => {
                  const typeLabel = getTypeLabel(finding.type);
                  return (
                    <button
                      key={finding.id}
                      type="button"
                      onClick={() => onOpenFinding(finding)}
                      className="flex w-full items-center justify-between gap-4 rounded border border-[#384152] bg-[#1E2837] px-4 py-3.5 text-left transition-colors hover:bg-[#2A3547]"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="text-[15px] font-medium text-[#F1F5F9]">
                            {finding.package}
                          </span>
                          <span className="font-mono text-[13px] text-[#9AA7BD]">
                            {finding.version}
                          </span>
                          <span
                            className={`rounded px-2 py-0.5 text-[12px] font-medium ${getTypeBadgeClasses(
                              finding.type
                            )}`}
                          >
                            {typeLabel}
                          </span>
                        </div>
                        <p className="mt-1 truncate text-[15px] text-[#9AA7BD]">
                          {finding.summary}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-4">
                        {finding.reachable ? (
                          <span className="flex items-center gap-1.5 text-[13px] text-[#FF6B2C]">
                            <span className="h-2 w-2 rounded-full bg-[#FF6B2C]" />
                            Reachable
                          </span>
                        ) : (
                          <span className="text-[13px] text-[#9AA7BD]">
                            Not reachable
                          </span>
                        )}
                        <span
                          aria-hidden="true"
                          className="text-[18px] leading-none text-[#9AA7BD]"
                        >
                          ›
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>
          ))
        )}
      </div>
    </div>
  );
}
