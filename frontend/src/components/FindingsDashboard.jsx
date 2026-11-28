import { useMemo, useState } from "react";
import {
  getPackageVerification,
  getSeverityBucket,
  getTypeLabel,
  getVerificationDecision,
  getVerificationLabel,
  normalizeType,
  SEVERITY_GROUPS,
} from "../utils/topology";

const FILTER_PILLS = [
  { key: "all", label: "All" },
  { key: "critical", label: "Critical" },
  { key: "high", label: "High" },
  { key: "medium", label: "Medium" },
  { key: "warning", label: "Low / Info" },
  { key: "verified", label: "Verified" },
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

function getVerificationBadgeClasses(verification) {
  const decision = getVerificationDecision(verification);
  if (decision === "verified_safe") {
    return "border-[#22C55E]/40 bg-[#22C55E]/15 text-[#4ADE80]";
  }
  return "border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#FBBF24]";
}

export function FindingsDashboard({
  session,
  verifications = {},
  onBackToUpload,
  onOpenFinding,
  onOpenPackageByName,
  onOpenTopology,
}) {
  const [activeFilter, setActiveFilter] = useState("all");

  const nodes = session?.tree?.nodes || [];
  const findings = session?.findings || [];

  const verifiedEntries = useMemo(() => {
    const entries = [];
    const seen = new Set();
    for (const [key, val] of Object.entries(verifications || {})) {
      if (!val) continue;
      const pkgName = (typeof val === "object" && val.package) || key;
      const lower = String(pkgName).toLowerCase();
      if (seen.has(lower)) continue;
      seen.add(lower);
      entries.push({
        package: pkgName,
        verification: val,
        label: getVerificationLabel(val),
        decision: getVerificationDecision(val),
        notes: typeof val === "object" ? val.notes : "",
      });
    }
    return entries;
  }, [verifications]);

  const counts = useMemo(() => {
    const map = {
      all: findings.length,
      critical: 0,
      high: 0,
      medium: 0,
      warning: 0,
      verified: 0,
    };
    for (const f of findings) {
      const bucket = getSeverityBucket(f);
      map[bucket] = (map[bucket] || 0) + 1;
      if (getPackageVerification(verifications, f.package)) {
        map.verified += 1;
      }
    }
    return map;
  }, [findings, verifications]);

  const reachableCount = useMemo(
    () => findings.filter((f) => Boolean(f.reachable)).length,
    [findings]
  );

  const groupedFindings = useMemo(() => {
    const filtered =
      activeFilter === "all"
        ? findings
        : activeFilter === "verified"
        ? findings.filter((f) => Boolean(getPackageVerification(verifications, f.package)))
        : findings.filter((f) => getSeverityBucket(f) === activeFilter);

    return SEVERITY_GROUPS.map((group) => ({
      ...group,
      items: filtered.filter((f) => getSeverityBucket(f) === group.key),
    })).filter((g) => g.items.length > 0);
  }, [findings, activeFilter, verifications]);

  return (
    <div className="mx-auto w-full max-w-5xl px-6 py-8">
      {/* Top Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          {onBackToUpload && (
            <button
              type="button"
              onClick={onBackToUpload}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0E1420] px-3 py-1.5 text-[13px] font-medium text-[#94A3B8] transition-colors hover:border-white/20 hover:bg-[#151D2E] hover:text-[#F8FAFC]"
            >
              ← Back to scanner
            </button>
          )}
        </div>
        <button
          type="button"
          onClick={onOpenTopology}
          className="rounded-lg border border-white/[0.1] bg-[#0E1420] px-3.5 py-1.5 text-[13px] font-medium text-[#F8FAFC] transition-colors hover:border-[#10B981]/50 hover:bg-[#151D2E]"
        >
          View dependency graph
        </button>
      </div>

      {/* Summary KPI Strip */}
      <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] px-4 py-3.5">
          <div className="text-[12px] font-medium text-[#94A3B8]">Packages scanned</div>
          <div className="mt-1 font-mono text-[22px] font-semibold text-[#F8FAFC]">
            {nodes.length}
          </div>
        </div>
        <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] px-4 py-3.5">
          <div className="text-[12px] font-medium text-[#94A3B8]">Security findings</div>
          <div className="mt-1 font-mono text-[22px] font-semibold text-[#F8FAFC]">
            {findings.length}
          </div>
        </div>
        <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] px-4 py-3.5">
          <div className="text-[12px] font-medium text-[#94A3B8]">Reachable</div>
          <div
            className={`mt-1 font-mono text-[22px] font-semibold ${
              reachableCount > 0 ? "text-[#F59E0B]" : "text-[#F8FAFC]"
            }`}
          >
            {reachableCount}
          </div>
        </div>
        <div className="rounded-xl border border-[#22C55E]/25 bg-[#0E1420] px-4 py-3.5">
          <div className="text-[12px] font-medium text-[#94A3B8]">Developer verified</div>
          <div className="mt-1 font-mono text-[22px] font-semibold text-[#4ADE80]">
            {verifiedEntries.length}
          </div>
        </div>
      </div>

      {/* Developer Verified Sign-offs Strip (visible on main findings page) */}
      {verifiedEntries.length > 0 && (
        <section
          aria-label="Developer verified packages"
          className="mt-6 rounded-xl border border-[#22C55E]/30 bg-[#22C55E]/[0.06] p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[14px] font-semibold text-[#F8FAFC]">
              <span className="flex h-5 w-5 items-center justify-center rounded-full bg-[#22C55E]/20 text-[12px] text-[#4ADE80]">
                ✓
              </span>
              Developer verified packages ({verifiedEntries.length})
            </div>
            <span className="text-[12px] text-[#94A3B8]">
              Signed off in Verify tab · Included in Audit Dossier
            </span>
          </div>

          <div className="mt-3 flex flex-wrap gap-2">
            {verifiedEntries.map((item) => (
              <button
                key={item.package}
                type="button"
                onClick={() => onOpenPackageByName?.(item.package)}
                className="inline-flex items-center gap-2 rounded-lg border border-white/[0.1] bg-[#0E1420] px-3 py-1.5 text-left text-[13px] transition-colors hover:border-[#22C55E]/50 hover:bg-[#151D2E]"
              >
                <span className="font-mono font-medium text-[#F8FAFC]">
                  {item.package}
                </span>
                <span
                  className={`rounded border px-2 py-0.5 text-[11px] font-medium ${getVerificationBadgeClasses(
                    item.verification
                  )}`}
                >
                  {item.label}
                </span>
                {item.notes && (
                  <span className="max-w-[180px] truncate text-[12px] text-[#94A3B8]">
                    — {item.notes}
                  </span>
                )}
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Filter Pills */}
      <div className="mt-6 flex flex-wrap items-center gap-2">
        {FILTER_PILLS.map((pill) => {
          const isActive = activeFilter === pill.key;
          return (
            <button
              key={pill.key}
              type="button"
              onClick={() => setActiveFilter(pill.key)}
              className={`rounded-full border px-3.5 py-1.5 text-[13px] font-medium transition-colors ${
                isActive
                  ? "border-[#10B981] bg-[#10B981] font-semibold text-[#04100B]"
                  : "border-white/[0.1] bg-[#0E1420] text-[#94A3B8] hover:border-white/20 hover:bg-[#151D2E] hover:text-[#F8FAFC]"
              }`}
            >
              {pill.label} ({counts[pill.key] ?? 0})
            </button>
          );
        })}
      </div>

      {/* Grouped Findings List */}
      <div className="mt-7 space-y-7">
        {findings.length === 0 ? (
          <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] px-5 py-6">
            <div className="flex items-center gap-2.5 text-[15px] font-medium text-[#F8FAFC]">
              <span className="h-2.5 w-2.5 rounded-full bg-[#22C55E]" />
              No security findings detected
            </div>
            <p className="mt-2 text-[14px] text-[#94A3B8]">
              All {nodes.length} packages in {session.filename} passed OSV and typosquat checks.
            </p>
          </div>
        ) : groupedFindings.length === 0 ? (
          <div className="rounded-xl border border-white/[0.08] bg-[#0E1420] px-5 py-6 text-[14px] text-[#94A3B8]">
            No findings match the current filter.
          </div>
        ) : (
          groupedFindings.map((group) => (
            <section key={group.key}>
              <div className="mb-3 flex items-center gap-2.5">
                <span
                  style={{ backgroundColor: group.color }}
                  className="h-2.5 w-2.5 rounded-full"
                />
                <h2 className="text-[14px] font-semibold uppercase tracking-wider text-[#F8FAFC]">
                  {group.label}
                </h2>
              </div>

              <div className="space-y-2.5">
                {group.items.map((finding) => {
                  const typeLabel = getTypeLabel(finding.type);
                  const verification = getPackageVerification(
                    verifications,
                    finding.package
                  );
                  const verLabel = getVerificationLabel(verification);

                  return (
                    <button
                      key={finding.id}
                      type="button"
                      onClick={() => onOpenFinding(finding)}
                      className="flex w-full items-center justify-between gap-4 rounded-xl border border-white/[0.08] bg-[#0E1420] px-4 py-3.5 text-left transition-colors hover:border-white/20 hover:bg-[#151D2E]"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="text-[15px] font-semibold text-[#F8FAFC]">
                            {finding.package}
                          </span>
                          <span className="font-mono text-[13px] text-[#94A3B8]">
                            {finding.version}
                          </span>
                          <span
                            className={`rounded px-2 py-0.5 text-[11px] font-semibold ${getTypeBadgeClasses(
                              finding.type
                            )}`}
                          >
                            {typeLabel}
                          </span>
                          {verification && (
                            <span
                              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-semibold ${getVerificationBadgeClasses(
                                verification
                              )}`}
                            >
                              ✓ Verified · {verLabel}
                            </span>
                          )}
                        </div>
                        <p className="mt-1 truncate text-[14px] text-[#94A3B8]">
                          {finding.summary}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-4">
                        {finding.reachable ? (
                          <span className="flex items-center gap-1.5 text-[13px] font-medium text-[#F59E0B]">
                            <span className="h-2 w-2 rounded-full bg-[#F59E0B]" />
                            Reachable
                          </span>
                        ) : (
                          <span className="text-[13px] text-[#94A3B8]">
                            Not reachable
                          </span>
                        )}
                        <span
                          aria-hidden="true"
                          className="text-[18px] leading-none text-[#94A3B8]"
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
