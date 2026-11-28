import { getTypeLabel, normalizeSeverity } from "../utils/topology";

function buildMarkdownDossier(report, session) {
  const lines = [
    `# Audit Dossier`,
    ``,
    `- **Session ID:** \`${report.session_id}\``,
    `- **Manifest:** \`${session?.filename || "unknown"}\` (${session?.ecosystem || "unknown"})`,
    `- **Generated:** ${report.generated_at}`,
    ``,
    `## Summary`,
    report.summary,
    ``,
    `## Findings (${report.findings.length})`,
  ];

  if (report.findings.length === 0) {
    lines.push("No security findings detected.");
  } else {
    for (const f of report.findings) {
      lines.push(
        `- **${f.package}@${f.version}** — ${getTypeLabel(f.type)} / ${normalizeSeverity(
          f.severity
        )} (reachable: ${f.reachable ? "yes" : "no"}): ${f.summary}`
      );
    }
  }

  if (report.investigations?.length) {
    lines.push(``, `## Investigations (${report.investigations.length})`);
    for (const inv of report.investigations) {
      lines.push(`### ${inv.package} — ${inv.mode.toUpperCase()}`, `**Verdict:** ${inv.verdict}`);
      for (const ev of inv.evidence || []) lines.push(`- ${ev}`);
      lines.push(``);
    }
  }

  if (report.verifications?.length) {
    lines.push(``, `## Developer Verifications (${report.verifications.length})`);
    for (const v of report.verifications) {
      lines.push(`- **${v.package}**: \`${v.status}\`${v.notes ? ` — ${v.notes}` : ""}`);
    }
  }

  lines.push(``, `## Recommendations`);
  for (const r of report.recommendations || []) {
    lines.push(`- ${r}`);
  }

  return lines.join("\n");
}

function downloadText(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function AuditDossierModal({ report, session, loading, error, onClose }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#131928]/85 p-4 print:static print:block print:bg-white print:p-0">
      <div className="flex max-h-[88vh] w-full max-w-3xl flex-col rounded border border-[#384152] bg-[#1E2837] print:max-h-none print:border-0 print:bg-white print:text-black">
        <div className="flex items-center justify-between border-b border-[#384152] px-5 py-4 print:border-gray-300">
          <div>
            <div className="text-[12px] text-[#9AA7BD] print:text-gray-600">
              Audit dossier
            </div>
            <h2 className="mt-0.5 text-[18px] font-medium text-[#F1F5F9] print:text-black">
              {session?.filename} ({session?.ecosystem})
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-[#384152] bg-[#131928] px-3 py-1.5 text-[13px] font-medium text-[#9AA7BD] hover:bg-[#2A3547] hover:text-[#F1F5F9] print:hidden"
          >
            Close
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 print:overflow-visible">
          {loading ? (
            <div className="py-8 text-[15px] text-[#9AA7BD]">
              Generating audit dossier...
            </div>
          ) : error ? (
            <div className="rounded border border-[#E5383B]/50 bg-[#131928] p-3 text-[14px] text-[#E5383B]">
              {error}
            </div>
          ) : report ? (
            <div className="space-y-5">
              <div className="rounded border border-[#384152] bg-[#131928] p-4">
                <div className="text-[12px] text-[#9AA7BD]">
                  Generated {report.generated_at}
                </div>
                <p className="mt-1.5 text-[15px] leading-relaxed text-[#F1F5F9]">
                  {report.summary}
                </p>
              </div>

              <div>
                <div className="mb-2 text-[13px] font-medium text-[#9AA7BD]">
                  Findings ({report.findings.length})
                </div>
                {report.findings.length === 0 ? (
                  <div className="rounded border border-[#384152] bg-[#131928] p-3.5 text-[14px] text-[#22C55E]">
                    Zero security findings recorded.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {report.findings.map((f) => (
                      <div
                        key={f.id}
                        className="rounded border border-[#384152] bg-[#131928] p-3.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-[14px] text-[#F1F5F9]">
                            {f.package}@{f.version}
                          </span>
                          <span className="text-[12px] text-[#9AA7BD]">
                            {getTypeLabel(f.type)} · {normalizeSeverity(f.severity)} ·{" "}
                            {f.reachable ? "Reachable" : "Not reachable"}
                          </span>
                        </div>
                        <p className="mt-1.5 text-[15px] text-[#9AA7BD]">{f.summary}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {(report.investigations?.length > 0 || report.verifications?.length > 0) && (
                <div className="space-y-4">
                  {report.investigations?.length > 0 && (
                    <div>
                      <div className="mb-2 text-[13px] font-medium text-[#9AA7BD]">
                        Investigations ({report.investigations.length})
                      </div>
                      <div className="space-y-2">
                        {report.investigations.map((inv, i) => (
                          <div
                            key={`${inv.package}-${inv.mode}-${i}`}
                            className="rounded border border-[#384152] bg-[#131928] p-3.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-[14px] text-[#F1F5F9]">
                                {inv.package}
                              </span>
                              <span className="font-mono text-[12px] uppercase text-[#FF6B2C]">
                                {inv.mode}
                              </span>
                            </div>
                            <p className="mt-1.5 text-[14px] text-[#9AA7BD]">{inv.verdict}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {report.verifications?.length > 0 && (
                    <div>
                      <div className="mb-2 text-[13px] font-medium text-[#9AA7BD]">
                        Developer Sign-Offs ({report.verifications.length})
                      </div>
                      <div className="space-y-2">
                        {report.verifications.map((v) => (
                          <div
                            key={v.package}
                            className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#384152] bg-[#131928] px-3.5 py-2.5 text-[14px]"
                          >
                            <span className="font-mono text-[#F1F5F9]">{v.package}</span>
                            <span className="text-[#22C55E]">
                              {v.status}
                              {v.notes ? ` · ${v.notes}` : ""}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div>
                <div className="mb-2 text-[13px] font-medium text-[#9AA7BD]">
                  Recommendations
                </div>
                <ul className="space-y-2">
                  {(report.recommendations || []).map((rec, i) => (
                    <li
                      key={i}
                      className="flex gap-2.5 rounded border border-[#384152] bg-[#131928] px-3.5 py-2.5 text-[15px] text-[#F1F5F9]"
                    >
                      <span className="font-mono text-[12px] text-[#9AA7BD]">
                        {String(i + 1).padStart(2, "0")}
                      </span>
                      <span>{rec}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ) : null}
        </div>

        {report && (
          <div className="flex items-center justify-end gap-2 border-t border-[#384152] px-5 py-3.5 print:hidden">
            <button
              type="button"
              onClick={() => window.print()}
              className="rounded border border-[#384152] bg-[#131928] px-3.5 py-1.5 text-[13px] font-medium text-[#F1F5F9] hover:bg-[#2A3547]"
            >
              Export PDF
            </button>
            <button
              type="button"
              onClick={() =>
                downloadText(
                  `dossier-${report.session_id}.md`,
                  buildMarkdownDossier(report, session),
                  "text/markdown"
                )
              }
              className="rounded border border-[#384152] bg-[#131928] px-3.5 py-1.5 text-[13px] font-medium text-[#F1F5F9] hover:bg-[#2A3547]"
            >
              Export Markdown
            </button>
            <button
              type="button"
              onClick={() =>
                downloadText(
                  `dossier-${report.session_id}.json`,
                  JSON.stringify(report, null, 2),
                  "application/json"
                )
              }
              className="rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
            >
              Export JSON
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
