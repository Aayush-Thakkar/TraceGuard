import { useEffect, useRef } from "react";
import { getTypeLabel, getVerificationLabel, normalizeSeverity } from "../utils/topology";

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
  const dialogRef = useRef(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (!dialog.open) {
      dialog.showModal();
    }

    // Light-dismiss fallback when <dialog closedby="any"> is unsupported (e.g. Safari)
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      let pressedOutside = false;
      const outside = (e) => {
        const r = dialog.getBoundingClientRect();
        return (
          e.clientX < r.left ||
          e.clientX > r.right ||
          e.clientY < r.top ||
          e.clientY > r.bottom
        );
      };
      const onPointerDown = (e) => {
        pressedOutside = outside(e);
      };
      const onPointerUp = (e) => {
        if (pressedOutside && outside(e)) dialog.close();
      };
      dialog.addEventListener("pointerdown", onPointerDown);
      dialog.addEventListener("pointerup", onPointerUp);
      return () => {
        dialog.removeEventListener("pointerdown", onPointerDown);
        dialog.removeEventListener("pointerup", onPointerUp);
      };
    }
  }, []);

  return (
    <dialog
      ref={dialogRef}
      closedby="any"
      aria-labelledby="dossier-title"
      onClose={onClose}
      className="m-auto w-[min(48rem,calc(100vw-2rem))] max-h-[88vh] flex-col rounded-xl border border-white/[0.12] bg-[#0E1420] p-0 text-[#F8FAFC] shadow-2xl shadow-black/60 open:flex print:max-h-none print:w-full print:border-0 print:bg-white print:text-black"
    >
      <div className="flex items-center justify-between border-b border-white/[0.08] px-5 py-4 print:border-gray-300">
        <div>
          <div className="text-[12px] font-medium uppercase tracking-wider text-[#94A3B8] print:text-gray-600">
            Audit dossier
          </div>
          <h1
            id="dossier-title"
            className="mt-0.5 text-[18px] font-semibold text-[#F8FAFC] print:text-black"
          >
            {session?.filename} ({session?.ecosystem})
          </h1>
        </div>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          className="rounded-lg border border-white/[0.1] bg-[#070A10] px-3 py-1.5 text-[13px] font-medium text-[#94A3B8] hover:bg-[#151D2E] hover:text-[#F8FAFC] print:hidden"
        >
          Close
        </button>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 print:overflow-visible">
        {loading ? (
          <div className="py-8 text-[15px] text-[#94A3B8]">
            Generating audit dossier...
          </div>
        ) : error ? (
          <div className="rounded-lg border border-[#EF4444]/40 bg-[#070A10] p-3 text-[14px] text-[#EF4444]">
            {error}
          </div>
        ) : report ? (
          <div className="space-y-5">
            <div className="rounded-lg border border-white/[0.08] bg-[#070A10]/70 p-4">
              <div className="text-[12px] text-[#94A3B8]">
                Generated {report.generated_at}
              </div>
              <p className="mt-1.5 text-[15px] leading-relaxed text-[#F8FAFC]">
                {report.summary}
              </p>
            </div>

            <div>
              <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                Findings ({report.findings.length})
              </div>
              {report.findings.length === 0 ? (
                <div className="rounded-lg border border-white/[0.08] bg-[#070A10]/70 p-3.5 text-[14px] text-[#4ADE80]">
                  Zero security findings recorded.
                </div>
              ) : (
                <div className="space-y-2">
                  {report.findings.map((f) => (
                    <div
                      key={f.id}
                      className="rounded-lg border border-white/[0.08] bg-[#070A10]/70 p-3.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[14px] font-medium text-[#F8FAFC]">
                          {f.package}@{f.version}
                        </span>
                        <span className="text-[12px] text-[#94A3B8]">
                          {getTypeLabel(f.type)} · {normalizeSeverity(f.severity)} ·{" "}
                          {f.reachable ? "Reachable" : "Not reachable"}
                        </span>
                      </div>
                      <p className="mt-1.5 text-[14px] text-[#94A3B8]">{f.summary}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {(report.investigations?.length > 0 || report.verifications?.length > 0) && (
              <div className="space-y-4">
                {report.investigations?.length > 0 && (
                  <div>
                    <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Investigations ({report.investigations.length})
                    </div>
                    <div className="space-y-2">
                      {report.investigations.map((inv, i) => (
                        <div
                          key={`${inv.package}-${inv.mode}-${i}`}
                          className="rounded-lg border border-white/[0.08] bg-[#070A10]/70 p-3.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[14px] text-[#F8FAFC]">
                              {inv.package}
                            </span>
                            <span className="font-mono text-[12px] uppercase text-[#22D3EE]">
                              {inv.mode}
                            </span>
                          </div>
                          <p className="mt-1.5 text-[14px] text-[#94A3B8]">{inv.verdict}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {report.verifications?.length > 0 && (
                  <div>
                    <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Developer Sign-Offs ({report.verifications.length})
                    </div>
                    <div className="space-y-2">
                      {report.verifications.map((v) => (
                        <div
                          key={v.package}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#22C55E]/25 bg-[#070A10]/70 px-3.5 py-2.5 text-[14px]"
                        >
                          <span className="font-mono text-[#F8FAFC]">{v.package}</span>
                          <span className="text-[#4ADE80]">
                            ✓ {getVerificationLabel(v)}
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
              <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                Recommendations
              </div>
              <ul className="space-y-2">
                {(report.recommendations || []).map((rec, i) => (
                  <li
                    key={i}
                    className="flex gap-2.5 rounded-lg border border-white/[0.08] bg-[#070A10]/70 px-3.5 py-2.5 text-[14px] text-[#F8FAFC]"
                  >
                    <span className="font-mono text-[12px] text-[#64748B]">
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
        <div className="flex items-center justify-end gap-2 border-t border-white/[0.08] px-5 py-3.5 print:hidden">
          <button
            type="button"
            onClick={() => window.print()}
            className="rounded-lg border border-white/[0.1] bg-[#070A10] px-3.5 py-1.5 text-[13px] font-medium text-[#F8FAFC] hover:bg-[#151D2E]"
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
            className="rounded-lg border border-white/[0.1] bg-[#070A10] px-3.5 py-1.5 text-[13px] font-medium text-[#F8FAFC] hover:bg-[#151D2E]"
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
            className="rounded-lg bg-[#10B981] px-3.5 py-1.5 text-[13px] font-semibold text-[#04100B] hover:bg-[#34D399]"
          >
            Export JSON
          </button>
        </div>
      )}
    </dialog>
  );
}
