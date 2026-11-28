import { Fragment, useEffect, useMemo, useState } from "react";
import { getVerificationLabel, ROOT_NODE_ID } from "../utils/topology";

const STEPS = [
  {
    id: "explain",
    num: 1,
    label: "Explain",
    subtitle: "Grounded threat mechanics & advisory breakdown",
  },
  {
    id: "challenge",
    num: 2,
    label: "Challenge",
    subtitle: "Compare Explain vs. Challenge and confirm runtime reachability",
  },
  {
    id: "verify",
    num: 3,
    label: "Verify",
    subtitle: "Comprehension checkpoints & developer sign-off",
  },
];

const VERIFY_STATUSES = [
  { value: "not_reachable", label: "Not reachable (safe)" },
  { value: "mitigated", label: "Mitigated" },
  { value: "false_positive", label: "False positive" },
  { value: "confirmed_reachable", label: "Confirmed reachable" },
  { value: "needs_upgrade", label: "Needs upgrade" },
];

export function InvestigationPanel({
  session,
  selectedNode,
  activeMode,
  onSelectMode,
  investigationCache,
  loadingKeys = {},
  errors = {},
  onRunInvestigation,
  onSaveVerification,
  verification,
  onBackToGraph,
  onPackageDetails,
  onBackToFindings,
}) {
  const savedStatus =
    typeof verification === "object" && verification !== null
      ? verification.status
      : null;
  const savedNotes =
    typeof verification === "object" && verification !== null
      ? verification.notes || ""
      : "";

  const [verifyStatus, setVerifyStatus] = useState(savedStatus || "not_reachable");
  const [verifyNotes, setVerifyNotes] = useState(savedNotes);
  const [savingVerify, setSavingVerify] = useState(false);
  const [saveFeedback, setSaveFeedback] = useState(null);
  const [selectedAnswers, setSelectedAnswers] = useState({});

  const pkgName = selectedNode && selectedNode.id !== ROOT_NODE_ID ? selectedNode.name : null;

  useEffect(() => {
    setVerifyStatus(savedStatus || "not_reachable");
    setVerifyNotes(savedNotes);
    setSaveFeedback(null);
  }, [pkgName, savedStatus, savedNotes]);

  const makeKey = (mode) => (pkgName ? `${session.session_id}::${pkgName}::${mode}` : null);

  const explainKey = makeKey("explain");
  const challengeKey = makeKey("challenge");
  const verifyKey = makeKey("verify");
  const activeKey = makeKey(activeMode);

  const explainResult = explainKey ? investigationCache[explainKey] : null;
  const challengeResult = challengeKey ? investigationCache[challengeKey] : null;
  const verifyResult = verifyKey ? investigationCache[verifyKey] : null;
  const activeResult = activeKey ? investigationCache[activeKey] : null;

  const isExplainLoading = Boolean(explainKey && loadingKeys[explainKey]);
  const isActiveLoading = Boolean(activeKey && loadingKeys[activeKey]);
  const explainError = explainKey ? errors[explainKey] : null;
  const activeError = activeKey ? errors[activeKey] : null;

  const challengeData = activeMode === "challenge" ? challengeResult?.challenge : null;
  const answerRecord = challengeKey ? selectedAnswers[challengeKey] : null;
  const pickedIdx =
    answerRecord && answerRecord.forResult === challengeResult ? answerRecord.index : null;

  const pkgFindings = useMemo(() => {
    if (!pkgName) return [];
    return (session?.findings || []).filter(
      (f) => String(f.package || "").toLowerCase() === pkgName.toLowerCase()
    );
  }, [session, pkgName]);

  const isReachable = pkgFindings.some((f) => Boolean(f.reachable));
  const activeStepMeta = STEPS.find((s) => s.id === activeMode) || STEPS[0];

  const backAction =
    activeMode === "verify"
      ? { label: "← Back to Challenge", onClick: () => onSelectMode("challenge") }
      : activeMode === "challenge"
      ? { label: "← Back to Explain", onClick: () => onSelectMode("explain") }
      : { label: "← Back to graph", onClick: onBackToGraph };

  const isStepCompleted = (stepId) => {
    const k = makeKey(stepId);
    if (!k) return false;
    if (stepId === "verify" && verification) return true;
    return Boolean(investigationCache[k]);
  };

  const savedLabel = getVerificationLabel(verification);

  return (
    <div className="w-full">
      {/* Top-Left Back Navigation + Package Details Link */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3 text-[13px]">
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={backAction.onClick}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0E1420] px-3 py-1.5 text-[13px] font-medium text-[#94A3B8] transition-colors hover:border-white/20 hover:bg-[#151D2E] hover:text-[#F8FAFC]"
          >
            {backAction.label}
          </button>
          <button
            type="button"
            onClick={onPackageDetails}
            className="text-[#94A3B8] transition-colors hover:text-[#34D399]"
          >
            Package details
          </button>
        </div>
      </div>

      {/* Stepper: 1 Explain -> 2 Challenge -> 3 Verify */}
      <nav
        aria-label="Investigation steps"
        className="mb-4 flex flex-wrap items-center gap-2 rounded-xl border border-white/[0.08] bg-[#0E1420] px-4 py-3"
      >
        {STEPS.map((step, idx) => {
          const isActive = activeMode === step.id;
          const completed = isStepCompleted(step.id);
          return (
            <Fragment key={step.id}>
              {idx > 0 && (
                <span aria-hidden="true" className="px-1 text-[14px] text-[#475569]">
                  →
                </span>
              )}
              <button
                type="button"
                aria-current={isActive ? "step" : undefined}
                onClick={() => onSelectMode(step.id)}
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-[13px] transition-colors ${
                  isActive
                    ? "border-[#10B981] bg-[#10B981] font-semibold text-[#04100B]"
                    : completed
                    ? "border-[#22C55E]/40 bg-[#070A10] font-medium text-[#F8FAFC] hover:border-[#22C55E] hover:bg-[#151D2E]"
                    : "border-white/[0.08] bg-[#070A10] font-medium text-[#94A3B8] hover:bg-[#151D2E] hover:text-[#F8FAFC]"
                }`}
              >
                <span
                  className={`inline-flex h-5 w-5 items-center justify-center rounded-full text-[11px] font-semibold ${
                    isActive
                      ? "bg-[#04100B]/20 text-[#04100B]"
                      : completed
                      ? "bg-[#22C55E]/20 text-[#4ADE80]"
                      : "bg-[#151D2E] text-[#94A3B8]"
                  }`}
                >
                  {completed && !isActive ? "✓" : step.num}
                </span>
                <span>{step.label}</span>
              </button>
            </Fragment>
          );
        })}
      </nav>

      {/* Main Investigation Step Card */}
      <section className="flex flex-col rounded-xl border border-white/[0.08] bg-[#0E1420]">
        {/* Header */}
        <div className="border-b border-white/[0.08] px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 flex-wrap items-baseline gap-2.5">
              <h2 className="truncate text-[18px] font-semibold text-[#F8FAFC]">
                {pkgName ? pkgName : "No package selected"}
              </h2>
              {selectedNode && pkgName && (
                <span className="shrink-0 font-mono text-[14px] text-[#94A3B8]">
                  {selectedNode.version}
                </span>
              )}
              {verification && (
                <span className="rounded border border-[#22C55E]/40 bg-[#22C55E]/15 px-2 py-0.5 text-[11px] font-semibold text-[#4ADE80]">
                  ✓ Verified · {savedLabel}
                </span>
              )}
            </div>

            {pkgName && (
              <button
                type="button"
                onClick={() => onRunInvestigation(pkgName, activeMode, true)}
                disabled={isActiveLoading}
                className="rounded-lg border border-white/[0.1] bg-[#070A10] px-3 py-1.5 text-[13px] font-medium text-[#94A3B8] transition-colors hover:bg-[#151D2E] hover:text-[#F8FAFC] disabled:opacity-40"
              >
                {isActiveLoading ? "Running..." : "Re-run"}
              </button>
            )}
          </div>
          <p className="mt-1.5 text-[13px] text-[#94A3B8]">{activeStepMeta.subtitle}</p>
        </div>

        {/* Body */}
        <div className="p-5">
          {!pkgName ? (
            <div className="rounded-lg border border-white/[0.08] bg-[#070A10]/60 p-4">
              <p className="text-[14px] leading-relaxed text-[#94A3B8]">
                Select any package node in Package or Graph view to run{" "}
                <span className="text-[#F8FAFC]">Explain</span>,{" "}
                <span className="text-[#F8FAFC]">Challenge</span>, and{" "}
                <span className="text-[#F8FAFC]">Verify</span>.
              </p>
            </div>
          ) : activeMode === "explain" ? (
            /* PAGE 1: EXPLAIN */
            <div className="space-y-4">
              {isActiveLoading && !activeResult ? (
                <div className="space-y-3 rounded-lg border border-white/[0.08] bg-[#070A10]/60 p-4">
                  <div className="text-[14px] text-[#34D399]">
                    Running Explain analysis...
                  </div>
                  <div className="h-2.5 w-4/5 rounded bg-[#151D2E]" />
                  <div className="h-2.5 w-3/5 rounded bg-[#151D2E]" />
                </div>
              ) : activeError ? (
                <div className="rounded-lg border border-[#EF4444]/40 bg-[#070A10]/60 p-4">
                  <div className="text-[13px] font-semibold text-[#EF4444]">
                    Investigation error
                  </div>
                  <p className="mt-1 text-[14px] text-[#F8FAFC]">{activeError}</p>
                  <button
                    type="button"
                    onClick={() => onRunInvestigation(pkgName, "explain", true)}
                    className="mt-3 rounded-lg bg-[#10B981] px-3.5 py-1.5 text-[13px] font-semibold text-[#04100B] hover:bg-[#34D399]"
                  >
                    Retry
                  </button>
                </div>
              ) : !explainResult ? (
                <div className="rounded-lg border border-white/[0.08] bg-[#070A10]/60 p-4">
                  <p className="text-[14px] text-[#94A3B8]">
                    No Explain output yet for {pkgName}.
                  </p>
                  <button
                    type="button"
                    onClick={() => onRunInvestigation(pkgName, "explain", true)}
                    className="mt-3 rounded-lg bg-[#10B981] px-3.5 py-1.5 text-[13px] font-semibold text-[#04100B] hover:bg-[#34D399]"
                  >
                    Run Explain
                  </button>
                </div>
              ) : (
                <>
                  <div className="rounded-lg border border-white/[0.08] border-l-2 border-l-[#10B981] bg-[#070A10]/70 p-4">
                    <div className="text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Explain verdict
                    </div>
                    <p className="mt-2 text-[15px] leading-relaxed text-[#F8FAFC]">
                      {explainResult.verdict}
                    </p>
                  </div>

                  <div>
                    <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Evidence ({(explainResult.evidence || []).length})
                    </div>
                    <div className="space-y-2">
                      {(explainResult.evidence || []).map((item, idx) => (
                        <div
                          key={idx}
                          className="rounded-lg border border-white/[0.08] bg-[#070A10]/70 px-4 py-3"
                        >
                          <div className="flex items-start gap-3">
                            <span className="mt-0.5 shrink-0 font-mono text-[12px] text-[#64748B]">
                              {String(idx + 1).padStart(2, "0")}
                            </span>
                            <p className="text-[14px] leading-relaxed text-[#F8FAFC]">
                              {item}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}

              <div className="flex justify-end border-t border-white/[0.08] pt-4">
                <button
                  type="button"
                  onClick={() => onSelectMode("challenge")}
                  className="rounded-lg bg-[#10B981] px-4 py-2 text-[13px] font-semibold text-[#04100B] transition-colors hover:bg-[#34D399]"
                >
                  Next: Challenge →
                </button>
              </div>
            </div>
          ) : activeMode === "challenge" ? (
            /* PAGE 2: CHALLENGE */
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                {/* Left Card: Explain said */}
                <div className="min-w-0 rounded-lg border border-white/[0.08] border-l-2 border-l-[#22D3EE] bg-[#070A10]/70 p-4">
                  <div className="text-[12px] font-semibold text-[#22D3EE]">
                    Explain said
                  </div>
                  {isExplainLoading && !explainResult ? (
                    <div className="mt-3 space-y-2">
                      <div className="text-[13px] text-[#94A3B8]">
                        Loading Explain summary...
                      </div>
                      <div className="h-2.5 w-4/5 rounded bg-[#151D2E]" />
                      <div className="h-2.5 w-3/5 rounded bg-[#151D2E]" />
                    </div>
                  ) : explainError && !explainResult ? (
                    <div className="mt-2">
                      <p className="text-[14px] text-[#EF4444]">{explainError}</p>
                      <button
                        type="button"
                        onClick={() => onRunInvestigation(pkgName, "explain", true)}
                        className="mt-2.5 rounded-lg border border-white/[0.1] bg-[#0E1420] px-3 py-1 text-[12px] font-medium text-[#F8FAFC] hover:bg-[#151D2E]"
                      >
                        Retry Explain
                      </button>
                    </div>
                  ) : !explainResult ? (
                    <div className="mt-2">
                      <p className="text-[14px] text-[#94A3B8]">
                        Explain summary not fetched yet.
                      </p>
                      <button
                        type="button"
                        onClick={() => onRunInvestigation(pkgName, "explain", true)}
                        className="mt-2.5 rounded-lg border border-white/[0.1] bg-[#0E1420] px-3 py-1 text-[12px] font-medium text-[#F8FAFC] hover:bg-[#151D2E]"
                      >
                        Fetch Explain
                      </button>
                    </div>
                  ) : (
                    <>
                      <p className="mt-2 text-[14px] leading-relaxed text-[#F8FAFC]">
                        {explainResult.verdict}
                      </p>
                      {(explainResult.evidence || []).length > 0 && (
                        <ul className="mt-3 space-y-1.5 border-t border-white/[0.08] pt-3 text-[13px] text-[#94A3B8]">
                          {explainResult.evidence.slice(0, 2).map((item, idx) => (
                            <li key={idx} className="flex items-start gap-2">
                              <span className="font-mono text-[11px] text-[#64748B]">
                                {String(idx + 1).padStart(2, "0")}
                              </span>
                              <span>{item}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </>
                  )}
                </div>

                {/* Right Card: Challenge says */}
                <div className="min-w-0 rounded-lg border border-white/[0.08] border-l-2 border-l-[#F59E0B] bg-[#070A10]/70 p-4">
                  <div className="text-[12px] font-semibold text-[#F59E0B]">
                    Challenge says
                  </div>
                  {isActiveLoading && !challengeResult ? (
                    <div className="mt-3 space-y-2">
                      <div className="text-[13px] text-[#F59E0B]">
                        Running Challenge analysis...
                      </div>
                      <div className="h-2.5 w-4/5 rounded bg-[#151D2E]" />
                      <div className="h-2.5 w-3/5 rounded bg-[#151D2E]" />
                    </div>
                  ) : activeError ? (
                    <div className="mt-2">
                      <p className="text-[14px] text-[#EF4444]">{activeError}</p>
                      <button
                        type="button"
                        onClick={() => onRunInvestigation(pkgName, "challenge", true)}
                        className="mt-2.5 rounded-lg bg-[#10B981] px-3 py-1 text-[12px] font-semibold text-[#04100B] hover:bg-[#34D399]"
                      >
                        Retry
                      </button>
                    </div>
                  ) : !challengeResult ? (
                    <div className="mt-2">
                      <p className="text-[14px] text-[#94A3B8]">
                        No Challenge output yet for {pkgName}.
                      </p>
                      <button
                        type="button"
                        onClick={() => onRunInvestigation(pkgName, "challenge", true)}
                        className="mt-2.5 rounded-lg bg-[#10B981] px-3 py-1 text-[12px] font-semibold text-[#04100B] hover:bg-[#34D399]"
                      >
                        Run Challenge
                      </button>
                    </div>
                  ) : (
                    <>
                      <p className="mt-2 text-[14px] leading-relaxed text-[#F8FAFC]">
                        {challengeResult.verdict}
                      </p>
                      <div className="mt-3 border-t border-white/[0.08] pt-3">
                        <div className="mb-1.5 text-[12px] font-medium text-[#94A3B8]">
                          Evidence ({(challengeResult.evidence || []).length})
                        </div>
                        <div className="space-y-2">
                          {(challengeResult.evidence || []).map((item, idx) => (
                            <div
                              key={idx}
                              className="flex items-start gap-2.5 text-[13px] leading-relaxed text-[#F8FAFC]"
                            >
                              <span className="mt-0.5 shrink-0 font-mono text-[11px] text-[#64748B]">
                                {String(idx + 1).padStart(2, "0")}
                              </span>
                              <span>{item}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    </>
                  )}
                </div>
              </div>

              {/* Reachability Banner */}
              <div
                className={`rounded-lg border px-4 py-3.5 ${
                  isReachable
                    ? "border-[#F59E0B]/40 bg-[#F59E0B]/10"
                    : "border-[#22C55E]/35 bg-[#22C55E]/10"
                }`}
              >
                <div className="flex flex-wrap items-center gap-2.5">
                  <span
                    className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                      isReachable ? "bg-[#F59E0B]" : "bg-[#22C55E]"
                    }`}
                  />
                  <span
                    className={`text-[14px] font-semibold ${
                      isReachable ? "text-[#FBBF24]" : "text-[#4ADE80]"
                    }`}
                  >
                    {isReachable ? "Reachable" : "Not reachable"}
                  </span>
                </div>
                <p className="mt-1 text-[13px] text-[#F8FAFC]">
                  {isReachable
                    ? "This package sits on an active dependency path and may be invoked in production."
                    : pkgFindings.length > 0
                    ? "This package only appears on a non-production or unreached path, so runtime exposure is unlikely."
                    : "No reachable vulnerabilities or risky dependency paths were flagged for this package."}
                </p>
              </div>

              {/* Devil's Advocate Interactive Check */}
              {challengeData && (
                <div className="rounded-lg border border-white/[0.08] border-l-2 border-l-[#F59E0B] bg-[#070A10]/70 p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[12px] font-semibold text-[#F59E0B]">
                      Devil&apos;s advocate check
                    </span>
                    {pickedIdx !== null && (
                      <button
                        type="button"
                        onClick={() =>
                          setSelectedAnswers((prev) => {
                            const next = { ...prev };
                            delete next[challengeKey];
                            return next;
                          })
                        }
                        className="text-[12px] text-[#94A3B8] hover:text-[#F8FAFC]"
                      >
                        Reset answer
                      </button>
                    )}
                  </div>

                  <p className="mt-2 text-[14px] leading-relaxed text-[#94A3B8]">
                    {challengeData.passage}
                  </p>
                  <p className="mt-3 text-[15px] font-medium leading-relaxed text-[#F8FAFC]">
                    {challengeData.question}
                  </p>

                  <div className="mt-3 space-y-2">
                    {(challengeData.options || []).map((opt, idx) => {
                      const answered = pickedIdx !== null;
                      const isPicked = pickedIdx === idx;
                      const isCorrect = idx === challengeData.correct_index;

                      let btnStyle =
                        "border-white/[0.1] bg-[#0E1420] text-[#F8FAFC] hover:border-[#10B981] hover:bg-[#151D2E]";
                      if (answered) {
                        if (isCorrect) {
                          btnStyle = "border-[#22C55E] bg-[#22C55E]/15 text-[#F8FAFC]";
                        } else if (isPicked) {
                          btnStyle = "border-[#EF4444] bg-[#EF4444]/15 text-[#F8FAFC]";
                        } else {
                          btnStyle =
                            "border-white/[0.06] bg-[#0E1420]/50 text-[#94A3B8] opacity-70";
                        }
                      }

                      return (
                        <button
                          key={idx}
                          type="button"
                          disabled={answered}
                          onClick={() =>
                            setSelectedAnswers((prev) => ({
                              ...prev,
                              [challengeKey]: { index: idx, forResult: challengeResult },
                            }))
                          }
                          className={`flex w-full items-start gap-3 rounded-lg border px-3.5 py-2.5 text-left text-[14px] transition-colors ${btnStyle}`}
                        >
                          <span className="mt-0.5 shrink-0 font-mono text-[12px] text-[#94A3B8]">
                            {String.fromCharCode(65 + idx)}
                          </span>
                          <span className="leading-relaxed">{opt}</span>
                        </button>
                      );
                    })}
                  </div>

                  {pickedIdx !== null && (
                    <div
                      className={`mt-3 rounded-lg border p-3 text-[13px] leading-relaxed ${
                        pickedIdx === challengeData.correct_index
                          ? "border-[#22C55E]/50 bg-[#22C55E]/10 text-[#F8FAFC]"
                          : "border-[#EF4444]/50 bg-[#EF4444]/10 text-[#F8FAFC]"
                      }`}
                    >
                      <span className="font-semibold">
                        {pickedIdx === challengeData.correct_index
                          ? "Correct: "
                          : "Not quite: "}
                      </span>
                      {challengeData.explanation}
                    </div>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] pt-4">
                <button
                  type="button"
                  onClick={() => onSelectMode("explain")}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#070A10] px-3.5 py-2 text-[13px] font-medium text-[#94A3B8] transition-colors hover:border-white/20 hover:bg-[#151D2E] hover:text-[#F8FAFC]"
                >
                  ← Back to Explain
                </button>
                <button
                  type="button"
                  onClick={() => onSelectMode("verify")}
                  className="rounded-lg bg-[#10B981] px-4 py-2 text-[13px] font-semibold text-[#04100B] transition-colors hover:bg-[#34D399]"
                >
                  Next: Verify →
                </button>
              </div>
            </div>
          ) : (
            /* PAGE 3: VERIFY */
            <div className="space-y-5">
              {/* Developer Verification Sign-off Form — ALWAYS visible in Verify tab */}
              {onSaveVerification && (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setSavingVerify(true);
                    setSaveFeedback(null);
                    try {
                      await onSaveVerification(pkgName, verifyStatus, verifyNotes);
                      setSaveFeedback(`Saved sign-off for ${pkgName}.`);
                    } finally {
                      setSavingVerify(false);
                    }
                  }}
                  className="rounded-xl border border-[#10B981]/35 bg-[#070A10]/80 p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-[14px] font-semibold text-[#F8FAFC]">
                        Developer verification sign-off
                      </h3>
                      <p className="mt-0.5 text-[12px] text-[#94A3B8]">
                        Sign-offs sync immediately to the main Findings page, dependency
                        graph, and Audit Dossier.
                      </p>
                    </div>
                    {verification && (
                      <span className="rounded-md border border-[#22C55E]/40 bg-[#22C55E]/15 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#4ADE80]">
                        ✓ Signed off: {savedLabel}
                      </span>
                    )}
                  </div>

                  <div className="mt-3.5 flex flex-col gap-2.5 sm:flex-row">
                    <label className="sr-only" htmlFor="verify-status-select">
                      Verification status
                    </label>
                    <select
                      id="verify-status-select"
                      value={verifyStatus}
                      onChange={(e) => setVerifyStatus(e.target.value)}
                      className="rounded-lg border border-white/[0.12] bg-[#0E1420] px-3 py-2 text-[13px] text-[#F8FAFC] focus:border-[#10B981] focus:outline-none"
                    >
                      {VERIFY_STATUSES.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                    <label className="sr-only" htmlFor="verify-notes-input">
                      Audit note
                    </label>
                    <input
                      id="verify-notes-input"
                      type="text"
                      value={verifyNotes}
                      onChange={(e) => setVerifyNotes(e.target.value)}
                      placeholder="Audit note (e.g., dev-only test runner, never shipped)..."
                      className="min-w-0 flex-1 rounded-lg border border-white/[0.12] bg-[#0E1420] px-3 py-2 text-[13px] text-[#F8FAFC] placeholder-[#64748B] focus:border-[#10B981] focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={savingVerify}
                      className="shrink-0 rounded-lg bg-[#10B981] px-4 py-2 text-[13px] font-semibold text-[#04100B] transition-colors hover:bg-[#34D399] disabled:opacity-50"
                    >
                      {savingVerify ? "Saving..." : verification ? "Update sign-off" : "Save sign-off"}
                    </button>
                  </div>

                  {(saveFeedback || verification) && (
                    <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] pt-2.5 text-[12px]">
                      <span className="text-[#4ADE80]">
                        {saveFeedback ||
                          `Verified as ${savedLabel}${savedNotes ? ` (${savedNotes})` : ""}.`}
                      </span>
                      {onBackToFindings && (
                        <button
                          type="button"
                          onClick={onBackToFindings}
                          className="font-medium text-[#22D3EE] hover:underline"
                        >
                          View on Findings page →
                        </button>
                      )}
                    </div>
                  )}
                </form>
              )}

              {isActiveLoading && !verifyResult ? (
                <div className="space-y-3 rounded-lg border border-white/[0.08] bg-[#070A10]/60 p-4">
                  <div className="text-[14px] text-[#34D399]">
                    Running Verify checkpoints...
                  </div>
                  <div className="h-2.5 w-4/5 rounded bg-[#151D2E]" />
                  <div className="h-2.5 w-3/5 rounded bg-[#151D2E]" />
                </div>
              ) : activeError ? (
                <div className="rounded-lg border border-[#EF4444]/40 bg-[#070A10]/60 p-4">
                  <div className="text-[13px] font-semibold text-[#EF4444]">
                    Verification analysis error
                  </div>
                  <p className="mt-1 text-[14px] text-[#F8FAFC]">{activeError}</p>
                  <button
                    type="button"
                    onClick={() => onRunInvestigation(pkgName, "verify", true)}
                    className="mt-3 rounded-lg bg-[#10B981] px-3.5 py-1.5 text-[13px] font-semibold text-[#04100B] hover:bg-[#34D399]"
                  >
                    Retry
                  </button>
                </div>
              ) : !verifyResult ? (
                <div className="rounded-lg border border-white/[0.08] bg-[#070A10]/60 p-4">
                  <p className="text-[14px] text-[#94A3B8]">
                    Run automated verification checkpoints for {pkgName}.
                  </p>
                  <button
                    type="button"
                    onClick={() => onRunInvestigation(pkgName, "verify", true)}
                    className="mt-3 rounded-lg border border-white/[0.12] bg-[#0E1420] px-3.5 py-1.5 text-[13px] font-medium text-[#F8FAFC] hover:bg-[#151D2E]"
                  >
                    Run Verify checkpoints
                  </button>
                </div>
              ) : (
                <>
                  <div className="rounded-lg border border-white/[0.08] border-l-2 border-l-[#10B981] bg-[#070A10]/70 p-4">
                    <div className="text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Verify verdict
                    </div>
                    <p className="mt-2 text-[15px] leading-relaxed text-[#F8FAFC]">
                      {verifyResult.verdict}
                    </p>
                  </div>

                  <div>
                    <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                      Checkpoints ({(verifyResult.evidence || []).length})
                    </div>
                    <div className="space-y-2">
                      {(verifyResult.evidence || []).map((item, idx) => (
                        <div
                          key={idx}
                          className="rounded-lg border border-white/[0.08] bg-[#070A10]/70 px-4 py-3"
                        >
                          <div className="flex items-start gap-3">
                            <span className="mt-0.5 shrink-0 font-mono text-[12px] text-[#64748B]">
                              {String(idx + 1).padStart(2, "0")}
                            </span>
                            <p className="text-[14px] leading-relaxed text-[#F8FAFC]">
                              {item}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}

              <div className="flex items-center justify-between border-t border-white/[0.08] pt-4">
                <button
                  type="button"
                  onClick={() => onSelectMode("challenge")}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#070A10] px-3.5 py-2 text-[13px] font-medium text-[#94A3B8] transition-colors hover:border-white/20 hover:bg-[#151D2E] hover:text-[#F8FAFC]"
                >
                  ← Back to Challenge
                </button>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
