import { Fragment, useMemo, useState } from "react";
import { ROOT_NODE_ID } from "../utils/topology";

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
  verificationStatus,
  onBackToGraph,
  onPackageDetails,
}) {
  const [verifyStatus, setVerifyStatus] = useState("not_reachable");
  const [verifyNotes, setVerifyNotes] = useState("");
  const [savingVerify, setSavingVerify] = useState(false);
  const [selectedAnswers, setSelectedAnswers] = useState({});

  const pkgName = selectedNode && selectedNode.id !== ROOT_NODE_ID ? selectedNode.name : null;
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
    if (stepId === "verify" && verificationStatus) return true;
    return Boolean(investigationCache[k]);
  };

  return (
    <div className="w-full">
      {/* Top-Left Back Navigation + Package Details Link */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3 text-[13px]">
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={backAction.onClick}
            className="inline-flex items-center gap-1.5 rounded border border-[#384152] bg-[#1E2837]/80 px-3 py-1.5 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:border-[#4A5670] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
          >
            {backAction.label}
          </button>
          <button
            type="button"
            onClick={onPackageDetails}
            className="text-[#9AA7BD] transition-colors hover:text-[#FF6B2C]"
          >
            Package details
          </button>
        </div>
      </div>

      {/* Stepper: 1 Explain -> 2 Challenge -> 3 Verify */}
      <nav
        aria-label="Investigation steps"
        className="mb-4 flex flex-wrap items-center gap-2 rounded border border-[#384152] bg-[#1E2837] px-4 py-3"
      >
        {STEPS.map((step, idx) => {
          const isActive = activeMode === step.id;
          const completed = isStepCompleted(step.id);
          return (
            <Fragment key={step.id}>
              {idx > 0 && (
                <span aria-hidden="true" className="px-1 text-[14px] text-[#4A5670]">
                  →
                </span>
              )}
              <button
                type="button"
                aria-current={isActive ? "step" : undefined}
                onClick={() => onSelectMode(step.id)}
                className={`inline-flex items-center gap-2 rounded border px-3 py-1.5 text-[13px] transition-colors ${
                  isActive
                    ? "border-[#FF6B2C] bg-[#FF6B2C] font-semibold text-[#131928]"
                    : completed
                    ? "border-[#22C55E]/40 bg-[#131928] font-medium text-[#F1F5F9] hover:border-[#22C55E] hover:bg-[#2A3547]"
                    : "border-[#384152] bg-[#131928] font-medium text-[#9AA7BD] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
                }`}
              >
                <span
                  className={`inline-flex h-5 w-5 items-center justify-center rounded-full text-[11px] font-semibold ${
                    isActive
                      ? "bg-[#131928]/20 text-[#131928]"
                      : completed
                      ? "bg-[#22C55E]/20 text-[#22C55E]"
                      : "bg-[#2A3547] text-[#9AA7BD]"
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

      {/* Main Investigation Step Page */}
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
                disabled={isActiveLoading}
                className="rounded border border-[#384152] bg-[#131928] px-3 py-1.5 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:bg-[#2A3547] hover:text-[#F1F5F9] disabled:opacity-40"
              >
                {isActiveLoading ? "Running..." : "Re-run"}
              </button>
            )}
          </div>
          <p className="mt-1.5 text-[13px] text-[#9AA7BD]">{activeStepMeta.subtitle}</p>
        </div>

        {/* Body */}
        <div className="p-5">
          {!pkgName ? (
            <div className="rounded border border-[#384152] bg-[#131928] p-4">
              <p className="text-[15px] leading-relaxed text-[#9AA7BD]">
                Select any package node in Package or Graph view to run{" "}
                <span className="text-[#F1F5F9]">Explain</span>,{" "}
                <span className="text-[#F1F5F9]">Challenge</span>, and{" "}
                <span className="text-[#F1F5F9]">Verify</span>.
              </p>
            </div>
          ) : activeMode === "explain" ? (
            /* PAGE 1: EXPLAIN */
            <div className="space-y-4">
              {isActiveLoading && !activeResult ? (
                <div className="space-y-3 rounded border border-[#384152] bg-[#131928] p-4">
                  <div className="text-[14px] text-[#FF6B2C]">
                    Running Explain analysis...
                  </div>
                  <div className="h-2.5 w-4/5 rounded bg-[#2A3547]" />
                  <div className="h-2.5 w-3/5 rounded bg-[#2A3547]" />
                </div>
              ) : activeError ? (
                <div className="rounded border border-[#E5383B]/50 bg-[#131928] p-4">
                  <div className="text-[13px] font-medium text-[#E5383B]">
                    Investigation error
                  </div>
                  <p className="mt-1 text-[15px] text-[#F1F5F9]">{activeError}</p>
                  <button
                    type="button"
                    onClick={() => onRunInvestigation(pkgName, "explain", true)}
                    className="mt-3 rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
                  >
                    Retry
                  </button>
                </div>
              ) : !explainResult ? (
                <div className="rounded border border-[#384152] bg-[#131928] p-4">
                  <p className="text-[15px] text-[#9AA7BD]">
                    No Explain output yet for {pkgName}.
                  </p>
                  <button
                    type="button"
                    onClick={() => onRunInvestigation(pkgName, "explain", true)}
                    className="mt-3 rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
                  >
                    Run Explain
                  </button>
                </div>
              ) : (
                <>
                  <div className="rounded border border-[#384152] border-l-2 border-l-[#FF6B2C] bg-[#131928] p-4">
                    <div className="text-[12px] font-medium text-[#9AA7BD]">
                      Explain verdict
                    </div>
                    <p className="mt-2 text-[15px] leading-relaxed text-[#F1F5F9]">
                      {explainResult.verdict}
                    </p>
                  </div>

                  <div>
                    <div className="mb-2 text-[12px] font-medium text-[#9AA7BD]">
                      Evidence ({(explainResult.evidence || []).length})
                    </div>
                    <div className="space-y-2">
                      {(explainResult.evidence || []).map((item, idx) => (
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
                </>
              )}

              <div className="flex justify-end border-t border-[#384152] pt-4">
                <button
                  type="button"
                  onClick={() => onSelectMode("challenge")}
                  className="rounded bg-[#FF6B2C] px-4 py-2 text-[13px] font-semibold text-[#131928] transition-colors hover:bg-[#FF8A57]"
                >
                  Next: Challenge →
                </button>
              </div>
            </div>
          ) : activeMode === "challenge" ? (
            /* PAGE 2: CHALLENGE (Two-column Explain said / Challenge says + Reachability banner) */
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                {/* Left Card: Explain said */}
                <div className="min-w-0 rounded border border-[#384152] border-l-2 border-l-[#FF6B2C] bg-[#131928] p-4">
                  <div className="text-[12px] font-medium text-[#FF6B2C]">
                    Explain said
                  </div>
                  {isExplainLoading && !explainResult ? (
                    <div className="mt-3 space-y-2">
                      <div className="text-[13px] text-[#9AA7BD]">
                        Loading Explain summary...
                      </div>
                      <div className="h-2.5 w-4/5 rounded bg-[#2A3547]" />
                      <div className="h-2.5 w-3/5 rounded bg-[#2A3547]" />
                    </div>
                  ) : explainError && !explainResult ? (
                    <div className="mt-2">
                      <p className="text-[14px] text-[#E5383B]">{explainError}</p>
                      <button
                        type="button"
                        onClick={() => onRunInvestigation(pkgName, "explain", true)}
                        className="mt-2.5 rounded border border-[#384152] bg-[#1E2837] px-3 py-1 text-[12px] font-medium text-[#F1F5F9] hover:bg-[#2A3547]"
                      >
                        Retry Explain
                      </button>
                    </div>
                  ) : !explainResult ? (
                    <div className="mt-2">
                      <p className="text-[14px] text-[#9AA7BD]">
                        Explain summary not fetched yet.
                      </p>
                      <button
                        type="button"
                        onClick={() => onRunInvestigation(pkgName, "explain", true)}
                        className="mt-2.5 rounded border border-[#384152] bg-[#1E2837] px-3 py-1 text-[12px] font-medium text-[#F1F5F9] hover:bg-[#2A3547]"
                      >
                        Fetch Explain
                      </button>
                    </div>
                  ) : (
                    <>
                      <p className="mt-2 text-[14px] leading-relaxed text-[#F1F5F9]">
                        {explainResult.verdict}
                      </p>
                      {(explainResult.evidence || []).length > 0 && (
                        <ul className="mt-3 space-y-1.5 border-t border-[#384152] pt-3 text-[13px] text-[#9AA7BD]">
                          {explainResult.evidence.slice(0, 2).map((item, idx) => (
                            <li key={idx} className="flex items-start gap-2">
                              <span className="font-mono text-[11px] text-[#9AA7BD]">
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
                <div className="min-w-0 rounded border border-[#384152] border-l-2 border-l-[#F59E0B] bg-[#131928] p-4">
                  <div className="text-[12px] font-medium text-[#F59E0B]">
                    Challenge says
                  </div>
                  {isActiveLoading && !challengeResult ? (
                    <div className="mt-3 space-y-2">
                      <div className="text-[13px] text-[#F59E0B]">
                        Running Challenge analysis...
                      </div>
                      <div className="h-2.5 w-4/5 rounded bg-[#2A3547]" />
                      <div className="h-2.5 w-3/5 rounded bg-[#2A3547]" />
                    </div>
                  ) : activeError ? (
                    <div className="mt-2">
                      <p className="text-[14px] text-[#E5383B]">{activeError}</p>
                      <button
                        type="button"
                        onClick={() => onRunInvestigation(pkgName, "challenge", true)}
                        className="mt-2.5 rounded bg-[#FF6B2C] px-3 py-1 text-[12px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
                      >
                        Retry
                      </button>
                    </div>
                  ) : !challengeResult ? (
                    <div className="mt-2">
                      <p className="text-[14px] text-[#9AA7BD]">
                        No Challenge output yet for {pkgName}.
                      </p>
                      <button
                        type="button"
                        onClick={() => onRunInvestigation(pkgName, "challenge", true)}
                        className="mt-2.5 rounded bg-[#FF6B2C] px-3 py-1 text-[12px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
                      >
                        Run Challenge
                      </button>
                    </div>
                  ) : (
                    <>
                      <p className="mt-2 text-[14px] leading-relaxed text-[#F1F5F9]">
                        {challengeResult.verdict}
                      </p>
                      <div className="mt-3 border-t border-[#384152] pt-3">
                        <div className="mb-1.5 text-[12px] font-medium text-[#9AA7BD]">
                          Evidence ({(challengeResult.evidence || []).length})
                        </div>
                        <div className="space-y-2">
                          {(challengeResult.evidence || []).map((item, idx) => (
                            <div
                              key={idx}
                              className="flex items-start gap-2.5 text-[13px] leading-relaxed text-[#F1F5F9]"
                            >
                              <span className="mt-0.5 shrink-0 font-mono text-[11px] text-[#9AA7BD]">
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

              {/* Reachability Result Banner */}
              <div
                className={`rounded border px-4 py-3.5 ${
                  isReachable
                    ? "border-[#FF6B2C]/50 bg-[#FF6B2C]/10"
                    : "border-[#22C55E]/35 bg-[#22C55E]/10"
                }`}
              >
                <div className="flex flex-wrap items-center gap-2.5">
                  <span
                    className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                      isReachable ? "bg-[#FF6B2C]" : "bg-[#22C55E]"
                    }`}
                  />
                  <span
                    className={`text-[14px] font-semibold ${
                      isReachable ? "text-[#FF6B2C]" : "text-[#9AA7BD]"
                    }`}
                  >
                    {isReachable ? "Reachable" : "Not reachable"}
                  </span>
                </div>
                <p className="mt-1 text-[13px] text-[#F1F5F9]">
                  {isReachable
                    ? "This package sits on an active dependency path and may be invoked in production."
                    : pkgFindings.length > 0
                    ? "This package only appears on a non-production or unreached path, so runtime exposure is unlikely."
                    : "No reachable vulnerabilities or risky dependency paths were flagged for this package."}
                </p>
              </div>

              {/* Preserved Devil's Advocate 4-option Interactive Check */}
              {challengeData && (
                <div className="rounded border border-[#384152] border-l-2 border-l-[#F59E0B] bg-[#131928] p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[12px] font-medium text-[#F59E0B]">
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
                        className="text-[12px] text-[#9AA7BD] hover:text-[#F1F5F9]"
                      >
                        Reset answer
                      </button>
                    )}
                  </div>

                  <p className="mt-2 text-[14px] leading-relaxed text-[#9AA7BD]">
                    {challengeData.passage}
                  </p>
                  <p className="mt-3 text-[15px] font-medium leading-relaxed text-[#F1F5F9]">
                    {challengeData.question}
                  </p>

                  <div className="mt-3 space-y-2">
                    {(challengeData.options || []).map((opt, idx) => {
                      const answered = pickedIdx !== null;
                      const isPicked = pickedIdx === idx;
                      const isCorrect = idx === challengeData.correct_index;

                      let btnStyle =
                        "border-[#384152] bg-[#1E2837] text-[#F1F5F9] hover:border-[#FF6B2C] hover:bg-[#2A3547]";
                      if (answered) {
                        if (isCorrect) {
                          btnStyle =
                            "border-[#22C55E] bg-[#22C55E]/15 text-[#F1F5F9]";
                        } else if (isPicked) {
                          btnStyle =
                            "border-[#E5383B] bg-[#E5383B]/15 text-[#F1F5F9]";
                        } else {
                          btnStyle =
                            "border-[#384152] bg-[#1E2837]/50 text-[#9AA7BD] opacity-70";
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
                          className={`flex w-full items-start gap-3 rounded border px-3.5 py-2.5 text-left text-[14px] transition-colors ${btnStyle}`}
                        >
                          <span className="mt-0.5 shrink-0 font-mono text-[12px] text-[#9AA7BD]">
                            {String.fromCharCode(65 + idx)}
                          </span>
                          <span className="leading-relaxed">{opt}</span>
                        </button>
                      );
                    })}
                  </div>

                  {pickedIdx !== null && (
                    <div
                      className={`mt-3 rounded border p-3 text-[13px] leading-relaxed ${
                        pickedIdx === challengeData.correct_index
                          ? "border-[#22C55E]/50 bg-[#22C55E]/10 text-[#F1F5F9]"
                          : "border-[#E5383B]/50 bg-[#E5383B]/10 text-[#F1F5F9]"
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

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#384152] pt-4">
                <button
                  type="button"
                  onClick={() => onSelectMode("explain")}
                  className="inline-flex items-center gap-1.5 rounded border border-[#384152] bg-[#131928] px-3.5 py-2 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:border-[#4A5670] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
                >
                  ← Back to Explain
                </button>
                <button
                  type="button"
                  onClick={() => onSelectMode("verify")}
                  className="rounded bg-[#FF6B2C] px-4 py-2 text-[13px] font-semibold text-[#131928] transition-colors hover:bg-[#FF8A57]"
                >
                  Next: Verify →
                </button>
              </div>
            </div>
          ) : (
            /* PAGE 3: VERIFY */
            <div className="space-y-4">
              {isActiveLoading && !verifyResult ? (
                <div className="space-y-3 rounded border border-[#384152] bg-[#131928] p-4">
                  <div className="text-[14px] text-[#FF6B2C]">
                    Running Verify analysis...
                  </div>
                  <div className="h-2.5 w-4/5 rounded bg-[#2A3547]" />
                  <div className="h-2.5 w-3/5 rounded bg-[#2A3547]" />
                </div>
              ) : activeError ? (
                <div className="rounded border border-[#E5383B]/50 bg-[#131928] p-4">
                  <div className="text-[13px] font-medium text-[#E5383B]">
                    Investigation error
                  </div>
                  <p className="mt-1 text-[15px] text-[#F1F5F9]">{activeError}</p>
                  <button
                    type="button"
                    onClick={() => onRunInvestigation(pkgName, "verify", true)}
                    className="mt-3 rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
                  >
                    Retry
                  </button>
                </div>
              ) : !verifyResult ? (
                <div className="rounded border border-[#384152] bg-[#131928] p-4">
                  <p className="text-[15px] text-[#9AA7BD]">
                    No Verify output yet for {pkgName}.
                  </p>
                  <button
                    type="button"
                    onClick={() => onRunInvestigation(pkgName, "verify", true)}
                    className="mt-3 rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57]"
                  >
                    Run Verify
                  </button>
                </div>
              ) : (
                <>
                  <div className="rounded border border-[#384152] border-l-2 border-l-[#FF6B2C] bg-[#131928] p-4">
                    <div className="text-[12px] font-medium text-[#9AA7BD]">
                      Verify verdict
                    </div>
                    <p className="mt-2 text-[15px] leading-relaxed text-[#F1F5F9]">
                      {verifyResult.verdict}
                    </p>
                  </div>

                  <div>
                    <div className="mb-2 text-[12px] font-medium text-[#9AA7BD]">
                      Evidence ({(verifyResult.evidence || []).length})
                    </div>
                    <div className="space-y-2">
                      {(verifyResult.evidence || []).map((item, idx) => (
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

                  {onSaveVerification && (
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        setSavingVerify(true);
                        try {
                          await onSaveVerification(pkgName, verifyStatus, verifyNotes);
                        } finally {
                          setSavingVerify(false);
                        }
                      }}
                      className="rounded border border-[#384152] bg-[#131928] p-4"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[12px] font-medium text-[#9AA7BD]">
                          Developer verification sign-off
                        </span>
                        {verificationStatus && (
                          <span className="rounded border border-[#22C55E]/40 bg-[#22C55E]/10 px-2 py-0.5 font-mono text-[11px] text-[#22C55E]">
                            Saved: {verificationStatus}
                          </span>
                        )}
                      </div>
                      <div className="mt-2.5 flex flex-col gap-2 sm:flex-row">
                        <select
                          value={verifyStatus}
                          onChange={(e) => setVerifyStatus(e.target.value)}
                          className="rounded border border-[#384152] bg-[#1E2837] px-3 py-1.5 text-[13px] text-[#F1F5F9] focus:border-[#FF6B2C] focus:outline-none"
                        >
                          {VERIFY_STATUSES.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </select>
                        <input
                          type="text"
                          value={verifyNotes}
                          onChange={(e) => setVerifyNotes(e.target.value)}
                          placeholder="Audit note (optional)..."
                          className="min-w-0 flex-1 rounded border border-[#384152] bg-[#1E2837] px-3 py-1.5 text-[13px] text-[#F1F5F9] placeholder-[#9AA7BD] focus:border-[#FF6B2C] focus:outline-none"
                        />
                        <button
                          type="submit"
                          disabled={savingVerify}
                          className="rounded bg-[#FF6B2C] px-3.5 py-1.5 text-[13px] font-semibold text-[#131928] hover:bg-[#FF8A57] disabled:opacity-50"
                        >
                          {savingVerify ? "Saving..." : "Save sign-off"}
                        </button>
                      </div>
                    </form>
                  )}
                </>
              )}

              <div className="flex items-center justify-between border-t border-[#384152] pt-4">
                <button
                  type="button"
                  onClick={() => onSelectMode("challenge")}
                  className="inline-flex items-center gap-1.5 rounded border border-[#384152] bg-[#131928] px-3.5 py-2 text-[13px] font-medium text-[#9AA7BD] transition-colors hover:border-[#4A5670] hover:bg-[#2A3547] hover:text-[#F1F5F9]"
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
