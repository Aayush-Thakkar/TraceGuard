/**
 * Renders ONLY the TraceGuard icon logo (/logo-icon.png) with screen blending
 * so its near-black background integrates seamlessly without any border or box,
 * paired strictly with the tagline "Trace the evidence. Understand the risk."
 */
export function BrandLockup({ size = "header" }) {
  if (size === "hero") {
    return (
      <div className="flex flex-col items-center text-center">
        <img
          src="/logo-icon.png"
          alt="Trace the evidence. Understand the risk."
          style={{ mixBlendMode: "screen" }}
          className="h-[88px] w-auto select-none object-contain"
          draggable={false}
        />
        <p className="mt-3 text-[14px] text-[#9AA7BD]">
          Trace the evidence. Understand the risk.
        </p>
      </div>
    );
  }

  return (
    <div className="flex items-center gap-3.5">
      <img
        src="/logo-icon.png"
        alt="Trace the evidence. Understand the risk."
        style={{ mixBlendMode: "screen" }}
        className="h-[36px] w-auto shrink-0 select-none object-contain"
        draggable={false}
      />
      <span className="hidden text-[13px] text-[#9AA7BD] sm:inline-block">
        Trace the evidence. Understand the risk.
      </span>
    </div>
  );
}
