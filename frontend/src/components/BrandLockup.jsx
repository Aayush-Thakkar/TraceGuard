export function BrandLockup({ size = "header" }) {
  if (size === "hero") {
    return (
      <div className="inline-flex items-center gap-3.5">
        <img
          src="/logo-icon.png"
          alt="TraceGuard"
          width="52"
          height="45"
          className="h-11 w-auto select-none object-contain"
          draggable={false}
        />
        <div className="text-left">
          <span className="block text-[20px] font-bold tracking-tight text-[#F8FAFC]">
            TraceGuard
          </span>
          <span className="block text-[12px] font-medium text-[#94A3B8]">
            Supply-Chain Reachability
          </span>
        </div>
      </div>
    );
  }

  return (
    <div className="flex items-center gap-2.5">
      <img
        src="/logo-icon.png"
        alt="TraceGuard"
        width="32"
        height="28"
        className="h-7 w-auto shrink-0 select-none object-contain"
        draggable={false}
      />
      <span className="text-[16px] font-semibold tracking-tight text-[#F8FAFC]">
        TraceGuard
      </span>
    </div>
  );
}
