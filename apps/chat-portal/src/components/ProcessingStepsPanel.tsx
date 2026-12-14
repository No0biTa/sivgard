import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  FileSearch,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import type { PipelineStep } from "@/lib/api";

function StepIcon({ status }: { status: PipelineStep["status"] }) {
  if (status === "running") {
    return (
      <div className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-blue-100 text-blue-600 ring-2 ring-blue-200/80">
        <Loader2 className="h-3 w-3 animate-spin" />
      </div>
    );
  }
  if (status === "blocked" || status === "error") {
    return (
      <div className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-red-100 text-red-600 ring-2 ring-red-200/70">
        <ShieldAlert className="h-3 w-3" />
      </div>
    );
  }
  if (status === "warning") {
    return (
      <div className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-amber-100 text-amber-700 ring-2 ring-amber-200/70">
        <AlertTriangle className="h-3 w-3" />
      </div>
    );
  }
  return (
    <div className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-blue-100 text-blue-700 ring-2 ring-blue-200/70">
      <CheckCircle2 className="h-3 w-3" />
    </div>
  );
}

function stepAccentHint(id: string) {
  if (id === "file_guardrails") return FileSearch;
  if (id === "llm_inference") return Cpu;
  return ShieldCheck;
}

export function ProcessingStepsPanel({
  steps,
  isLive = false,
  totalLatencyMs,
}: {
  steps: PipelineStep[];
  isLive?: boolean;
  totalLatencyMs?: number;
}) {
  const [expanded, setExpanded] = useState(isLive);

  if (!steps || steps.length === 0) return null;

  const hasBlock = steps.some((s) => s.status === "blocked" || s.status === "error");
  const hasWarn = steps.some((s) => s.status === "warning");
  const runningStep = steps.find((s) => s.status === "running");

  const effectiveOpen = isLive ? true : expanded;

  const computedMs =
    totalLatencyMs && totalLatencyMs > 0
      ? totalLatencyMs
      : steps.reduce((acc, s) => (s.id === "audit_finalize" ? Math.max(acc, s.duration_ms) : acc), 0);

  return (
    <div
      className={`overflow-hidden rounded-xl border transition-all ${
        hasBlock
          ? "border-red-200 bg-red-50/50"
          : isLive
          ? "border-blue-200 bg-blue-50/40 shadow-sm"
          : "border-slate-200 bg-slate-50/80"
      }`}
    >
      {/* Header / Toggle Pill */}
      <button
        type="button"
        onClick={() => {
          if (!isLive) setExpanded((v) => !v);
        }}
        className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs transition-colors ${
          !isLive ? "cursor-pointer hover:bg-slate-100/80" : "cursor-default"
        }`}
      >
        <div className="flex min-w-0 items-center gap-2">
          <div
            className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-md ${
              hasBlock ? "bg-red-600 text-white" : "bg-blue-600 text-white"
            }`}
          >
            {isLive ? <Loader2 className="h-3 w-3 animate-spin" /> : <Sparkles className="h-3 w-3" />}
          </div>
          <span className="truncate font-semibold text-slate-900">
            {isLive
              ? runningStep
                ? `Memproses: ${runningStep.title}...`
                : "Menjalankan pipeline AI & Guardrails..."
              : hasBlock
              ? `Dihentikan Guardrails • ${steps.length} langkah pemeriksaan`
              : hasWarn
              ? `Diproses dengan Masking PII${computedMs > 0 ? ` • ${computedMs} ms` : ""} (${steps.length} langkah)`
              : `Alur Proses AI${computedMs > 0 ? ` • ${computedMs} ms` : ""} (${steps.length} langkah)`}
          </span>
        </div>

        {!isLive && (
          <span className="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-blue-600">
            <span>{effectiveOpen ? "Sembunyikan" : "Lihat langkah"}</span>
            {effectiveOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          </span>
        )}
      </button>

      {/* Expandable Vertical Timeline */}
      {effectiveOpen && (
        <div className="border-t border-slate-200 bg-white px-3.5 py-3">
          <div className="space-y-3">
            {steps.map((st, idx) => {
              const isLast = idx === steps.length - 1;
              const HintIcon = stepAccentHint(st.id);
              const metaPairs = Object.entries(st.meta || {}).filter(([, val]) => {
                if (val === undefined || val === null || val === "") return false;
                if (Array.isArray(val) && val.length === 0) return false;
                return true;
              });

              return (
                <div key={st.id} className="relative flex gap-2.5">
                  {!isLast && (
                    <span
                      aria-hidden="true"
                      className="absolute left-[9px] top-6 h-[calc(100%-6px)] w-[1.5px] bg-slate-200"
                    />
                  )}
                  <StepIcon status={st.status} />
                  <div className="min-w-0 flex-1 pb-0.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                        <HintIcon className="h-3 w-3 text-blue-600" />
                        <span>{st.title}</span>
                      </div>
                      {st.duration_ms > 0 && (
                        <span className="rounded bg-blue-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-blue-700">
                          {st.duration_ms} ms
                        </span>
                      )}
                    </div>
                    {st.detail && (
                      <p className="mt-0.5 text-[11px] leading-relaxed text-slate-600">{st.detail}</p>
                    )}
                    {metaPairs.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {metaPairs.slice(0, 5).map(([k, v]) => (
                          <span
                            key={k}
                            className="inline-flex items-center rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                          >
                            {k}: {Array.isArray(v) ? v.join(", ") : String(v)}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
