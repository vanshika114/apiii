import type { ReactNode } from "react";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-950/60 text-red-300 border-red-800",
  high: "bg-orange-950/60 text-orange-300 border-orange-800",
  medium: "bg-amber-950/60 text-amber-300 border-amber-800",
  low: "bg-sky-950/60 text-sky-300 border-sky-800",
  info: "bg-slate-800/60 text-slate-300 border-slate-700",
};

const STATUS_STYLES: Record<string, string> = {
  confirmed: "bg-red-950/60 text-red-300 border-red-800",
  potential: "bg-amber-950/60 text-amber-300 border-amber-800",
  informational: "bg-slate-800/60 text-slate-300 border-slate-700",
  false_positive: "bg-slate-800/60 text-slate-400 border-slate-700 line-through",
  accepted_risk: "bg-sky-950/60 text-sky-300 border-sky-800",
  pending: "bg-slate-800/60 text-slate-300 border-slate-700",
  running: "bg-sky-950/60 text-sky-300 border-sky-800",
  completed: "bg-emerald-950/60 text-emerald-300 border-emerald-800",
  failed: "bg-red-950/60 text-red-300 border-red-800",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-semibold tracking-wide uppercase ${
        SEVERITY_STYLES[key] ?? SEVERITY_STYLES.info
      }`}
    >
      {severity}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  const key = status.toLowerCase();
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${
        STATUS_STYLES[key] ?? STATUS_STYLES.pending
      }`}
    >
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function Card({ title, children, className = "" }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-xl border border-line bg-card ${className}`}>
      {title && <h2 className="border-b border-line px-5 py-3 text-sm font-medium text-slate-300">{title}</h2>}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function EmptyState({ message, hint }: { message: string; hint?: ReactNode }) {
  return (
    <div className="rounded-xl border border-dashed border-line bg-panel/50 px-6 py-10 text-center">
      <p className="text-sm text-slate-400">{message}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium tracking-wide text-slate-400 uppercase">{label}</span>
      {children}
    </label>
  );
}

export const inputCls =
  "h-10 w-full rounded-md border border-line bg-ink px-3 text-sm text-slate-200 placeholder:text-slate-600 focus:border-sky-700 focus:outline-none";

export const btnPrimary =
  "h-10 rounded-md bg-sky-600 px-4 text-sm font-medium text-white transition hover:bg-sky-500 disabled:opacity-50";

export const btnGhost =
  "h-10 rounded-md border border-line bg-card px-4 text-sm text-slate-200 transition hover:border-sky-700 disabled:opacity-50";
