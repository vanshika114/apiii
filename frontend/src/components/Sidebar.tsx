import { FlaskConical, LayoutDashboard, ListTree, Radar, ScrollText, Shield, Target } from "lucide-react";
import { NavLink } from "react-router-dom";

import type { ConnectionState } from "../hooks/useBackendConnection.ts";

const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/targets", label: "Targets", icon: Target },
  { to: "/scans", label: "Scans", icon: Radar },
  { to: "/findings", label: "Findings", icon: ScrollText },
  { to: "/endpoints", label: "Endpoints", icon: ListTree },
  { to: "/lab", label: "Vulnerable Lab", icon: FlaskConical },
];

function versionLabel(state: ConnectionState): string {
  if (state.kind === "reported") return state.health.version;
  if (state.kind === "loading") return "Checking";
  return "Unavailable";
}

function statusLabel(state: ConnectionState): { text: string; cls: string } {
  if (state.kind === "loading") return { text: "Checking backend…", cls: "text-slate-400" };
  if (state.kind === "unreachable") return { text: "Backend unreachable", cls: "text-amber-400" };
  if (state.health.status === "healthy") return { text: "Backend operational", cls: "text-emerald-400" };
  return { text: "Backend degraded", cls: "text-amber-400" };
}

export function Sidebar({ state }: { state: ConnectionState }) {
  const status = statusLabel(state);
  return (
    <aside className="border-b border-line bg-panel md:flex md:min-h-screen md:w-64 md:shrink-0 md:flex-col md:border-r md:border-b-0">
      <div className="flex items-center gap-3 px-5 py-5">
        <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-sky-950 text-accent">
          <Shield aria-hidden="true" size={20} />
        </span>
        <div>
          <p className="text-[11px] font-semibold tracking-[0.18em] text-sky-300/80 uppercase">Sentinel</p>
          <p className="text-base font-semibold text-white">API Sentinel</p>
        </div>
      </div>

      <nav aria-label="Primary" className="px-3 pb-4 md:flex-1">
        <ul className="flex gap-2 overflow-x-auto md:flex-col">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <li key={to}>
              <NavLink
                to={to}
                end={end}
                className={({ isActive }) =>
                  `flex items-center gap-2 rounded-md px-3 py-2 text-sm transition ${
                    isActive
                      ? "bg-sky-400/10 font-medium text-sky-100"
                      : "text-slate-400 hover:bg-white/5 hover:text-slate-200"
                  }`
                }
              >
                <Icon aria-hidden="true" size={16} />
                {label}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>

      <div className="hidden border-t border-line px-5 py-4 md:block">
        <p className={`flex items-center gap-2 text-xs ${status.cls}`}>
          <span className="inline-block h-2 w-2 rounded-full bg-current" />
          {status.text}
        </p>
        <p className="mt-2 text-xs text-slate-500">Application version</p>
        <p className="mt-1 font-mono text-sm text-slate-200">{versionLabel(state)}</p>
      </div>
    </aside>
  );
}
