import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { api, type DashboardSummary } from "../api/client.ts";
import { Card, EmptyState, SeverityBadge, StatusPill } from "../components/ui.tsx";

const SEV_COLORS: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#d97706",
  low: "#0284c7",
  info: "#64748b",
};

export function Dashboard() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.dashboard.summary().then(setSummary).catch((e) => setError(String(e)));
  }, []);

  if (error) {
    return <EmptyState message="Could not load dashboard data." hint={error} />;
  }
  if (!summary) {
    return <div className="py-16 text-center text-sm text-slate-500">Loading dashboard…</div>;
  }

  const chartData = ["critical", "high", "medium", "low", "info"].map((s) => ({
    name: s[0].toUpperCase() + s.slice(1),
    count: summary.findings_by_severity[s] ?? 0,
    fill: SEV_COLORS[s],
  }));

  const statCards = [
    { label: "Targets", value: summary.targets },
    { label: "Scans", value: summary.scans },
    { label: "Endpoints discovered", value: summary.endpoints },
    { label: "Total findings", value: summary.findings_total },
  ];

  return (
    <div className="space-y-6">
      <header>
        <p className="text-xs font-semibold tracking-[0.16em] text-sky-300/80 uppercase">Dashboard</p>
        <h1 className="mt-2 text-2xl font-semibold text-white md:text-3xl">Overview</h1>
      </header>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {statCards.map((c) => (
          <Card key={c.label}>
            <p className="text-xs tracking-wide text-slate-500 uppercase">{c.label}</p>
            <p className="mt-2 font-mono text-3xl text-white">{c.value}</p>
          </Card>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Findings by severity">
          {summary.findings_total === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">No findings yet — run a scan to populate this view.</p>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 8, right: 8, left: -24, bottom: 0 }}>
                  <CartesianGrid stroke="#1c314d" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 12 }} axisLine={{ stroke: "#1c314d" }} />
                  <YAxis tick={{ fill: "#94a3b8", fontSize: 12 }} axisLine={false} allowDecimals={false} />
                  <Tooltip
                    cursor={{ fill: "#101a2e" }}
                    contentStyle={{ background: "#0c1424", border: "1px solid #1c314d", borderRadius: 8, fontSize: 12 }}
                  />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Card>

        <Card title="Recent scans">
          {summary.recent_scans.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">No scans yet.</p>
          ) : (
            <ul className="divide-y divide-line">
              {summary.recent_scans.slice(0, 6).map((s) => (
                <li key={s.id} className="flex items-center justify-between py-2 text-sm">
                  <Link to={`/scans/${s.id}`} className="font-mono text-sky-300 hover:underline">
                    Scan #{s.id}
                  </Link>
                  <span className="text-slate-500">{s.kind}</span>
                  <StatusPill status={s.status} />
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Recent findings">
        {summary.recent_findings.length === 0 ? (
          <EmptyState message="No findings recorded yet." hint="Import an OpenAPI spec and run an assessment." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs tracking-wide text-slate-500 uppercase">
                  <th className="pb-2 pr-4">Severity</th>
                  <th className="pb-2 pr-4">Finding</th>
                  <th className="pb-2 pr-4">Confidence</th>
                  <th className="pb-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {summary.recent_findings.map((f) => (
                  <tr key={f.id}>
                    <td className="py-2 pr-4"><SeverityBadge severity={f.severity} /></td>
                    <td className="max-w-md truncate py-2 pr-4 text-slate-300">{f.title}</td>
                    <td className="py-2 pr-4 text-slate-400">{f.confidence}</td>
                    <td className="py-2"><StatusPill status={f.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
