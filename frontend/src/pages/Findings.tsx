import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { api, type Finding } from "../api/client.ts";
import { Card, EmptyState, SeverityBadge, StatusPill } from "../components/ui.tsx";

const SEVERITIES = ["", "critical", "high", "medium", "low", "info"];

export function Findings() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    api.findings
      .list({ severity: severity || undefined, status: status || undefined })
      .then(setFindings)
      .catch(() => setFindings([]))
      .finally(() => setLoading(false));
  }, [severity, status]);

  return (
    <div className="space-y-6">
      <header>
        <p className="text-xs font-semibold tracking-[0.16em] text-sky-300/80 uppercase">Findings</p>
        <h1 className="mt-2 text-2xl font-semibold text-white">All findings</h1>
      </header>

      <div className="flex gap-2">
        <select className="h-9 rounded-md border border-line bg-ink px-3 text-sm text-slate-200" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s ? s[0].toUpperCase() + s.slice(1) : "All severities"}</option>)}
        </select>
        <select className="h-9 rounded-md border border-line bg-ink px-3 text-sm text-slate-200" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All statuses</option>
          {["confirmed", "potential", "informational", "false_positive", "accepted_risk"].map((s) => (
            <option key={s} value={s}>{s.replace(/_/g, " ")}</option>
          ))}
        </select>
      </div>

      <Card>
        {loading ? (
          <p className="py-8 text-center text-sm text-slate-500">Loading…</p>
        ) : findings.length === 0 ? (
          <EmptyState message="No findings match the current filters." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs tracking-wide text-slate-500 uppercase">
                  <th className="pb-2 pr-4">Severity</th>
                  <th className="pb-2 pr-4">Finding</th>
                  <th className="pb-2 pr-4">Endpoint</th>
                  <th className="pb-2 pr-4">Scan</th>
                  <th className="pb-2 pr-4">Confidence</th>
                  <th className="pb-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {findings.map((f) => (
                  <tr key={f.id}>
                    <td className="py-2.5 pr-4"><SeverityBadge severity={f.severity} /></td>
                    <td className="max-w-sm py-2.5 pr-4">
                      <Link to={`/scans/${f.scan_id}`} className="text-slate-200 hover:text-sky-300">{f.title}</Link>
                      {f.owasp && <p className="text-xs text-slate-500">{f.owasp}</p>}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-slate-400">
                      {f.endpoint ? `${f.endpoint.method} ${f.endpoint.path}` : "—"}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-sky-300">#{f.scan_id}</td>
                    <td className="py-2.5 pr-4 text-xs text-slate-400">{f.confidence}</td>
                    <td className="py-2.5"><StatusPill status={f.status} /></td>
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
