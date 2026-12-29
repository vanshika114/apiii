import { useEffect, useMemo, useState } from "react";
import { useParams } from "react-router-dom";

import { api, ApiError, type Finding, type Scan, type ScanCompare } from "../api/client.ts";
import { btnGhost, Card, EmptyState, SeverityBadge, StatusPill } from "../components/ui.tsx";

const SEVERITIES = ["", "critical", "high", "medium", "low", "info"];
const FINDING_STATUSES = ["confirmed", "potential", "informational", "false_positive", "accepted_risk"];

export function ScanDetail() {
  const { id } = useParams();
  const scanId = Number(id);
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [allScans, setAllScans] = useState<Scan[]>([]);
  const [severity, setSeverity] = useState("");
  const [compareId, setCompareId] = useState("");
  const [comparison, setComparison] = useState<ScanCompare | null>(null);
  const [reports, setReports] = useState<{ id: number; format: string; size_bytes: number; created_at: string }[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busyReport, setBusyReport] = useState<string | null>(null);

  useEffect(() => {
    api.scans.get(scanId).then(setScan).catch((e) => setError(String(e)));
    api.scans.list().then(setAllScans).catch(() => undefined);
    api.scans.reports(scanId).then(setReports).catch(() => undefined);
  }, [scanId]);

  useEffect(() => {
    api.scans.findings(scanId, severity || undefined).then(setFindings).catch(() => setFindings([]));
  }, [scanId, severity]);

  const otherScans = useMemo(
    () => allScans.filter((s) => s.id !== scanId && s.target_id === scan?.target_id && s.status === "completed"),
    [allScans, scanId, scan],
  );

  async function runCompare() {
    if (!compareId) return;
    try {
      setComparison(await api.scans.compare(scanId, Number(compareId)));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    }
  }

  async function generateReport(format: "json" | "html" | "pdf") {
    setBusyReport(format);
    try {
      const meta = await api.scans.generateReport(scanId, format);
      setReports((prev) => [meta, ...prev]);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusyReport(null);
    }
  }

  if (!scan) {
    return <div className="py-16 text-center text-sm text-slate-500">{error ?? "Loading scan…"}</div>;
  }

  return (
    <div className="space-y-6">
      <header>
        <p className="text-xs font-semibold tracking-[0.16em] text-sky-300/80 uppercase">Scan #{scan.id}</p>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold text-white">Assessment results</h1>
          <StatusPill status={scan.status} />
          <span className="text-sm text-slate-500">{scan.kind} · {scan.endpoint_count} endpoints · {scan.finding_count} findings</span>
        </div>
        {scan.error && <p className="mt-2 rounded-md border border-red-900 bg-red-950/40 px-4 py-2 text-sm text-red-300">{scan.error}</p>}
      </header>

      {error && <p className="rounded-md border border-red-900 bg-red-950/40 px-4 py-2 text-sm text-red-300">{error}</p>}

      <Card title="Reports">
        <div className="flex flex-wrap items-center gap-2">
          {(["json", "html", "pdf"] as const).map((fmt) => (
            <button key={fmt} className={btnGhost} disabled={busyReport !== null || scan.status !== "completed"} onClick={() => generateReport(fmt)}>
              {busyReport === fmt ? "Generating…" : `Generate ${fmt.toUpperCase()}`}
            </button>
          ))}
          {reports.length > 0 && (
            <div className="ml-4 flex flex-wrap gap-3 text-sm">
              {reports.map((r) => (
                <a key={r.id} className="text-sky-300 hover:underline" href={api.reportUrl(r.id)} download>
                  ↓ report-{r.id}.{r.format} ({Math.round(r.size_bytes / 1024)} KB)
                </a>
              ))}
            </div>
          )}
        </div>
      </Card>

      {otherScans.length > 0 && (
        <Card title="Compare with previous scan">
          <div className="flex flex-wrap items-center gap-2">
            <select id="compare-baseline" className="h-10 rounded-md border border-line bg-ink px-3 text-sm text-slate-200" value={compareId} onChange={(e) => setCompareId(e.target.value)}>
              <option value="">Select baseline scan…</option>
              {otherScans.map((s) => <option key={s.id} value={s.id}>#{s.id} — {new Date(s.created_at).toLocaleString()}</option>)}
            </select>
            <button className={btnGhost} disabled={!compareId} onClick={runCompare}>Compare</button>
          </div>
          {comparison && (
            <div className="mt-4 grid gap-4 md:grid-cols-3">
              <div className="rounded-md border border-line bg-panel/60 p-4">
                <p className="text-xs text-slate-500 uppercase">New findings</p>
                <p className="mt-1 font-mono text-2xl text-red-300">{comparison.new_findings.length}</p>
              </div>
              <div className="rounded-md border border-line bg-panel/60 p-4">
                <p className="text-xs text-slate-500 uppercase">Resolved</p>
                <p className="mt-1 font-mono text-2xl text-emerald-300">{comparison.resolved_findings.length}</p>
              </div>
              <div className="rounded-md border border-line bg-panel/60 p-4">
                <p className="text-xs text-slate-500 uppercase">Persistent</p>
                <p className="mt-1 font-mono text-2xl text-slate-200">{comparison.persistent_findings.length}</p>
              </div>
            </div>
          )}
        </Card>
      )}

      <Card title={`Findings (${findings.length})`}>
        <div className="mb-4 flex gap-2">
          <select className="h-9 rounded-md border border-line bg-ink px-3 text-sm text-slate-200" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s ? s[0].toUpperCase() + s.slice(1) : "All severities"}</option>)}
          </select>
        </div>
        {findings.length === 0 ? (
          <EmptyState message="No findings for this filter." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs tracking-wide text-slate-500 uppercase">
                  <th className="pb-2 pr-4">Severity</th>
                  <th className="pb-2 pr-4">Finding</th>
                  <th className="pb-2 pr-4">Endpoint</th>
                  <th className="pb-2 pr-4">Confidence</th>
                  <th className="pb-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {findings.map((f) => (
                  <FindingRow key={f.id} finding={f} onUpdated={(nf) =>
                    setFindings((prev) => prev.map((p) => (p.id === nf.id ? nf : p)))
                  } />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

function FindingRow({ finding, onUpdated }: { finding: Finding; onUpdated: (f: Finding) => void }) {
  const [expanded, setExpanded] = useState(false);

  async function setStatus(status: string) {
    try {
      onUpdated(await api.findings.updateStatus(finding.id, status));
    } catch {
      /* keep UI unchanged */
    }
  }

  return (
    <>
      <tr className="cursor-pointer hover:bg-white/5" onClick={() => setExpanded((v) => !v)}>
        <td className="py-2.5 pr-4"><SeverityBadge severity={finding.severity} /></td>
        <td className="max-w-sm py-2.5 pr-4 text-slate-200">{finding.title}</td>
        <td className="py-2.5 pr-4 font-mono text-xs text-slate-400">
          {finding.endpoint ? `${finding.endpoint.method} ${finding.endpoint.path}` : "—"}
        </td>
        <td className="py-2.5 pr-4 text-xs text-slate-400">{finding.confidence}</td>
        <td className="py-2.5" onClick={(e) => e.stopPropagation()}>
          <select
            className="h-8 rounded border border-line bg-ink px-2 text-xs text-slate-200"
            value={finding.status}
            onChange={(e) => setStatus(e.target.value)}
          >
            {FINDING_STATUSES.map((s) => <option key={s} value={s}>{s.replace(/_/g, " ")}</option>)}
          </select>
        </td>
      </tr>
      {expanded && (
        <tr>
          <td colSpan={5} className="bg-panel/60 px-4 py-3">
            <div className="grid gap-3 text-sm md:grid-cols-2">
              <div>
                <p className="text-xs text-slate-500 uppercase">Explanation</p>
                <p className="mt-1 text-slate-300">{finding.explanation || "—"}</p>
                <p className="mt-3 text-xs text-slate-500 uppercase">Impact</p>
                <p className="mt-1 text-slate-300">{finding.impact || "—"}</p>
                <p className="mt-3 text-xs text-slate-500 uppercase">Remediation</p>
                <p className="mt-1 text-slate-300">{finding.remediation || "—"}</p>
              </div>
              <div>
                <p className="text-xs text-slate-500 uppercase">Evidence</p>
                <pre className="mt-1 max-h-48 overflow-auto rounded-md bg-ink p-3 font-mono text-xs text-slate-300">
                  {JSON.stringify(finding.evidence, null, 2)}
                </pre>
                {finding.owasp && <p className="mt-2 text-xs text-slate-500">{finding.owasp}</p>}
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
