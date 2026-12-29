import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { api, type Endpoint, type Target } from "../api/client.ts";
import { Card, EmptyState } from "../components/ui.tsx";

export function Endpoints() {
  const [params, setParams] = useSearchParams();
  const [targets, setTargets] = useState<Target[]>([]);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [loading, setLoading] = useState(false);
  const targetId = params.get("target") ?? "";

  useEffect(() => {
    api.targets.list().then(setTargets).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!targetId) {
      setEndpoints([]);
      return;
    }
    setLoading(true);
    api.targets.endpoints(Number(targetId))
      .then(setEndpoints)
      .catch(() => setEndpoints([]))
      .finally(() => setLoading(false));
  }, [targetId]);

  return (
    <div className="space-y-6">
      <header>
        <p className="text-xs font-semibold tracking-[0.16em] text-sky-300/80 uppercase">Endpoints</p>
        <h1 className="mt-2 text-2xl font-semibold text-white">Endpoint explorer</h1>
      </header>

      <Card>
        <label className="block max-w-md">
          <span className="mb-1 block text-xs font-medium tracking-wide text-slate-400 uppercase">Target</span>
          <select
            className="h-10 w-full rounded-md border border-line bg-ink px-3 text-sm text-slate-200"
            value={targetId}
            onChange={(e) => setParams(e.target.value ? { target: e.target.value } : {})}
          >
            <option value="">Select a target…</option>
            {targets.map((t) => <option key={t.id} value={t.id}>{t.name} — {t.base_url}</option>)}
          </select>
        </label>
      </Card>

      {!targetId ? (
        <EmptyState message="Select a target to view its discovered endpoints." />
      ) : loading ? (
        <p className="py-8 text-center text-sm text-slate-500">Loading endpoints…</p>
      ) : endpoints.length === 0 ? (
        <EmptyState message="No endpoints discovered." hint="Import an OpenAPI spec for this target first." />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs tracking-wide text-slate-500 uppercase">
                  <th className="pb-2 pr-4">Method</th>
                  <th className="pb-2 pr-4">Path</th>
                  <th className="pb-2 pr-4">Summary</th>
                  <th className="pb-2 pr-4">Params</th>
                  <th className="pb-2">Auth</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {endpoints.map((e, i) => (
                  <tr key={e.id ?? i}>
                    <td className="py-2.5 pr-4 font-mono text-xs text-sky-300">{e.method}</td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-slate-200">{e.path}</td>
                    <td className="max-w-xs truncate py-2.5 pr-4 text-slate-400">{e.summary || "—"}</td>
                    <td className="py-2.5 pr-4 text-xs text-slate-500">{(e.parameters ?? []).length}</td>
                    <td className="py-2.5 text-xs">{e.requires_auth ? <span className="text-emerald-400">required</span> : <span className="text-slate-500">none declared</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
