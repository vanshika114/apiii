import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";

import { api, ApiError, type Scan, type Target } from "../api/client.ts";
import { btnGhost, btnPrimary, Card, EmptyState, Field, inputCls, StatusPill } from "../components/ui.tsx";

export function Scans() {
  const [params] = useSearchParams();
  const targetFilter = params.get("target");
  const [scans, setScans] = useState<Scan[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.scans.list(targetFilter ? Number(targetFilter) : undefined).then(setScans).catch((e) => setError(String(e)));
    api.targets.list().then(setTargets).catch(() => undefined);
  }, [targetFilter]);

  const targetName = (id: number) => targets.find((t) => t.id === id)?.name ?? `#${id}`;

  return (
    <div className="space-y-6">
      <header className="flex items-end justify-between">
        <div>
          <p className="text-xs font-semibold tracking-[0.16em] text-sky-300/80 uppercase">Scans</p>
          <h1 className="mt-2 text-2xl font-semibold text-white">Scan history</h1>
        </div>
        <Link className={btnPrimary} to="/scans/new">New scan</Link>
      </header>

      {error && <p className="text-sm text-red-400">{error}</p>}
      {scans.length === 0 ? (
        <EmptyState message="No scans yet." hint="Register a target, import a spec, then start an assessment." />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs tracking-wide text-slate-500 uppercase">
                  <th className="pb-2 pr-4">ID</th>
                  <th className="pb-2 pr-4">Target</th>
                  <th className="pb-2 pr-4">Kind</th>
                  <th className="pb-2 pr-4">Status</th>
                  <th className="pb-2 pr-4 text-right">Endpoints</th>
                  <th className="pb-2 pr-4 text-right">Findings</th>
                  <th className="pb-2">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {scans.map((s) => (
                  <tr key={s.id} className="hover:bg-white/5">
                    <td className="py-2.5 pr-4">
                      <Link to={`/scans/${s.id}`} className="font-mono text-sky-300 hover:underline">#{s.id}</Link>
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">{targetName(s.target_id)}</td>
                    <td className="py-2.5 pr-4 text-slate-400">{s.kind}</td>
                    <td className="py-2.5 pr-4"><StatusPill status={s.status} /></td>
                    <td className="py-2.5 pr-4 text-right font-mono text-slate-300">{s.endpoint_count}</td>
                    <td className="py-2.5 pr-4 text-right font-mono text-slate-300">{s.finding_count}</td>
                    <td className="py-2.5 text-xs text-slate-500">{new Date(s.created_at).toLocaleString()}</td>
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

export function NewScan() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState(params.get("target") ?? "");
  const [dynamic, setDynamic] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [accounts, setAccounts] = useState({ user_a: "", user_b: "", admin: "" });
  const [authToken, setAuthToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.targets.list().then(setTargets).catch(() => undefined);
  }, []);

  const selected = targets.find((t) => String(t.id) === targetId);
  const isExternal = selected ? !selected.is_local : true;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!targetId) return;
    setBusy(true);
    setError(null);
    try {
      const test_accounts = Object.fromEntries(
        Object.entries(accounts).filter(([, v]) => v.trim().length > 0).map(([k, v]) => [k, v.trim()]),
      );
      const scan = await api.scans.create({
        target_id: Number(targetId),
        config: {
          dynamic_testing: dynamic,
          authorized_external: authorized,
          test_accounts,
          ...(authToken.trim() ? { auth_token: authToken.trim() } : {}),
        },
      });
      navigate(`/scans/${scan.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <header>
        <p className="text-xs font-semibold tracking-[0.16em] text-sky-300/80 uppercase">New scan</p>
        <h1 className="mt-2 text-2xl font-semibold text-white">Run an assessment</h1>
      </header>

      {targets.length === 0 ? (
        <EmptyState message="No targets registered." hint={<span>Register a target first on the <Link to="/targets" className="text-sky-300 underline">Targets</Link> page.</span>} />
      ) : (
        <Card title="Scan configuration">
          <form onSubmit={submit} className="space-y-5">
            <Field label="Target">
              <select id="scan-target" className={inputCls} value={targetId} onChange={(e) => setTargetId(e.target.value)} required>
                <option value="">Select a target…</option>
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>{t.name} — {t.base_url}</option>
                ))}
              </select>
            </Field>

            <label className="flex items-start gap-3 text-sm text-slate-300">
              <input type="checkbox" className="mt-1" checked={dynamic} onChange={(e) => setDynamic(e.target.checked)} />
              <span>
                <span className="font-medium">Dynamic testing</span>
                <span className="block text-xs text-slate-500">
                  Actively probe endpoints (BOLA, BFLA, mass assignment, injection indicators,
                  rate limiting). Uses only the test accounts below — conservative request limits.
                </span>
              </span>
            </label>

            {isExternal && (
              <label className="flex items-start gap-3 rounded-md border border-amber-900/60 bg-amber-950/30 p-3 text-sm text-amber-200">
                <input type="checkbox" className="mt-1" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
                <span>
                  <span className="font-medium">I am authorized to scan this target</span>
                  <span className="block text-xs text-amber-200/70">
                    Required for external targets. Confirms you own or have written permission
                    to test {selected?.base_url}.
                  </span>
                </span>
              </label>
            )}

            {dynamic && (
              <div className="rounded-md border border-line bg-panel/60 p-4">
                <p className="mb-3 text-xs font-medium tracking-wide text-slate-400 uppercase">Test accounts (bearer tokens)</p>
                <div className="grid gap-3 md:grid-cols-3">
                  <Field label="User A token"><input className={`${inputCls} font-mono text-xs`} value={accounts.user_a} onChange={(e) => setAccounts({ ...accounts, user_a: e.target.value })} placeholder="e.g. lab-token-alice" /></Field>
                  <Field label="User B token"><input className={`${inputCls} font-mono text-xs`} value={accounts.user_b} onChange={(e) => setAccounts({ ...accounts, user_b: e.target.value })} placeholder="e.g. lab-token-bob" /></Field>
                  <Field label="Admin token"><input className={`${inputCls} font-mono text-xs`} value={accounts.admin} onChange={(e) => setAccounts({ ...accounts, admin: e.target.value })} placeholder="e.g. lab-token-admin" /></Field>
                </div>
                <p className="mt-3 text-xs text-slate-500">
                  BOLA checks need two user tokens; BFLA checks benefit from an admin token.
                  Lab tokens are listed on the <Link to="/lab" className="text-sky-300 underline">Lab page</Link>.
                </p>
              </div>
            )}

            <Field label="Auth token for all requests (optional)">
              <input className={`${inputCls} font-mono text-xs`} value={authToken} onChange={(e) => setAuthToken(e.target.value)} placeholder="Bearer token applied to every request" />
            </Field>

            {error && <p className="rounded-md border border-red-900 bg-red-950/40 px-4 py-2 text-sm text-red-300">{error}</p>}

            <div className="flex gap-2">
              <button className={btnPrimary} disabled={busy || !targetId}>
                {busy ? "Scanning…" : "Start scan"}
              </button>
              <Link className={btnGhost} to="/scans">Cancel</Link>
            </div>
            {busy && <p className="text-xs text-slate-500">The scan runs synchronously and may take up to a minute for large APIs.</p>}
          </form>
        </Card>
      )}
    </div>
  );
}
