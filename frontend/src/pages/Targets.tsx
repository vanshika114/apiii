import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import { api, ApiError, type Target } from "../api/client.ts";
import { btnGhost, btnPrimary, Card, EmptyState, Field, inputCls } from "../components/ui.tsx";

export function Targets() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [specTarget, setSpecTarget] = useState<Target | null>(null);

  const load = () => api.targets.list().then(setTargets).catch((e) => setError(String(e)));
  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="space-y-6">
      <header className="flex items-end justify-between">
        <div>
          <p className="text-xs font-semibold tracking-[0.16em] text-sky-300/80 uppercase">Targets</p>
          <h1 className="mt-2 text-2xl font-semibold text-white">API targets</h1>
        </div>
        <button className={btnPrimary} onClick={() => setShowForm((v) => !v)}>
          {showForm ? "Close" : "Register target"}
        </button>
      </header>

      {error && <p className="rounded-md border border-red-900 bg-red-950/40 px-4 py-2 text-sm text-red-300">{error}</p>}
      {notice && <p className="rounded-md border border-emerald-900 bg-emerald-950/40 px-4 py-2 text-sm text-emerald-300">{notice}</p>}

      {showForm && <TargetForm onCreated={() => { setShowForm(false); load(); }} />}
      {specTarget && (
        <SpecImport target={specTarget} onDone={(msg) => { setNotice(msg); setSpecTarget(null); }} onCancel={() => setSpecTarget(null)} />
      )}

      {targets.length === 0 ? (
        <EmptyState
          message="No targets registered."
          hint="Register an API target, then import its OpenAPI spec to discover endpoints."
        />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs tracking-wide text-slate-500 uppercase">
                  <th className="pb-2 pr-4">Name</th>
                  <th className="pb-2 pr-4">Base URL</th>
                  <th className="pb-2 pr-4">Type</th>
                  <th className="pb-2 pr-4">Endpoints</th>
                  <th className="pb-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {targets.map((t) => (
                  <TargetRow key={t.id} target={t} onImport={() => setSpecTarget(t)} onDeleted={load} />
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}

function TargetForm({ onCreated }: { onCreated: () => void }) {
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [description, setDescription] = useState("");
  const [targetType, setTargetType] = useState<"external" | "lab">("external");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.targets.create({ name, base_url: baseUrl, description, target_type: targetType });
      onCreated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Register a target">
      <form onSubmit={submit} className="grid gap-4 md:grid-cols-2">
        <Field label="Name">
          <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} required />
        </Field>
        <Field label="Base URL">
          <input className={inputCls} value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="https://api.example.com" required />
        </Field>
        <Field label="Description">
          <input className={inputCls} value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Field label="Target type">
          <select className={inputCls} value={targetType} onChange={(e) => setTargetType(e.target.value as "external" | "lab")}>
            <option value="external">External (requires authorization to scan)</option>
            <option value="lab">Local lab (localhost allowed)</option>
          </select>
        </Field>
        {error && <p className="text-sm text-red-400 md:col-span-2">{error}</p>}
        <div className="md:col-span-2">
          <button className={btnPrimary} disabled={busy}>{busy ? "Registering…" : "Register"}</button>
        </div>
      </form>
    </Card>
  );
}

function TargetRow({ target, onImport, onDeleted }: { target: Target; onImport: () => void; onDeleted: () => void }) {
  const [endpoints, setEndpoints] = useState<number | null>(null);
  useEffect(() => {
    api.targets.endpoints(target.id).then((eps) => setEndpoints(eps.length)).catch(() => setEndpoints(null));
  }, [target.id]);

  async function remove() {
    if (!window.confirm(`Delete target "${target.name}" and all its scans?`)) return;
    await api.targets.remove(target.id);
    onDeleted();
  }

  return (
    <tr>
      <td className="py-3 pr-4 font-medium text-slate-200">{target.name}</td>
      <td className="max-w-xs truncate py-3 pr-4 font-mono text-xs text-slate-400">{target.base_url}</td>
      <td className="py-3 pr-4 text-slate-400">{target.target_type}</td>
      <td className="py-3 pr-4 text-slate-300">{endpoints ?? "—"}</td>
      <td className="py-3 text-right">
        <div className="flex justify-end gap-2">
          <button className="text-xs text-sky-300 hover:underline" onClick={onImport}>Import spec</button>
          <Link className="text-xs text-sky-300 hover:underline" to={`/scans?target=${target.id}`}>Scans</Link>
          <Link className="text-xs text-sky-300 hover:underline" to={`/endpoints?target=${target.id}`}>Endpoints</Link>
          <button className="text-xs text-red-400 hover:underline" onClick={remove}>Delete</button>
        </div>
      </td>
    </tr>
  );
}

function SpecImport({ target, onDone, onCancel }: { target: Target; onDone: (msg: string) => void; onCancel: () => void }) {
  const [mode, setMode] = useState<"paste" | "url">("paste");
  const [content, setContent] = useState("");
  const [specUrl, setSpecUrl] = useState(target.base_url.replace(/\/$/, "") + "/openapi.json");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = mode === "paste"
        ? { content, name: "imported-spec" }
        : { spec_url: specUrl, name: "imported-spec" };
      const res = await api.targets.importSpec(target.id, body);
      onDone(`Imported ${res.endpoints_discovered} endpoint(s) from "${res.spec.title ?? "spec"}".`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function onFile(file: File | undefined) {
    if (!file) return;
    file.text().then(setContent);
  }

  return (
    <Card title={`Import OpenAPI spec — ${target.name}`}>
      <form onSubmit={submit} className="space-y-4">
        <div className="flex gap-2 text-sm">
          <button type="button" className={mode === "paste" ? "text-sky-300" : "text-slate-500"} onClick={() => setMode("paste")}>Paste / upload</button>
          <span className="text-slate-600">|</span>
          <button type="button" className={mode === "url" ? "text-sky-300" : "text-slate-500"} onClick={() => setMode("url")}>Fetch from URL</button>
        </div>
        {mode === "paste" ? (
          <div className="space-y-2">
            <textarea
              className={`${inputCls} h-40 font-mono text-xs`}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Paste OpenAPI JSON or YAML here…"
              required
            />
            <input ref={fileRef} type="file" accept=".json,.yaml,.yml" className="text-xs text-slate-400"
              onChange={(e) => onFile(e.target.files?.[0])} />
          </div>
        ) : (
          <Field label="Spec URL">
            <input className={inputCls} value={specUrl} onChange={(e) => setSpecUrl(e.target.value)} required />
          </Field>
        )}
        {error && <p className="text-sm text-red-400">{error}</p>}
        <div className="flex gap-2">
          <button className={btnPrimary} disabled={busy}>{busy ? "Importing…" : "Import"}</button>
          <button type="button" className={btnGhost} onClick={onCancel}>Cancel</button>
        </div>
      </form>
    </Card>
  );
}
