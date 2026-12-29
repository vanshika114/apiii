import { useEffect, useState } from "react";

import { api, type LabInfo } from "../api/client.ts";
import { Card, EmptyState } from "../components/ui.tsx";

const VULNS = [
  {
    name: "Broken Object Level Authorization (BOLA)",
    path: "/lab/v1/users/{user_id}",
    owasp: "API1:2023",
    desc: "Any authenticated user can read any other user's record by changing the ID.",
  },
  {
    name: "Broken Function Level Authorization (BFLA)",
    path: "/lab/v1/admin/users",
    owasp: "API5:2023",
    desc: "Admin functionality is reachable by any authenticated, non-admin user.",
  },
  {
    name: "Broken Authentication",
    path: "/lab/v1/auth/login",
    owasp: "API2:2023",
    desc: "Login accepts any password and has no rate limiting or token expiry.",
  },
  {
    name: "Mass Assignment",
    path: "/lab/v1/items",
    owasp: "API3:2023",
    desc: "Client-supplied privilege fields (is_admin, role) are persisted verbatim.",
  },
  {
    name: "Security Misconfiguration",
    path: "/lab/v1/config · /lab/v1/error",
    owasp: "API8:2023",
    desc: "Debug internals exposed; error endpoint returns full tracebacks.",
  },
  {
    name: "Missing Rate Limiting",
    path: "/lab/v1/ratelimited/data",
    owasp: "API4:2023",
    desc: "Unlimited requests are always served — no 429 responses.",
  },
  {
    name: "Improper Inventory Management",
    path: "/lab/v1/internal/metrics",
    owasp: "API9:2023",
    desc: "Undocumented operational endpoint reachable without authentication.",
  },
  {
    name: "Unsafe API Consumption",
    path: "/lab/v1/fetch?url=",
    owasp: "API10:2023",
    desc: "Accepts an arbitrary URL parameter — the classic SSRF pattern.",
  },
  {
    name: "Injection Indicator",
    path: "/lab/v1/search?q=",
    owasp: "API8:2023",
    desc: "Crafted input triggers verbose database error messages.",
  },
];

export function Lab() {
  const [info, setInfo] = useState<LabInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.lab.info().then(setInfo).catch((e) => setError(String(e)));
  }, []);

  return (
    <div className="space-y-6">
      <header>
        <p className="text-xs font-semibold tracking-[0.16em] text-sky-300/80 uppercase">Vulnerable Lab</p>
        <h1 className="mt-2 text-2xl font-semibold text-white">Isolated test API</h1>
      </header>

      {error ? (
        <EmptyState message="Could not load lab info." hint={error} />
      ) : !info ? (
        <p className="py-8 text-center text-sm text-slate-500">Loading…</p>
      ) : (
        <>
          <Card title="About">
            <p className="text-sm text-slate-300">{info.description}</p>
            <dl className="mt-4 grid gap-3 text-sm md:grid-cols-2">
              <div><dt className="text-xs text-slate-500 uppercase">Base URL</dt><dd className="mt-1 font-mono text-sky-300">{info.base_url}</dd></div>
              <div><dt className="text-xs text-slate-500 uppercase">OpenAPI</dt><dd className="mt-1 font-mono text-sky-300">{info.openapi_url}</dd></div>
              <div className="md:col-span-2"><dt className="text-xs text-slate-500 uppercase">Start command</dt><dd className="mt-1 font-mono text-xs text-slate-300">{info.start_command}</dd></div>
            </dl>
            <p className="mt-4 rounded-md border border-amber-900/60 bg-amber-950/30 px-4 py-2 text-sm text-amber-200">{info.warning}</p>
          </Card>

          <Card title="Test accounts">
            <div className="grid gap-3 font-mono text-xs md:grid-cols-3">
              <div className="rounded-md border border-line bg-panel/60 p-3">
                <p className="text-slate-400">user_a (alice)</p>
                <p className="mt-1 text-slate-300">token: lab-token-alice</p>
              </div>
              <div className="rounded-md border border-line bg-panel/60 p-3">
                <p className="text-slate-400">user_b (bob)</p>
                <p className="mt-1 text-slate-300">token: lab-token-bob</p>
              </div>
              <div className="rounded-md border border-line bg-panel/60 p-3">
                <p className="text-slate-400">admin</p>
                <p className="mt-1 text-slate-300">token: lab-token-admin</p>
              </div>
            </div>
          </Card>

          <Card title="Vulnerable endpoints (/lab/v1) vs secure counterparts (/lab/v2)">
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-line text-left text-xs tracking-wide text-slate-500 uppercase">
                    <th className="pb-2 pr-4">Vulnerability</th>
                    <th className="pb-2 pr-4">OWASP</th>
                    <th className="pb-2 pr-4">Endpoint</th>
                    <th className="pb-2">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {VULNS.map((v) => (
                    <tr key={v.name}>
                      <td className="py-2.5 pr-4 font-medium text-slate-200">{v.name}</td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-slate-400">{v.owasp}</td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-sky-300">{v.path}</td>
                      <td className="py-2.5 text-xs text-slate-400">{v.desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-4 text-xs text-slate-500">
              Full explanations: <code>docs/VULNERABILITIES.md</code>. Secure counterparts live under{" "}
              <code className="text-sky-300">{info.secure_prefix}</code>.
            </p>
          </Card>
        </>
      )}
    </div>
  );
}
