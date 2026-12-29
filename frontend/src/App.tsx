import { BrowserRouter, Route, Routes } from "react-router-dom";

import { useBackendConnection } from "./hooks/useBackendConnection.ts";
import { Dashboard } from "./pages/Dashboard.tsx";
import { Endpoints } from "./pages/Endpoints.tsx";
import { Findings } from "./pages/Findings.tsx";
import { Lab } from "./pages/Lab.tsx";
import { NewScan, Scans } from "./pages/Scans.tsx";
import { ScanDetail } from "./pages/ScanDetail.tsx";
import { Targets } from "./pages/Targets.tsx";
import { Sidebar } from "./components/Sidebar.tsx";

export default function App() {
  const { state, retry } = useBackendConnection();

  return (
    <BrowserRouter>
      <div className="min-h-screen bg-ink text-slate-200">
        <div className="mx-auto flex min-h-screen w-full max-w-[1440px] flex-col md:flex-row">
          <Sidebar state={state} />
          <main className="flex-1 px-5 py-6 md:px-8 md:py-8">
            {state.kind === "unreachable" && (
              <div className="mb-6 flex items-center justify-between rounded-lg border border-amber-900/60 bg-amber-950/30 px-4 py-3 text-sm text-amber-200">
                <span>{state.message} — is the backend running? (uvicorn app.main:app --port 8000)</span>
                <button
                  type="button"
                  onClick={retry}
                  className="ml-4 rounded-md border border-amber-800 px-3 py-1 text-xs hover:bg-amber-900/40"
                >
                  Retry
                </button>
              </div>
            )}
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/targets" element={<Targets />} />
              <Route path="/scans" element={<Scans />} />
              <Route path="/scans/new" element={<NewScan />} />
              <Route path="/scans/:id" element={<ScanDetail />} />
              <Route path="/findings" element={<Findings />} />
              <Route path="/endpoints" element={<Endpoints />} />
              <Route path="/lab" element={<Lab />} />
            </Routes>
          </main>
        </div>
      </div>
    </BrowserRouter>
  );
}
