# Contributing to API Sentinel

Thanks for contributing. This project values correctness and honest reporting
over feature count — please read `SECURITY.md` before touching scanner code.

## Setup

Follow the Quick Start in `README.md`. Backend tests run with pytest; frontend
validation is `npm run build` + `npm test`.

## Conventions

- **Backend**: Python 3.11+, type hints on public functions, Pydantic schemas
  at API boundaries, SQLAlchemy 2.x style (`Mapped`/`mapped_column`).
- **Frontend**: TypeScript strict, function components, Tailwind utility
  classes, no fabricated data — every metric must come from the API.
- **Scanner checks**: each check is a single async function
  `check(ctx) -> list[FindingDraft]` registered in
  `app/scanner/engine.py`. Checks must respect `ctx.budget_ok()` and never
  perform destructive requests.
- **Findings**: never mark something "confirmed" without evidence. Use
  `confidence="potential"` or `"informational"` when verification is
  incomplete.

## Adding a scanner check

1. Add an async function in `app/scanner/checks/http_checks.py` (active) or
   `spec_checks.py` (static).
2. Return `FindingDraft` objects with title, category, severity, confidence,
   check_id, owasp mapping, explanation, impact, remediation, evidence.
3. Register it in `SPEC_CHECKS`/`HTTP_CHECKS` in `app/scanner/engine.py`.
4. Add tests: unit-test against the lab (`tests/test_http_checks.py` pattern)
   proving it fires on `/lab/v1` and stays silent on `/lab/v2` where a secure
   counterpart exists.

## Tests

```powershell
cd backend; .\.venv\Scripts\python.exe -m pytest -q
cd ..\frontend; npm test; npm run build
```

New features are not done until tests pass and `BUILD_LOG.md` is updated.
