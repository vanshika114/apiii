"""Bundled vulnerable API lab.

This package is intentionally separate from the production scanner code. It
implements a small synthetic API that contains deliberately vulnerable
endpoints (``/lab/v1``) and secure counterparts (``/lab/v2``) used to verify
that scanner checks actually detect real weaknesses — and that they do not
fire on properly implemented endpoints.

All data is synthetic. The lab binds to localhost by default and must never
be exposed to the public internet.
"""
