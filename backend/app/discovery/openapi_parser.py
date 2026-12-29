"""Parse OpenAPI 3.x documents (JSON or YAML) into endpoint records.

This is a deliberately lightweight parser: it extracts the information the
scanner needs (paths, methods, parameters, request bodies, security
requirements) without validating the whole document. Malformed documents
raise :class:`SpecParseError` with a readable message.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import yaml

HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


class SpecParseError(ValueError):
    """Raised when an OpenAPI document cannot be parsed."""


@dataclass
class DiscoveredEndpoint:
    """One operation extracted from an OpenAPI document."""

    method: str
    path: str
    operation_id: str = ""
    summary: str = ""
    description: str = ""
    parameters: list[dict[str, Any]] = field(default_factory=list)
    request_body: dict[str, Any] = field(default_factory=dict)
    requires_auth: bool = False
    security: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ParsedSpec:
    """Result of parsing a full OpenAPI document."""

    title: str
    version: str
    openapi_version: str
    base_path: str
    endpoints: list[DiscoveredEndpoint]
    security_schemes: dict[str, Any]
    has_global_security: bool
    raw: dict[str, Any]


def parse_spec(content: str) -> ParsedSpec:
    """Parse OpenAPI JSON or YAML text into a :class:`ParsedSpec`."""
    text = content.strip()
    if not text:
        raise SpecParseError("Specification content is empty")

    data: Any
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise SpecParseError(f"Not valid JSON or YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise SpecParseError("Specification must be a JSON/YAML object")

    if "openapi" not in data and "swagger" not in data:
        raise SpecParseError("Document does not look like an OpenAPI/Swagger specification")

    info = data.get("info") or {}
    servers = data.get("servers") or []
    base_path = ""
    if servers and isinstance(servers[0], dict):
        base_path = str(servers[0].get("url", "")).rstrip("/")
    elif "basePath" in data:  # Swagger 2.0
        base_path = str(data.get("basePath", "")).rstrip("/")

    components = data.get("components") or {}
    security_schemes = components.get("securitySchemes") or data.get("securityDefinitions") or {}
    if not isinstance(security_schemes, dict):
        security_schemes = {}

    global_security = data.get("security") or []
    has_global_security = bool(global_security)

    paths = data.get("paths") or {}
    if not isinstance(paths, dict) or not paths:
        raise SpecParseError("Specification contains no paths")

    endpoints: list[DiscoveredEndpoint] = []
    for path, item in paths.items():
        # Paths must be relative. Absolute URLs ("http://…") or protocol-
        # relative paths ("//…") are rejected: they could smuggle requests to
        # destinations that bypass scan-target validation (SSRF).
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            raise SpecParseError(
                f"Invalid path key {path!r}: paths must start with a single '/'"
            )
        if not isinstance(item, dict):
            continue
        # Path-item level parameters apply to every operation.
        path_params = [p for p in item.get("parameters", []) if isinstance(p, dict)]
        for method, operation in item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            op_params = [p for p in operation.get("parameters", []) if isinstance(p, dict)]
            # Merge: operation params override path params by (name, in).
            merged = {f"{p.get('name')}:{p.get('in')}": p for p in path_params}
            merged.update({f"{p.get('name')}:{p.get('in')}": p for p in op_params})

            op_security = operation.get("security", global_security if has_global_security else None)
            # security: [] explicitly means "no auth required"; None inherits.
            if "security" in operation:
                requires_auth = bool(operation["security"])
                security = operation["security"] if isinstance(operation["security"], list) else []
            elif has_global_security:
                requires_auth = True
                security = global_security if isinstance(global_security, list) else []
            else:
                requires_auth = False
                security = []

            request_body = _summarize_request_body(operation)

            endpoints.append(
                DiscoveredEndpoint(
                    method=method.upper(),
                    path=str(path),
                    operation_id=str(operation.get("operationId", "")),
                    summary=str(operation.get("summary", "")),
                    description=str(operation.get("description", "")),
                    parameters=list(merged.values()),
                    request_body=request_body,
                    requires_auth=requires_auth,
                    security=security if isinstance(security, list) else [],
                )
            )

    if not endpoints:
        raise SpecParseError("Specification contains no operations")

    return ParsedSpec(
        title=str(info.get("title", "Untitled API")),
        version=str(info.get("version", "0.0.0")),
        openapi_version=str(data.get("openapi", data.get("swagger", "unknown"))),
        base_path=base_path,
        endpoints=endpoints,
        security_schemes=security_schemes,
        has_global_security=has_global_security,
        raw=data,
    )


def _summarize_request_body(operation: dict[str, Any]) -> dict[str, Any]:
    """Extract a compact description of the request body schema."""
    body = operation.get("requestBody")
    if isinstance(body, dict):
        content = body.get("content") or {}
        media = next(iter(content.values()), {}) if isinstance(content, dict) else {}
        schema = media.get("schema") if isinstance(media, dict) else None
        return {
            "content_types": list(content.keys()) if isinstance(content, dict) else [],
            "schema": schema if isinstance(schema, dict) else {},
            "required": bool(body.get("required", False)),
        }
    # Swagger 2.0 body parameters.
    for param in operation.get("parameters", []):
        if isinstance(param, dict) and param.get("in") == "body":
            return {
                "content_types": ["application/json"],
                "schema": param.get("schema") or {},
                "required": bool(param.get("required", False)),
            }
    return {}
