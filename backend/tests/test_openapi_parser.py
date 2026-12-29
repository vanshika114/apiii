"""Tests for the OpenAPI discovery parser."""

import json

import pytest

from app.discovery.openapi_parser import SpecParseError, parse_spec

JSON_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Test API", "version": "1.2.0"},
    "servers": [{"url": "https://api.example.com/v1"}],
    "components": {
        "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}
    },
    "security": [{"bearerAuth": []}],
    "paths": {
        "/users/{id}": {
            "get": {
                "operationId": "getUser",
                "summary": "Get a user",
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
                    {"name": "verbose", "in": "query", "schema": {"type": "string"}},
                ],
                "security": [{"bearerAuth": []}],
                "responses": {"200": {"description": "ok"}},
            },
            "delete": {
                "summary": "Delete a user",
                "security": [],
                "responses": {},
            },
        },
        "/items": {
            "post": {
                "summary": "Create item",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"name": {"type": "string"}},
                            }
                        }
                    },
                },
                "responses": {},
            }
        },
    },
}

YAML_SPEC = """
openapi: 3.0.0
info:
  title: YAML API
  version: 0.1.0
paths:
  /ping:
    get:
      summary: Ping
      responses:
        '200':
          description: ok
"""


def test_parse_json_spec_endpoints_and_auth() -> None:
    parsed = parse_spec(json.dumps(JSON_SPEC))
    assert parsed.title == "Test API"
    assert parsed.version == "1.2.0"
    assert parsed.base_path == "https://api.example.com/v1"
    assert parsed.has_global_security is True
    assert "bearerAuth" in parsed.security_schemes

    by_key = {(e.method, e.path): e for e in parsed.endpoints}
    assert ("GET", "/users/{id}") in by_key
    assert ("DELETE", "/users/{id}") in by_key
    assert ("POST", "/items") in by_key

    get_user = by_key[("GET", "/users/{id}")]
    assert get_user.requires_auth is True
    assert get_user.operation_id == "getUser"
    assert {p["name"] for p in get_user.parameters} == {"id", "verbose"}

    # Explicit empty security overrides global security.
    assert by_key[("DELETE", "/users/{id}")].requires_auth is False
    # Global security applies when operation omits it.
    assert by_key[("POST", "/items")].requires_auth is True


def test_parse_json_spec_request_body() -> None:
    parsed = parse_spec(json.dumps(JSON_SPEC))
    post = next(e for e in parsed.endpoints if e.method == "POST")
    assert post.request_body["content_types"] == ["application/json"]
    assert post.request_body["schema"]["type"] == "object"
    assert post.request_body["required"] is True


def test_parse_yaml_spec() -> None:
    parsed = parse_spec(YAML_SPEC)
    assert parsed.title == "YAML API"
    assert len(parsed.endpoints) == 1
    assert parsed.endpoints[0].method == "GET"
    assert parsed.endpoints[0].path == "/ping"


def test_parse_rejects_absolute_and_protocol_relative_paths() -> None:
    for bad_path in ("http://evil.example.com/x", "//evil.example.com/x", "evil.com/x"):
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "t", "version": "1"},
            "paths": {bad_path: {"get": {"responses": {}}}},
        }
        with pytest.raises(SpecParseError):
            parse_spec(json.dumps(spec))


def test_parse_rejects_empty_and_non_spec() -> None:
    with pytest.raises(SpecParseError):
        parse_spec("")
    with pytest.raises(SpecParseError):
        parse_spec('{"foo": "bar"}')
    with pytest.raises(SpecParseError):
        parse_spec("openapi: 3.0.0\ninfo: {title: x}\npaths: {}")
