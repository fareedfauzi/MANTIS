"""API Endpoints Catalog router.

Introspects the live FastAPI application routes and OpenAPI schema so external
services, scripts, and analysts always see an accurate, up-to-date directory of
available MANTIS HTTP endpoints, parameters, request schemas, and auth modes.
"""
from __future__ import annotations

import inspect
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, FastAPI, Request
from fastapi.routing import APIRoute

import deployment_config

_CATEGORY_PREFIXES = [
    ("/api/agent/", "Hermes Agent API"),
    ("/api/auth/", "Authentication & Team"),
    ("/api/admin/", "Authentication & Team"),
    ("/api/users", "Authentication & Team"),
    ("/api/user/", "Authentication & Team"),
    ("/api/search", "IOC Search & Enrichment"),
    ("/api/query", "IOC Search & Enrichment"),
    ("/api/ioc", "IOC Search & Enrichment"),
    ("/api/history", "IOC Search & Enrichment"),
    ("/api/providers", "IOC Search & Enrichment"),
    ("/api/vt", "IOC Search & Enrichment"),
    ("/api/shodan", "IOC Search & Enrichment"),
    ("/api/censys", "IOC Search & Enrichment"),
    ("/api/validin", "IOC Search & Enrichment"),
    ("/api/urlscan", "IOC Search & Enrichment"),
    ("/api/abuseipdb", "IOC Search & Enrichment"),
    ("/api/otx", "IOC Search & Enrichment"),
    ("/api/threatfox", "IOC Search & Enrichment"),
    ("/api/pulsedive", "IOC Search & Enrichment"),
    ("/api/driftnet", "IOC Search & Enrichment"),
    ("/api/silentpush", "IOC Search & Enrichment"),
    ("/api/dnsdumpster", "IOC Search & Enrichment"),
    ("/api/triage", "IOC Search & Enrichment"),
    ("/api/ha-", "IOC Search & Enrichment"),
    ("/api/cb-", "IOC Search & Enrichment"),
    ("/api/malshare", "IOC Search & Enrichment"),
    ("/api/threatcluster", "IOC Search & Enrichment"),
    ("/api/archive-", "IOC Search & Enrichment"),
    ("/api/github-", "IOC Search & Enrichment"),
    ("/api/twitter-", "IOC Search & Enrichment"),
    ("/api/config", "System & Settings"),
    ("/api/deployment", "System & Settings"),
    ("/api/staging", "System & Settings"),
    ("/api/meta", "System & Settings"),
    ("/api/tools", "System & Settings"),
    ("/api/catalog", "System & Settings"),
    ("/api/todays-intelligence", "Threat Intelligence"),
    ("/api/cti", "Threat Intelligence"),
    ("/api/intel-reports", "Threat Intelligence"),
    ("/api/poc", "Threat Intelligence"),
    ("/api/osv", "Threat Intelligence"),
    ("/api/ransomware", "Threat Intelligence"),
    ("/api/ransomlook", "Threat Intelligence"),
    ("/api/rwlive", "Threat Intelligence"),
    ("/api/orkl", "Threat Intelligence"),
    ("/api/tweetfeed", "Threat Intelligence"),
    ("/api/malware-news", "Threat Intelligence"),
    ("/api/feeds", "Data Feeds & Exposure"),
    ("/api/netapi", "Data Feeds & Exposure"),
    ("/api/offensive-ai", "Data Feeds & Exposure"),
    ("/api/offensive-agency", "Data Feeds & Exposure"),
    ("/api/exposure", "Data Feeds & Exposure"),
    ("/api/infra", "Infrastructure & C2 Hunting"),
    ("/api/c2", "Infrastructure & C2 Hunting"),
    ("/api/opendir", "Infrastructure & C2 Hunting"),
    ("/api/galaxy", "Threat Knowledge"),
    ("/api/misp", "Threat Knowledge"),
    ("/api/threat-actor", "Threat Knowledge"),
    ("/api/ktip", "Threat Knowledge"),
    ("/api/hunting-library", "Detection Engineering"),
    ("/api/sigma", "Detection Engineering"),
    ("/api/yara", "Detection Engineering"),
    ("/api/ai/", "MANTIS AI & Reports"),
    ("/api/reports", "MANTIS AI & Reports"),
    ("/api/ti-cases", "TI Case Manager"),
    ("/api/ti/", "TI Case Manager"),
    ("/api/binary-lab", "Binary Lab & Malware"),
    ("/api/binary-reversing", "Binary Lab & Malware"),
    ("/api/malware-db", "Binary Lab & Malware"),
    ("/api/samples", "Binary Lab & Malware"),
    ("/api/similarity", "Sample Similarity"),
    ("/api/x-monitor", "Monitoring & Collection"),
    ("/api/breach", "Monitoring & Collection"),
    ("/api/credential-stealer", "Credential Stealer"),
    ("/api/tg/", "Telegram & Discord"),
    ("/api/discord", "Telegram & Discord"),
]

_PUBLIC_PATHS = {
    "/api/auth/login",
    "/api/auth/logout",
    "/api/auth/status",
    "/api/auth/mode",
    "/api/deployment/mode",
    "/api/health",
    "/api/version",
}


def _categorize_path(path: str) -> str:
    low = path.lower()
    for prefix, label in _CATEGORY_PREFIXES:
        if low.startswith(prefix):
            return label
    parts = [p for p in low.split("/") if p and p != "api"]
    if parts:
        return parts[0].replace("-", " ").replace("_", " ").title()
    return "General"


def _humanize_name(name: str) -> str:
    cleaned = re.sub(r"^(api_|get_|post_|put_|delete_|patch_)", "", str(name or ""))
    return cleaned.replace("_", " ").strip().capitalize() or "Endpoint"


def _detect_auth_mode(route: APIRoute) -> str:
    path = route.path
    if path.startswith("/api/agent/"):
        return "agent_token"
    if path in _PUBLIC_PATHS:
        return "public"
    for dep in getattr(route.dependant, "dependencies", []) or []:
        call_name = getattr(getattr(dep, "call", None), "__name__", "")
        if "admin" in call_name.lower():
            return "admin"
    return "session"


def _resolve_schema(schema: Dict[str, Any], components: Dict[str, Any], depth: int = 0) -> Any:
    if not isinstance(schema, dict) or depth > 3:
        return {}
    if "$ref" in schema:
        ref_name = schema["$ref"].split("/")[-1]
        target = components.get("schemas", {}).get(ref_name, {})
        return _resolve_schema(target, components, depth + 1)
    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        for opt in schema["anyOf"]:
            if isinstance(opt, dict) and opt.get("type") != "null":
                return _resolve_schema(opt, components, depth + 1)
    stype = schema.get("type")
    if stype == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        example: Dict[str, Any] = {}
        for k, v in list(props.items())[:24]:
            if "default" in v and v["default"] is not None:
                example[k] = v["default"]
            else:
                example[k] = _resolve_schema(v, components, depth + 1)
        return example
    if stype == "array":
        items = schema.get("items") or {}
        return [_resolve_schema(items, components, depth + 1)]
    if stype == "boolean":
        return False
    if stype == "integer":
        return 0
    if stype == "number":
        return 0.0
    return schema.get("default", "")


def _extract_openapi_details(openapi: Dict[str, Any], path: str, method: str) -> Dict[str, Any]:
    op = (openapi.get("paths") or {}).get(path, {}).get(method.lower(), {})
    components = openapi.get("components") or {}

    params: List[Dict[str, Any]] = []
    for p in op.get("parameters") or []:
        if not isinstance(p, dict):
            continue
        pschema = p.get("schema") or {}
        params.append({
            "name": p.get("name", ""),
            "in": p.get("in", "query"),
            "required": bool(p.get("required", False)),
            "type": pschema.get("type", "string"),
            "default": pschema.get("default"),
        })

    req_body: Optional[Dict[str, Any]] = None
    body_obj = op.get("requestBody")
    if isinstance(body_obj, dict):
        content = body_obj.get("content") or {}
        if "application/json" in content:
            schema = (content["application/json"] or {}).get("schema") or {}
            req_body = {
                "content_type": "application/json",
                "required": bool(body_obj.get("required", False)),
                "example": _resolve_schema(schema, components),
            }
        elif "multipart/form-data" in content:
            schema = (content["multipart/form-data"] or {}).get("schema") or {}
            req_body = {
                "content_type": "multipart/form-data",
                "required": bool(body_obj.get("required", False)),
                "example": _resolve_schema(schema, components),
            }

    return {
        "summary": op.get("summary") or "",
        "description": op.get("description") or "",
        "parameters": params,
        "request_body": req_body,
    }


def every_route(router: Any):
    """All routes, also those of included routers. Older versions of FastAPI copy them into the application, newer ones keep them in the router."""
    for route in router.routes:
        if inner := getattr(route, "original_router", None):
            yield from every_route(inner)
        else:
            yield route


def build_router(app_ref: FastAPI) -> APIRouter:
    router = APIRouter(tags=["API Catalog"])

    @router.get("/api/catalog/endpoints")
    def list_api_endpoints(request: Request):
        """Return a live catalog of all HTTP /api/* endpoints exposed by MANTIS."""
        openapi = app_ref.openapi()
        endpoints: List[Dict[str, Any]] = []
        category_counts: Dict[str, int] = {}
        method_counts: Dict[str, int] = {}

        for route in every_route(app_ref):
            if not isinstance(route, APIRoute):
                continue
            path = route.path or ""
            if not path.startswith("/api/"):
                continue

            methods = sorted(m for m in (route.methods or set()) if m not in ("HEAD", "OPTIONS"))
            auth_mode = _detect_auth_mode(route)
            category = _categorize_path(path)
            doc = inspect.getdoc(route.endpoint) or ""
            first_doc_line = doc.splitlines()[0].strip() if doc else ""

            for method in methods:
                details = _extract_openapi_details(openapi, path, method)
                summary = details["summary"] or _humanize_name(route.name)
                description = details["description"] or first_doc_line
                endpoints.append({
                    "method": method,
                    "path": path,
                    "category": category,
                    "auth": auth_mode,
                    "summary": summary,
                    "description": description,
                    "parameters": details["parameters"],
                    "request_body": details["request_body"],
                })
                category_counts[category] = category_counts.get(category, 0) + 1
                method_counts[method] = method_counts.get(method, 0) + 1

        endpoints.sort(key=lambda e: (e["category"], e["path"], e["method"]))
        base_url = str(request.base_url).rstrip("/")

        return {
            "base_url": base_url,
            "server_mode": deployment_config.is_server_mode(),
            "openapi_url": "/openapi.json",
            "docs_url": "/docs",
            "total": len(endpoints),
            "methods": method_counts,
            "categories": [
                {"name": name, "count": count}
                for name, count in sorted(category_counts.items(), key=lambda x: x[0])
            ],
            "endpoints": endpoints,
        }

    return router
