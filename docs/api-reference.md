# API Reference

MANTIS exposes a REST API under `/api/`. The web interface uses the same endpoints. This page lists how the API works. Each feature guide has its own endpoint table.

## Interactive docs

FastAPI generates interactive docs at `/docs` (Swagger UI) and the schema at `/openapi.json`. Use them to try endpoints.

## Authentication

- Sign in with `POST /api/auth/login`. The session is kept in a cookie.
- `GET /api/auth/me` returns the signed-in user.
- Most endpoints require a session. Requests without one return `401`.
- Roles control what a user can change. See [Getting Started](getting-started.md#roles).

## Conventions

- JSON in and out. Search and list endpoints accept query parameters for filters, paging and limits.
- Long-running jobs return a progress id; poll the matching `progress` or `jobs` endpoint.
- Errors use standard HTTP codes. `400` is a bad request, `401` means not signed in, `403` means the role does not allow the action, `404` means not found, `429` means a rate limit or quota.

## Feature endpoints

| Area | Guide | Prefix |
| --- | --- | --- |
| IOC lookup and feeds | [IOC Search](ioc-search.md) | `/api/query`, `/api/feeds` |
| MANTIS AI | [MANTIS AI](mantis-ai.md) | `/api/ai`, `/api/ai/case` |
| Infrastructure | [Infrastructure Hunting](infrastructure-hunting.md) | `/api/infra-hunts`, `/api/exposure-monitor` |
| Threat intelligence | [Threat Intelligence](threat-intelligence.md) | `/api/todays-intelligence`, `/api/ransomware-monitor`, `/api/cti`, `/api/intel-reports`, `/api/poc`, `/api/osv`, `/api/aof-intelligence` |
| Threat knowledge | [Threat Knowledge](threat-knowledge.md) | `/api/knowledge`, `/api/misp-galaxy`, `/api/ktip`, `/api/vt/hunting`, `/api/malware-db` |
| Sigma | [Sigma Rules](sigma-rules.md) | `/api/sigma` |
| YARA | [YARA](yara.md) | `/api/yara`, `/api/ai/yara` |
| Similarity | [Similarity](similarity.md) | `/api/similarity` |
| Enterprise Threat Intelligence | CrowdStrike, Recorded Future and Google Threat Intelligence | `/api/enterprise` |
| Monitoring | [Monitoring](monitoring.md) | `/api/x-monitor`, `/api/breach-watcher`, `/api/credential-stealer` |
| Telegram | [Telegram Toolkit](telegram-toolkit.md) | `/api/tg` |
| Binary analysis | [AI Binary Analysis Lab](ai_binary_lab.md) | `/api/binary-lab` |
| Sample Downloader | [Sample Downloader](vt_bulk_downloader.md) | `/api/samples`, `/api/vt/download` |
| Settings and users | [Getting Started](getting-started.md) | `/api/auth/users`, `/api/ai/settings`, `/api/config` |

### C2 Hunting Catalog

The catalog exposes authenticated framework profiles at `GET /api/infra-hunts/playbooks/frameworks` and `GET /api/infra-hunts/playbooks/frameworks/{slug}`.

### Exposure Management

All paths start with `/api/aem`. A profile that you may not open answers with 404.

| Endpoint | Purpose |
| --- | --- |
| `GET, POST /orgs`, `GET, PUT, DELETE /orgs/{id}` | Organization profiles. |
| `GET /orgs/{id}/overview`, `/audit` | Summary and log of changes. |
| `/orgs/{id}/assets`, `/technologies` | Inventory, with `/assets/export.csv`. |
| `GET, POST /orgs/{id}/imports` | Import of inventory, Nuclei, Nmap and SARIF files. |
| `/orgs/{id}/applicability` | Evaluated CVEs, with `/evaluate` and `/vex.json`. |
| `/orgs/{id}/findings`, `/relevance` | Findings and relevant threats, with `/relevance/run`. |
| `GET, POST /catalog` | Assessment library. Loading it is for administrators. |

### Case Manager

| Endpoint | Purpose |
| --- | --- |
| `GET /api/ti/cases`, `/cases/stats`, `/cases/{id}/overview` | Case list with search, status, tags and sorting, statistics, and one case. |
| `GET /api/ti/cases/{id}/iocs`, `/evidence`, `/samples`, `/activity` | The parts of one case. |
| `POST /api/ti/add` | Add indicators, evidence, samples, an analysis or a visualization to an existing or new case, all or none. |
| `POST /api/ti/iocs/import` | Bulk import. `preview=true` checks the entries without saving. |
| `POST /api/ti/iocs/inspect` | Detected type, canonical value and an existing match of one indicator. |
| `GET /api/ti/iocs/normalization-conflicts` | Older indicators that are now read as the same value. Nothing is merged. |
| `POST /api/ti/cases/{id}/report` | Markdown report of the selected sections. |
| `GET /api/ti/cases/{id}/iocs/export`, `/iocs/export` | CSV or JSON. |

## Example

```bash
# Sign in and keep the cookie
curl -c jar.txt -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<your password>"}' \
  http://127.0.0.1:9999/api/auth/login

# List Sigma stats
curl -b jar.txt http://127.0.0.1:9999/api/sigma/stats
```

Replace the password with your own and do not paste it into shared logs.
