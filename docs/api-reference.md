# API Reference

MANTIS exposes a REST API under `/api/`. The web interface uses the same endpoints. This page lists how the API works. The [endpoints by feature](development/api-by-feature.md) have their own page.

## Interactive docs

FastAPI generates interactive docs at `/docs` (Swagger UI) and the schema at `/openapi.json`. Use them to try endpoints.

In MANTIS, **System > API Reference** lists all operations of the running version.

![API Reference](screenshots/settings/api-reference.jpg)

## Authentication

- Sign in with `POST /api/auth/login`. The session is kept in a cookie.
- `GET /api/auth/me` returns the signed-in user.
- Most endpoints require a session. Requests without one return `401`.
- Roles control what a user can change. See [Team Server](deployment/team-server.md#accounts).

## Conventions

- JSON in and out. Search and list endpoints accept query parameters for filters, paging and limits.
- Long-running jobs return a progress id; poll the matching `progress` or `jobs` endpoint.
- Errors use standard HTTP codes. `400` is a bad request, `401` means not signed in, `403` means the role does not allow the action, `404` means not found, `429` means a rate limit or quota.

## Feature endpoints

| Area | Guide | Prefix |
| --- | --- | --- |
| IOC lookup and feeds | [IOC Search](features/ioc-search.md) | `/api/query`, `/api/feeds` |
| MANTIS AI | [MANTIS AI](features/mantis-ai.md) | `/api/ai`, `/api/ai/case` |
| Infrastructure | [Infra Search](features/infra-search.md) | `/api/infra-hunts`, `/api/exposure-monitor` |
| Threat intelligence | [Feature guides](README.md#feature-guides) | `/api/todays-intelligence`, `/api/ransomware-monitor`, `/api/cti`, `/api/intel-reports`, `/api/poc`, `/api/osv`, `/api/aof-intelligence` |
| Threat knowledge | [Knowledge Base](features/knowledge-base.md) | `/api/knowledge`, `/api/misp-galaxy`, `/api/ktip`, `/api/vt/hunting`, `/api/malware-db` |
| Sigma | [SIGMA](features/sigma.md) | `/api/sigma` |
| YARA | [YARA](features/yara.md) | `/api/yara`, `/api/ai/yara` |
| Similarity | [Malware Similarity](features/malware-similarity.md) | `/api/similarity` |
| Enterprise Threat Intelligence | [Enterprise providers](ioc-providers.md#enterprise-providers) and [infrastructure and exposure providers](ioc-providers.md#infrastructure-and-exposure-providers): state, own and shared credentials, lookup, more records, profiles, report references | `/api/enterprise` |
| Agentic AI | [Agentic AI](features/agentic-ai.md): connection, evidence, analyses, results and adding findings to a case | `/api/agentic` |
| Monitoring | [X Monitoring](features/x-monitoring.md), [Breach Monitoring](features/breach-monitoring.md), [Stealer Intelligence](features/stealer-intelligence.md) | `/api/x-monitor`, `/api/breach-watcher`, `/api/credential-stealer` |
| Telegram | [Telegram Toolkit](features/telegram-toolkit.md) | `/api/tg` |
| Binary analysis | [Malware Analysis](features/malware-analysis.md) | `/api/binary-lab` |
| Sample Downloader | [Sample Downloader](features/sample-downloader.md) | `/api/samples`, `/api/vt/download` |
| Settings and users | [Configuration](getting-started/configuration.md) | `/api/auth/users`, `/api/ai/settings`, `/api/config`, `/api/config/deployment`, `/api/staging/list`, `/api/staging/upload` |

### C2 Hunting Catalog

The catalog exposes authenticated framework profiles at `GET /api/infra-hunts/playbooks/frameworks` and `GET /api/infra-hunts/playbooks/frameworks/{slug}`.

### Exposure Management

All paths start with `/api/aem`. A profile that you may not open answers with 404.

| Endpoint | Purpose |
| --- | --- |
| `GET, POST /orgs`, `GET, PUT, DELETE /orgs/{id}` | Organization profiles. |
| `GET /options`, `/reference` | Choices of the forms, and the meaning of categories, states and rules. |
| `GET /orgs/{id}/overview`, `/audit` | Summary and log of changes. |
| `/orgs/{id}/assets`, `/technologies` | Inventory, with `/assets/export.csv`, `/assets/approvals` for several assets, and `/assets/{id}/context` for records in other modules. |
| `GET, POST /orgs/{id}/suggestions` | Possible assets from stored records, and the decision about them. |
| `GET /orgs/{id}/diagram` | Stored relations of one asset or of the whole profile, for Diagram. |
| `GET, POST /orgs/{id}/imports`, `GET, PATCH, DELETE /imports/{id}` | Import of files, what one covered and changed, its name. Only failed imports can be deleted. |
| `/orgs/{id}/applicability` | Evaluated CVEs, with `/evaluate` and `/vex.json`. |
| `/orgs/{id}/exposures` | Observations of external providers, with `/providers` for their state, `POST /check` for a request, and `/{item}` with `/create-finding` and `/case`. |
| `/orgs/{id}/findings`, `/relevance` | Findings, and relevant threats and leaks, with `/relevance/run` and `/relevance/decisions`. |
| `GET /orgs/{id}/threat-context` | Groups that are active against the country. |
| `GET, POST /orgs/{id}/findings/{id}/case`, `/relevance/{id}/case` | What a case would keep, and the link after it was added. |
| `GET, POST /catalog` | Descriptions of public checks. Loading them is for administrators. |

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
