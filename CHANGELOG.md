# Changelog

All notable changes to MANTIS are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- **Team Server Authentication, RBAC & Isolation**: Fixed authentication-disable bypass, `auth_change_password` `NameError`, monotonic same-second session revocation, admin RBAC on system-wide routes, per-user resource ownership isolation, and Hermes `/api/agent/` middleware authentication without bypassing user auth.
- **SSRF & DNS-Rebinding TOCTOU Protection**: Added pinned-IP outbound HTTP(S) transport (`_PinnedIPHTTPSAdapter` + `_safe_http_request` in `backend/ai_providers/adapters.py`, `_PinnedHTTPSHandler` + `_ValidatedRedirectHandler` in `backend/tool_installer.py`) preserving TLS SNI, certificate verification, and `Host` headers while blocking private/loopback/metadata targets and unsafe redirects for non-admin Team Server users and IDA downloads (preserving local Ollama/LM Studio for Workstation and admin users).
- **Credential Storage & Password Hygiene**: Stopped persisting plaintext administrator passwords in `.env`; upgraded Credential Stealer password storage to dedicated-key AES-256-GCM (`enc:v2:` via `MANTIS_CS_DATA_KEY` or `backend/data/credential_stealer.key`, independent of `MANTIS_SECRET_KEY`) with transparent `enc:v1:`/plaintext read compatibility and admin-only in-place migration (`POST /api/credential-stealer/credentials/migrate-encryption`). Masked plaintext credentials by default.
- **XSS, Sandboxing, Archive & CLI Hardening**: Escaped Malware DB rendering, enforced sandboxed CSP headers on served AI HTML reports, hardened `tool_installer.py` archive extraction against Zip Slip, set Mermaid `securityLevel: 'strict'` in Drawing Studios, and blocked unsafe Windows `.cmd`/`.bat` argv prompt injection in CLI AI providers.

### Fixed
- **Settings UI Fixes**: Fixed duplicate native `<select>` dropdown arrows in MANTIS AI Settings, separated NetAPI's eye toggle from its `Test` button to eliminate overlap, fixed active API key cards vanishing mid-edit under `Configured`/`Not Configured` filters (status filters now use saved state), replaced the non-functional `Configure MWDB` button (whose dialog rendered inside hidden `#ti-cases-pane`) with an inline form, and made all API key visibility toggles keyboard-accessible (`aria-label`, `aria-pressed`, `autocomplete="new-password"`).
- **Detection & Intelligence Accuracy**: Corrected Sigma fail-closed evaluation and unified converter target aliases (`normalize_sigma_target`); fixed C2 fingerprint/JARM/SilentPush URL handling, C2Intel CSV & CINS feed parsing, Binary Lab job pagination, Today's Intelligence `48h`/`30d` date ranges, structured provenance-aware AI correlation, and capped excessive LLM calls in Threat Assessment.
- **Data Integrity & UI Fixes**: Removed fabricated ransom-note seeding and excluded legacy sample-seeded records from matching/statistics without deleting genuine evidence; fixed `sample_similarity` tempdir leak, `top-nav.js` outside-click close, non-Chromium download fallback in `samples-downloader.js`, and Windows AI provider test-harness compatibility.

### Performance
- Lazy-loaded the 1.19 MB `world-map-data.js` asset on demand instead of at initial page load.
- Moved blocking Telegram MTProto SQLite and archive operations off the async event loop (`asyncio.to_thread`).
- Optimized X Monitor search with FTS5 and batch entity queries, eliminated repeated DB initialization in X Monitor and Sample Similarity, and added thread-safe bounded TTL caches across `intel_query.py`.

### Changed
- **MANTIS AI Settings UI/UX Redesign** (`frontend/ai.js`, `frontend/ai-provider-ui.js`, `frontend/styles.css`, `backend/test_ai_provider_ui_playwright.py`): consolidated into a single header and 4-column AI Engine overview strip; reorganized into logical Provider → Connection → Model → collapsible Advanced Parameters sections; added 4-way segmented category tabs with icons, connection-gated `Discover Models` with searchable model filter, explicit unsaved-changes indicator + `Discard Changes`, async loading spinners, two-step `Clear Key` confirmation, Font Awesome eye/eye-slash toggle, collapsible OAuth help disclosure, targeted focus-preserving DOM updates, and consolidated workbench CSS.
- **Settings → API Keys UI/UX Redesign & Component Consolidation** (`frontend/api-keys-ui.js`, `frontend/index.html`, `frontend/app.js`, `frontend/styles.css`): replaced 810+ lines of static provider HTML with a centralized metadata-driven component matching MANTIS AI Settings; added a 4-column Integration Overview bar, collapsible Built-in Threat Sources disclosure, unified search/status/capability toolbar (including `Email` and `X Monitor`) with empty state, viewport-pinned sticky Save/Discard bar with deployment-aware storage notice, segmented **X / Twitter** authentication control preserving credentials across switches, left-aligned **MISP** TLS/SSL verification toggle with security warning when disabled, and an inline **MWDB** configuration form (`GET`/`PUT /api/ti/mwdb/config`).
- **Engine Consolidation & Architecture**: Extracted `backend/ioc_utils.py`, `backend/routers/malware_db_routes.py`, `backend/routers/credential_stealer_routes.py`, and `frontend/app-utils.js`; migrated FastAPI `@app.on_event` hooks to `@asynccontextmanager` `lifespan`; unified C2/Infra URL loaders, Sigma converter registries, and deduplicated RSS/Breach Watcher/OpenPhish feeds; bundled verified offline `mermaid@10.9.1` and `marked@12.0.2` under `frontend/vendor/` with license attribution (`THIRD_PARTY_LICENSES.md`).

### Removed
- Retired deprecated AI AEAD execution code (`run_case_aead`) while preserving historical reports and API compatibility.
- Disabled active Telegram Mode A C2 interference (`deleteWebhook` / `/start` / message probing) in backend and UI; retained passive monitoring and local artifact analysis.
- Disabled brittle external file-host scrapers in Credential Stealer; retained authorized local/staged evidence analysis.
- Removed confirmed dead files (`backend/tg_auth.py`, `backend/similarity_service.py`, `backend/similarity_ida_extract.py`, `backend/similarity_headless_ida_runner.py`, `frontend/vt-monitoring.js`, `frontend/vt-monitoring.css`, `frontend/misp_cb_renderers.js`, `docs/infra_hunting.md`), unused `intel_query.py` helpers, and orphaned `acquire_*.json` generation.

### Migration & Release Checks
- **Operator Migration**: Remove any legacy plaintext `MANTIS_ADMIN_PASSWORD` from `.env` once bootstrapped; back up `backend/data/credential_stealer.key` (or set `MANTIS_CS_DATA_KEY`) alongside `credential_stealer.db`; optionally run `POST /api/credential-stealer/credentials/migrate-encryption` as admin to upgrade legacy plaintext/`enc:v1:` rows to `enc:v2:`.
- **Pre-Release Checks**: Complete Linux/Docker container startup and smoke validation and run automated dependency advisory scanning (`pip-audit` / `urllib3>=2.2.2` upgrade check) prior to tagging a public release. See `docs/security-debt.md` for tracked residual debt.

### Tests (Phases 2–7)
- Added `backend/test_phase2_security.py`, `backend/test_phase3_functional.py`, `backend/test_phase4_cleanup.py`, `backend/test_phase5_consolidation.py`, `backend/test_phase6_architecture.py`, and `backend/test_phase7_integration.py` (152 / 152 passing across all 16 suites).

### Added
- **API Endpoints Directory Page** (`backend/routers/api_catalog_routes.py`, `frontend/api-endpoints.js`, `frontend/api-endpoints.css`): added an **Integrations → API Endpoints** page in the sidebar and top navigation backed by `GET /api/catalog/endpoints`, dynamically cataloging all 534 live `/api/*` endpoints across 16 categories with search, category/auth/HTTP-method filters, parameter and JSON payload previews, one-click Copy Path / Copy cURL, Swagger UI / OpenAPI links, and JSON catalog export.
- **Native Offensive AI Intelligence integration**: keyless daily structured and curated feed ingestion with full metadata, source resolution, atomic last-known-good caching, snapshots and deltas, statistics, CSV/JSON export, complete IOC Search records and pivots, Infra Search/Pivot correlation and filters, AI Red Team exposure summaries, targeted MANTIS AI retrieval with citations, and versioned TI case evidence.
- **Comprehensive NetAPI Integration** (`backend/netapi_service.py`, CC BY 4.0):
  - Centralized NetAPI provider supporting all free keyless endpoints (`ip`, `ip-all`, `url`, `url-all`, `compromised-check`, `search-new`, `compromised-zone`, `netapi_top1mln.csv`) and optional Bearer-authenticated endpoints (`lookup-domain`, `lookup-ip`, `me`) with shared rate limiting, `Retry-After` handling, bounded streaming, single-flight caching, and atomic SQLite synchronization inside `reputation_feeds.db`.
  - Registered 5 logical Data Feeds (`netapi_ip_active`, `netapi_ip_historical`, `netapi_domains_active`, `netapi_domains_historical`, and optional contextual `netapi_top1m`) with deduplicated active/historical IP storage and last-known-good protection.
  - Today's Intelligence: dedicated **NetAPI — Honeypot Attack Activity** panel (unique attacking IPs, newly observed vs returning active, attack classifications, malware families, CVEs, MITRE ATT&CK links, sensors, top countries/ASNs, `24h`/`48h`/`7d`/`30d` time ranges, freshness, coverage disclosure, and CC BY 4.0 attribution); removed NetAPI duplication from Advisory & News Watch.
  - IOC Search: native NetAPI provider for IPv4, Domain (preserving `cert-polska`, `sinkhole-ns`, `related-phishing` classifications and exact vs parent-domain matches), URL (host-reputation-only disclaimer), and Keyword (`search-new` newly registered domain leads).
  - Vulnerability Intelligence (PoC Index): exact CVE honeypot exploitation activity correlation from nested `threats[].cve` records (independent contextual signal, never overriding CVSS/EPSS/KEV).
  - Malware & Tools: compact **Recent Honeypot Activity (NetAPI)** section in malware detail modals matched by name and aliases.
  - Infra Pivot & Infra Search: passive NetAPI domain/IP enrichment, ASN, nameservers, registrar, and co-hosted domain pivots with shared-infrastructure suppression.
  - MANTIS AI & TI Case Manager: wired NetAPI into `ai_source_router`, `ai_pivot_registry`, `ai_provider_normalizers`, `agent_tools`, `ai_case_service`, `threat_assessment`, and bulk local feed matching (`POST /api/netapi/bulk-match`).
  - Settings → API Keys: added NetAPI optional token configuration, Team Server per-user vault support, and live account tier/limits test (`POST /api/netapi/status`).
- CLI Tools tab also lists ChatGPT / Codex (Sign-in) (desktop app). It stays in Account / OAuth too.
- Account / OAuth tab: ChatGPT / Codex is the only direct sign-in provider. MiniMax, xAI Grok, Qwen and Anthropic are listed as not available as direct sign-in, with the reason and an API-key alternative. Anthropic prohibits third-party Claude.ai login; Qwen's OAuth free tier was discontinued on 2026-04-15; MiniMax and xAI OAuth are only available inside partner agents.

### Fixed
- Settings → MANTIS AI: switching provider category no longer clears the saved model or executable path; the saved provider stays selected when it belongs to the tab.
- Settings → MANTIS AI: "Clear Stored Key" is hidden for CLI Tools and Account / OAuth providers, which store no key.

### Changed
- AI settings: API Endpoint URL and API Key are blank by default. The endpoint is no longer pre-filled from a provider preset; enter it and save. A saved endpoint and key are kept as before.
- Unconfigured AI settings now default to OpenAI (API Key Based tab, with a models-list link) instead of Custom OpenAI-compatible, which has no models page. Saved settings are not changed.
- AI provider categories are now four: API Key Based, Local-Hosted LLM, CLI Tools and Account / OAuth (was "CLI / Desktop App SSO"). ChatGPT account sign-in moved to Account / OAuth. Single source of truth: `ai_service.AI_PROVIDER_CATEGORIES`, sent to the frontend as `providers[].category`. Binary Lab uses the same four categories; its Custom OpenAI-compatible entry is now API Key Based, as in MANTIS AI.
- No provider settings are migrated: provider ids are unchanged, so saved settings keep working.
- Not added as account-OAuth providers (no officially permitted direct integration): Anthropic consumer plans (Anthropic prohibits third-party use of Claude.ai OAuth tokens), Qwen (the Qwen OAuth free tier was discontinued 2026-04-15), MiniMax and xAI (no third-party OAuth documented). Use their API keys instead.

### Tests
- `backend/test_offensive_ai_intel.py`: merge fidelity, JSON-safe YAML dates, exact/ASN/CIDR/campaign/bulk lookup, snapshots and removals, full export, last-known-good failure behavior, AI relationships, and versioned TI case evidence.
- `backend/test_ai_provider_categories.py`: category assignment, payload shape, frontend/backend category parity.

### Changed
- Settings → MANTIS AI: removed the hardcoded Model Identifier suggestions (datalist and quick-pick pills). Each provider now links to its own models list instead (OpenAI, Gemini, Anthropic, DeepSeek, OpenRouter, Groq, Together, Mistral, xAI, Ollama, LM Studio, LiteLLM, Azure OpenAI).
- Switching provider no longer pre-fills a default model ID; the user enters it.
- The models-list link falls back to the bundled provider table so it appears even before the backend is restarted.
- Provider ordering: OpenAI is now first in the API Key Based group and Custom OpenAI-compatible last, so switching to the API Key Based tab selects a provider that has a models-list link.
- CLI / Desktop App SSO providers now link to their model lists too (Antigravity, ChatGPT, Claude Code, Copilot CLI, OpenCode).

## [0.1.0]

First versioned release. Earlier commits are not version-tagged.

### Added
- `VERSION` file at the repository root as the single source of the release version, read by `backend/version.py`.

### Fixed
- Today's Intelligence: URLhaus lane uses the abuse.ch Auth-Key export (the legacy CSV endpoint returns HTTP 410). Requires an abuse.ch key.
- Today's Intelligence: Feodo Tracker reads the `first_seen_utc` column.
- Today's Intelligence: SSLBL lane explains an empty range using the feed's own last-updated date.
- Today's Intelligence: new NetAPI honeypot lane (attack names and counts only).
- AI: Gemini requests always use the configured model identifier, even when the saved endpoint has a model in its path.
