# Changelog

All notable changes to MANTIS are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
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
