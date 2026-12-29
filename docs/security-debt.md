# Deferred Security Debt

This document tracks known security risks that were evaluated during Phases 2–3 and intentionally deferred to avoid invasive architectural rewrites or breaking existing workflows.

## 1. DNS-Rebinding TOCTOU on Outbound HTTP Requests (Mitigated in Phase 7)
- **Affected modules:** `backend/ai_providers/adapters.py`, `backend/tool_installer.py`
- **Current mitigation:** Initial DNS resolution checks block loopback, private, link-local, multicast, reserved, and unspecified IPv4/IPv6 ranges for non-admin Team Server AI endpoints and IDA download URLs. In Phase 7, both modules were upgraded to pin outbound TCP connections directly to the pre-validated public IP (`_PinnedIPHTTPSAdapter` + `_safe_http_request` in `adapters.py`; `_PinnedHTTPSHandler` + `_ValidatedRedirectHandler` in `tool_installer.py`) while preserving TLS SNI, certificate hostname verification, and the `Host` header. HTTP redirects remain disabled for non-admin AI endpoints and re-validated + re-pinned per hop for IDA downloads.
- **Residual risk:** Low. Workstation mode and Team Server administrators intentionally retain direct access to local/private AI providers (e.g., Ollama, LM Studio).

## 2. Legacy Plaintext Credential Rows at Rest in `credential_stealer.db`
- **Affected modules:** `backend/credential_stealer.py`, `backend/routers/credential_stealer_routes.py`
- **Current mitigation:** Newly ingested credentials are encrypted at rest with AES-256-GCM (`enc:v2:...`) using a dedicated 256-bit data-encryption key (`MANTIS_CS_DATA_KEY` env var or auto-generated `backend/data/credential_stealer.key` with `0600` POSIX permissions), independent of `MANTIS_SECRET_KEY` so session secret rotation and backup/restore do not break decryption. Transparent read compatibility is preserved for both `enc:v1:` and legacy plaintext rows. API responses and CSV exports mask passwords by default (`include_plaintext=False`), and requesting plaintext in Team Server mode requires administrator privileges. Administrators can migrate legacy plaintext and `enc:v1:` rows to `enc:v2:` in place via `POST /api/credential-stealer/credentials/migrate-encryption` (or `credential_stealer.migrate_credential_encryption()`).
- **Residual risk:** Databases created prior to Phase 5B retain legacy plaintext rows until an administrator runs the migration endpoint, and deployments relying on the local key file rather than `MANTIS_CS_DATA_KEY` keep the data key on the same host filesystem as the database.
- **Planned resolution:** Support external KMS/HSM key wrapping for high-assurance Team Server deployments.

## 3. Process-Local Auth & Agent State
- **Affected modules:** `backend/login_throttle.py`, `backend/ai_service.py` (`AGENT_RUNS`)
- **Residual risk:** Login throttling and active AI agent runs are stored in process memory, so multi-worker deployments do not share rate-limit counters or agent run state across workers.
- **Planned resolution:** Persist throttle windows and agent run state in SQLite (or Redis when configured) if multi-worker Team Server scaling is introduced.

## 4. Pre-Release Verification & Incremental Technical Debt
- **Linux / Docker Validation (Release Check):** the full test suite and a start in both modes ran on Linux in WSL 1 with Python 3.10 on 29 December 2026. Not checked: Docker, for which the repository has no files, macOS, and the analysis tools on Linux.
- **Dependency Advisory Verification (Release Check):** a new installation on 29 December 2026 had open advisories only for `pillow` (ImageMath, not used) and `soupsieve` (selectors written by an attacker, MANTIS uses fixed ones). An existing environment keeps old packages until it is updated as described in [UPGRADE.md](../UPGRADE.md). Run automated vulnerability scanning (`pip-audit` / `safety`) in CI against `requirements.txt` and evaluate upgrading `urllib3` from `1.26.20` to `>=2.2.2` when migrating off the 1.26 line.
- **Incremental Modularization:** Continue extracting remaining domain route groups from `backend/main.py` into `backend/routers/` and self-contained modules from `frontend/app.js` using the established `build_router(...)` and `window.MantisUtils` patterns.

## 5. Security and Privacy Debt after the IOC Search Closure

Recorded on 26 December 2026. All are outstanding. The missing permission check for exports of Infrastructure Hunting was closed. The missing owners of saved hunts and runs were closed. The missing AI boundary of the Telegram pages was closed on 27 December 2026.

| Issue | Priority | Current limitation | Proposed resolution | Affected components |
| --- | --- | --- | --- | --- |
| Scheduled infrastructure hunts | Medium | Switched off. They ran the hunts of all people with keys of the server | Review owners, keys, request limits and storage first | `backend/infra_hunt_service.py` |
| Provider answers in old infrastructure runs | Medium | Two of five single runs from before IS-1 hold original answers in `infra_hunts.db`, and so does the backup from before the migration. Nothing in MANTIS reads them, but they stay on the disk, and the retention terms of the providers were not checked | Delete the runs and the backup after approval | `backend/data/infra_hunts.db`, `backend/data/backups/` |
| Storage terms of infrastructure sources | Medium | By default a workstation saves records of VirusTotal, Shodan and GreyNoise in investigations. The terms were not verified. Other commercial sources are closed until an administrator confirms them | Check the terms and set `MANTIS_STORAGE_TERMS_CONFIRMED` | `backend/ai_provider_normalizers.py` |
| Open directories without an owner | Low | Records of older versions with several or no known owners are read-only for administrators on a Team Server | Assign or delete them after a decision | `backend/opendir_owner_migration.py` |
| Provider keys in the browser | Medium | Keys are plain text in the storage of the browser. On a Team Server MANTIS separates them by account, but a person with access to the same browser profile can still read them with developer tools | Use only the keys of the account on a Team Server, after all features can read them there | `frontend/auth.js`, `frontend/app.js` |
| Credential verification limits | Medium | Offline regression supports the accepted cross-module consistency checkpoint. Real provider access, plans, quotas and shared-browser account transitions still need controlled validation | Validate with authorized accounts, a documented request budget and explicit human approval. Keep C2 & Tool Exposure credential execution changes in a separate step | API Keys, Team Server, C2 & Tool Exposure |
| Shared exposure snapshots | Low | Records of providers without confirmed storage terms are no longer saved or shared on a Team Server. Snapshots still have no owner. A database from a workstation keeps its older records on the disk, but a Team Server does not show them | Owners and keys on the server | `backend/exposure_monitor.py` |
| Parsing of samples in the MANTIS process | Medium | Static Triage and Evidence Collection limit the size of a file, not the time or memory of the parser (audit M3) | Parse in a separate process with a deadline | `backend/static_triage.py` |
| Waiting uploads and jobs | Low | Each upload has limits, but there is no common limit for all of them (audit M4) | One budget for disk and queue | `backend/binary_lab.py` |
| Comparison of backups | Low | A backup is checked by tables and rows, not by views, triggers and indexes (audit M5) | Compare them, and rehearse a complete restore | `backend/data_safety.py` |
| Request limit of C2 & Tool Exposure | Low | It holds for one check in one process (audit M7) | Shared state, when several workers are used | `backend/exposure_monitor.py` |
| Evidence files at rest | Medium | Collected files are stored unencrypted, as in the Malware Repository | Disk encryption, or a decision about encryption in MANTIS | `backend/data/evidence/` |
| Copies of provider answers on the disk | Low | The answer cache keeps original answers, separated by key and account, until they expire. Files older than a day are deleted | Check the storage terms of each provider | `backend/persistent_snapshot.py` |
| Retention of open directories | Low | Saved directories and file names have no time limit | Decide on a period | `backend/opendir_hunt.py` |
| Retention of investigations | Low | Every lookup and search for related hosts is saved for its analyst, without a limit | Decide on a period or a number | `backend/infra_hunt_service.py` |
| Telegram secrets at rest | Medium | Bot tokens are stored as plain text in `telegram_intel.db`, and the Telegram session and API hash as plain text in `.env` | Encrypt them with the existing key storage of MANTIS, and keep old entries readable | `backend/tg_intel.py` |

Added by the full application QA on 29 December 2026:

| Issue | Priority | Current limitation | Proposed resolution | Affected components |
| --- | --- | --- | --- | --- |
| Password hashes | Medium | PBKDF2-SHA256 with 120,000 rounds. Current advice is 600,000. A person needs a copy of `users.db` to use this | Store the number of rounds with each hash and raise it at the next sign-in | `backend/auth_service.py` |
| Downloads of GoReSym and ILSpyCmd | Low | Loaded over HTTPS from GitHub and NuGet with a check of paths, without a fixed checksum | Compare with a checksum for each version | `backend/omni_runtime/genesect/goresym_integration.py`, `backend/omni_idb/dotnet_export.py` |
| Python module lists of samples | Low | Malware Similarity reads the list in a PyInstaller file with `marshal`, which is not made for hostile data. It runs in a process of its own, not in a sandbox | A small reader for the few types that occur | `backend/sample_similarity/pyinstaller.py` |
| Description of the API | Low | `/docs` and `/openapi.json` answer without a sign-in on a Team Server. They list operations, no data | Decide if a Team Server should hide them | `backend/main.py` |

## 6. Functional and Test Debt

Recorded on 25 December 2026. None of these is a security risk.

| Issue | Priority | Current limitation | Proposed resolution | Affected components |
| --- | --- | --- | --- | --- |
| Controlled live provider verification | High | The refined IOC Search providers were checked with synthetic answers. Real accounts, plans and quotas were not tested. Pending requests: Hybrid Analysis 2, YARAify 1, Kaspersky TIP 5 to 6, Silent Push 1, Validin 2. MISP needs an instance | One documented lookup for each provider with harmless public indicators, started by an administrator, with the used quota written down | `backend/intel_query.py`, `frontend/ioc-*.js`, API Keys |
| Team Server Lookup History synchronization | Medium | History is stored in the browser profile, separated by account. It is not shared between computers, and a person with access to the profile can read it with developer tools | Store history for each user on the server, with import of existing entries, a limit and deletion | `frontend/app.js` (history), `frontend/ioc-search.js`, a new route, user permissions |
| Setting `extra_extensions` of the Telegram harvester | Low | The value is saved but has no effect, because MANTIS downloads only file types that its importer reads | Remove the setting or explain it | `backend/credential_stealer.py` |
| Misleading clickable values in provider result cards | Medium | Some older cards link values that start a new search without saying so. The refined providers use labelled buttons | Correct them with each provider refinement | `frontend/app.js` renderers of providers that are not refined yet |
| HTTP 200 for some failed requests | Low | Deleting a record that does not exist, and converting an invalid Sigma rule, answer with HTTP 200 and `deleted: false` or `success: false`. The pages depend on it | Change the status together with the pages | `backend/main.py`, `frontend/app.js` |
| Playwright test environment | Medium | Playwright and its browsers are not installed, so `test_ai_provider_ui_playwright.py` does not run | Add an optional test requirements file and an install step, and run it in CI | `backend/test_ai_provider_ui_playwright.py`, CI |

### Integration options

These are possible extensions, not faults. Each one needs approval first. The tables in [IOC Search Providers](ioc-providers.md) have the details.

| Option | Priority | Benefit |
| --- | --- | --- |
| Kaspersky TIP: Data Feeds and TAXII, Reporting, Hunt Hub, Digital Footprint | Open | Listed in [Kaspersky TIP](kaspersky-tip.md). License terms for storage, sharing and AI have to be settled first |
| MalShare `hashlookup` | Medium | Checks a whole Sample Downloader list with one request |
| Hybrid Analysis archive contents | Low | Shows the files of an archive |
| MalShare daily lists | Low | Daily statistics of file types and sources |

### MANTIS AI: Contextual Analysis & Deep Research

Deferred. Nothing is designed, selected or built yet. It is the possible successor of Threat Assessment & Triage, which was removed because its classifications were unreliable.

- AI assistance that knows the context of the open module
- Deep research that only the analyst starts, including public web sources
- Findings with evidence and citations, and a check of attribution evidence
- Follow-up questions
- Optional connection to external agents, including Hermes
- Results can be added to Case Manager

**Condition**: MANTIS stays a complete intelligence workbench without AI and without an external agent framework.
