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
- **Linux / Docker Validation (Release Check):** Phases 2–7 were validated on Windows; execute full Team Server and Workstation startup, staging permissions, and reverse-engineering tool discovery checks on Linux/Docker before tagging a public release.
- **Dependency Advisory Verification (Release Check):** Run automated vulnerability scanning (`pip-audit` / `safety`) in CI against `requirements.txt` and evaluate upgrading `urllib3` from `1.26.20` to `>=2.2.2` when migrating off the 1.26 line.
- **Incremental Modularization:** Continue extracting remaining domain route groups from `backend/main.py` into `backend/routers/` and self-contained modules from `frontend/app.js` using the established `build_router(...)` and `window.MantisUtils` patterns.
