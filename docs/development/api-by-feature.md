# Endpoints by feature

The most used endpoints of each page. The complete list of the running version is in MANTIS under **System > API Reference** and at `/docs`. Rules for authentication and errors are in the [API reference](../api-reference.md).

## IOC Search and Data Feeds

| Endpoint | Purpose |
| --- | --- |
| `GET /api/feeds/offensive-agency/overview` | Local snapshot counters, no network call. |
| `POST /api/feeds/offensive-agency/refresh?force=false` | Sync the tracker into the feed store. |
| `POST /api/feeds/offensive-agency/lookup` | Match up to 10,000 IPs, networks or domains against the whole history. |

## Infrastructure

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/infra-hunts/preview` | POST | Look up the seed, extract fingerprints and compose queries. The engines are not searched for candidates. |
| `/api/infra-hunts/run` | POST | Run the searches, compare the records, build the graph. |
| `/api/infra-hunts/playbooks` | GET | Search the playbook catalog (`q`, `engine`, `family`, `category`). |
| `/api/infra-hunts/etugen-templates` | GET | Etugen WHOIS and passive DNS templates. |
| `/api/infra-hunts/providers` | GET | Which engines you can use. |
| `/api/infra-hunts` | GET, POST | List or create your saved hunts. |
| `/api/infra-hunts/{hunt_id}` | GET, PUT, DELETE | Read, update or delete a saved hunt. |
| `/api/infra-hunts/{hunt_id}/run` | POST | Run a saved hunt now. |
| `/api/infra-hunts/runs/{run_id}` | GET | Full results of one run. |
| `/api/infra-hunts/investigations` | GET | Your investigations (`q`, `type`, `saved`, `limit`, `offset`). |
| `/api/infra-hunts/investigations/{run_id}` | GET, PATCH, DELETE | Open one, change title and notes, or delete it. |
| `/api/infra-hunts/investigations/{run_id}/case` | POST | Add records of it to a case. |
| `/api/infra-hunts/run-due` | POST | Switched off, HTTP 409. |
| `/api/infra-hunts/signatures` | GET, POST | List signature packs, or create one as administrator. |
| `/api/infra-hunts/signatures/{id}` | PUT, DELETE | Update or delete a signature pack, as administrator. |

## Threat Intelligence

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/todays-intelligence` | POST | Filtered daily view. |
| `/api/todays-intelligence/ai-brief` | POST | AI daily brief. |
| `/api/todays-intelligence/ai-report` | POST | AI structured report. |
| `/api/ransomware-monitor/overview` | POST | Ransomware overview. |
| `/api/ransomware-monitor/victims`, `/groups`, `/trends`, `/regions`, `/crypto`, `/ransom-notes` | POST | Ransomware sub-tabs. |
| `/api/ransomware-monitor/watchlist`, `/watchlist/add`, `/watchlist/delete` | POST | Watchlist read and changes. |
| `/api/ransomware-monitor/custom-notes` | GET, POST | Custom notes; `PUT`/`DELETE` on `/{note_id}`. |
| `/api/cti/articles`, `/api/cti/article/{id}` | GET | Articles. |
| `/api/cti/article/{id}/ai-summary`, `/ai-iocs` | POST | AI summary and IOC extraction. |
| `/api/cti/sync` | POST | Sync sources. |
| `/api/intel-reports/countries`, `/industries`, `/tag` | POST | Report lists and generation. |
| `/api/intel-reports/status` | GET | Report availability. |
| `/api/poc/search`, `/api/poc/stats`, `/api/poc/trending` | GET | PoC index. |
| `/api/poc/enrich` | POST | NVD details, change history and VulnCheck KEV for one CVE. |
| `/api/aof-intelligence/overview`, `/api/aof-intelligence/status` | GET | AOF overview and the state of each dataset. |
| `/api/aof-intelligence/{page}` | GET | One AOF list: `frameworks`, `infrastructure`, `indicators`, `artifacts`, `detections`, `research` or `actors`. Accepts filters, `sort`, `page` and `page_size`. |
| `/api/aof-intelligence/{page}/{id}` | GET | One framework, indicator, rule, article or threat actor. |
| `/api/aof-intelligence/export/{page}` | GET | `indicators` or `artifacts` as CSV. |
| `/api/aof-intelligence/check` | POST | Compares your addresses or ranges with the saved data. |
| `/api/osv/recent`, `/api/osv/query`, `/api/osv/vuln/{id}`, `/api/osv/ecosystems`, `/api/osv/malicious-stats` | GET, POST | Malicious packages. |

## Knowledge Base and Malware Repository

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/knowledge/threat-actor`, `/api/knowledge/malware-tools` | GET | Search with `q`, `source`, `type`, `platform`, `country`, `sector`, `region`, `limit`, `offset`. |
| `/api/knowledge-entity?key=` | GET | One record with its relationships resolved. |
| `/api/misp-galaxy/categories`, `/api/misp-galaxy/search` | GET | Galaxy search by category. |
| `/api/misp-galaxy/refresh` | POST | Refresh galaxy data. |
| `/api/ktip/actors`, `/api/ktip/actors/{id}`, `/api/ktip/actors/{id}/samples` | GET | Kaspersky actors and samples. |
| `/api/ktip/reports`, `/api/ktip/reports/{id}`, `/api/ktip/reports/search` | GET | Kaspersky report list, details and search. |
| `/api/ktip/reports/{id}/file`, `/api/ktip/lookup` | POST | Kaspersky reports and lookups. |
| `/api/vt/hunting/rulesets` | GET, POST | List or create rulesets. |
| `/api/vt/hunting/rulesets/{id}` | GET, DELETE | Read or delete a ruleset. |
| `/api/vt/hunting/notifications` | GET | List matches. |
| `/api/vt/hunting/notifications/delete-batch` | POST | Delete several matches. |
| `/api/malware-db/samples` | GET | List stored samples. |
| `/api/malware-db/upload` | POST | Upload a sample. |

## Monitoring and Stealer Intelligence

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/x-monitor/accounts` | GET, POST | List or add accounts. |
| `/api/x-monitor/accounts/update`, `/accounts/delete` | POST | Edit or remove an account. |
| `/api/x-monitor/dashboard` | POST | Posts for the selected window and filters. |
| `/api/x-monitor/media/{name}` | GET | A local picture. Never a request to X. |
| `/api/x-monitor/labels` | POST | Update the labels of stored posts after a backup. Administrators only. |
| `/api/x-monitor/refresh` | POST | Fetch recent posts (X API key required). |
| `/api/breach-watcher/feed`, `/api/breach-watcher/stats` | GET | Breach feed and counts. |
| `/api/breach-watcher/hibp/breaches`, `/hibp/breach/{name}`, `/hibp/latest`, `/hibp/dataclasses` | GET | HIBP catalogue. |
| `/api/breach-watcher/leak-lookup/status` | GET | Whether Leak-Lookup is on, for which domains, and whose key it uses. |
| `/api/breach-watcher/leak-lookup/search` | POST | Names of the breach databases that list an authorized domain. |
| `/api/credential-stealer/overview`, `/jobs`, `/credentials`, `/credentials/{id}` | GET | Stealer Intelligence views. |
| `/api/credential-stealer/sources`, `/parsers`, `/watchlist` | GET, POST | Sources, parsers and watchlist. |

## Malware Analysis

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/binary-lab/status` | `GET` | Report engine availability (IDA, Ghidra, GoReSym, ILSpy status). |
| `/api/binary-lab/settings` | `GET`, `POST` | Retrieve or save Binary Lab disassembler and AI configuration settings. |
| `/api/binary-lab/test-provider` | `POST` | Test connection to the configured AI provider. |
| `/api/binary-lab/jobs` | `GET` | List all historical and active binary analysis jobs. |
| `/api/binary-lab/jobs/{job_id}` | `GET`, `DELETE` | Retrieve detailed status or delete a specific job and its uploaded files. |
| `/api/binary-lab/jobs/upload` | `POST` | Upload one or more sample binaries and queue an analysis job. |
| `/api/binary-lab/jobs/path` | `POST` | Queue an analysis job for files located in a local server path. |
| `/api/binary-lab/jobs/{job_id}/triage` | `GET` | Static facts about one sample (`sample_index`). |
| `/api/binary-lab/jobs/{job_id}/cancel` | `POST` | Cancel a waiting or running job. On a Team Server only for its owner or an administrator. |
| `/api/binary-lab/jobs/{job_id}/resume` | `POST` | Resume a job. Finished samples are not analyzed again. |
| `/api/binary-lab/jobs/{job_id}/catalogs` | `GET` | Retrieve JSON catalogs of functions, variables, strings, and imports. |
| `/api/binary-lab/jobs/{job_id}/ida-log` | `GET` | Retrieve the raw disassembler execution log. |
| `/api/binary-lab/jobs/{job_id}/artifacts` | `GET` | List all generated artifact files for a job. |
| `/api/binary-lab/jobs/{job_id}/artifacts/{path}` | `GET` | View or download a specific artifact file. |
| `/api/binary-lab/jobs/{job_id}/download` | `GET` | Download the complete AI Workspace and analysis results as a ZIP archive. |
| `/api/binary-lab/jobs/{job_id}/case` | `POST` | Start a MANTIS AI session with the analyzed sample and its extracted IOCs. This is not a Case Manager case. |

## Malware Similarity

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/similarity/dashboard` | GET | Counts and the most recent activity. |
| `/api/similarity/families` | GET, POST | List or create a family. |
| `/api/similarity/families/{id}` | GET, PUT, DELETE | Read, rename or delete a family. |
| `/api/similarity/families/{id}/samples` | POST | Add reference samples; returns a job id. |
| `/api/similarity/families/{id}/samples/{sample_id}` | DELETE | Remove one sample from a family. |
| `/api/similarity/compare` | POST | Compare an uploaded sample; returns a job id. |
| `/api/similarity/jobs/{job_id}` | GET | Progress and result of an ingest or comparison. |
| `/api/similarity/comparisons` | GET | Recent comparisons. |
| `/api/similarity/comparisons/{id}` | GET | One stored comparison. |
| `/api/similarity/vt/status` | GET | Whether a VirusTotal key is configured. |

Because analysis runs in the background, both POST routes answer immediately with a job id. Poll the job until its status is `done` or `failed`.

## Sample Downloader

| Route | Purpose |
| --- | --- |
| `GET /api/samples/providers` | Which repositories have a key on the server. Never returns a key. |
| `POST /api/samples/quota` | Allowed and remaining MalShare requests: `provider`, `api_key` |
| `POST /api/samples/lookup` | Metadata of one hash: `provider`, `file_hash`, `api_key` |
| `POST /api/samples/download` | One sample: `provider`, `file_hash`, `api_key` |
| `POST /api/samples/download/zip` | One protected archive: `provider`, `hashes`, `api_key`. The headers `X-Failed-Samples` and `X-Succeeded-Count` give the result. |

`provider` is `virustotal` or `malwarebazaar`; lookups also accept `malshare`. The earlier routes `POST /api/vt/download` and `POST /api/vt/download/zip` still work.

## SIGMA

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/sigma/rules` | GET | List rules with filters. |
| `/api/sigma/rule`, `/api/sigma/rule/uuid` | GET | Read one rule. |
| `/api/sigma/stats` | GET | Rule statistics. |
| `/api/sigma/emerging` | GET | Emerging-threat groups, paged (`category`, `search`, `limit`, `offset`). |
| `/api/sigma/mitre` | GET | ATT&CK matrix data. |
| `/api/sigma/convert` | POST | Convert a rule to a query. |
| `/api/sigma/validate` | POST | Validate a rule. |
| `/api/sigma/templates` | GET | Editor templates. |
| `/api/sigma/rule/create`, `/rule/save`, `/rule/clone`, `/rule/delete` | POST | Manage custom rules. |
| `/api/sigma/repos`, `/api/sigma/repos/sync`, `/api/sigma/repos/sync-all` | GET, POST | Repository status and sync. |
| `/api/sigma/sources/add`, `/sources/update`, `/sources/delete` | POST | Manage rule sources. |

## YARA

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/yara/status` | GET | Corpus status. |
| `/api/yara/rules/search`, `/api/yara/rule` | GET | Search and read rules. |
| `/api/yara/rule/save`, `/api/yara/rule/delete` | POST | Save or delete a rule. |
| `/api/yara/validate` | POST | Compile-check a rule. |
| `/api/yara/scan` | POST | Scan a file. |
| `/api/yara/workbench/save`, `/workbench/test-upload`, `/workbench/test-path` | POST | Workbench save and tests. |
| `/api/yara/corpus/test`, `/api/yara/corpus/dirs` | GET, POST | Corpus test and folders. |
| `/api/ai/yara/explain`, `/analyze-error`, `/suggest-fix`, `/auto-fix`, `/analyze-test` | POST | AI assistance. |

## Telegram

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/tg/auth/send_code`, `/api/tg/auth/login` | POST | Sign-in flow. |
| `/api/tg/monitor/channels` | GET, POST | Monitored channels. |
| `/api/tg/monitor/targets` | GET, POST | Targets. |
| `/api/tg/monitor/live-feed` | GET | Live feed. |
| `/api/tg/monitor/stats` | GET | Counts. |
| `/api/tg/discover`, `/api/tg/info` | GET, POST | Channel discovery and info. |
| `/api/tg/bots` | GET, POST | List or add bots. |
| `/api/tg/bots/{id}/pause`, `/start`, `/stop`, `/diagnose` | POST | Bot control. |
| `/api/tg/artifacts` | GET | Captured artifacts. |
