# Kaspersky TIP

How MANTIS uses the Kaspersky Threat Intelligence Portal, and what its ten APIs offer. The basis is the [official documentation](https://tip.kaspersky.com/Help/api/en), read on 25 December 2026. No request with an API token was made for this review, so nothing here is verified against a subscription. "In MANTIS" means that the code exists.

## Lookups in IOC Search

A lookup of a hash, IP address, domain or web address sends **two requests**: one detailed lookup and one search in reports and open sources. Earlier versions sent three. A keyword search sends one.

| Topic | Behavior |
|---|---|
| Sections | All documented sections except Similar Files and Similar Domains, up to 100 records each. The sections run in parallel at Kaspersky, and one request uses one unit of quota, so splitting it would only cost more. |
| Slow sections | Similar Files and Similar Domains need up to three minutes. They are loaded with a button and count as another request. |
| General information | `/zonelookup` repeats data of the detailed lookup. It is only asked when Kaspersky answers 403 for the details. |
| Timeouts | 90 seconds for details (Kaspersky documents up to 60), 60 for the search and 180 for the slow sections. The previous limit of 15 seconds cut off answers that still counted against the quota. |
| Retries | None. |
| STIX | Not used, because `format=stix` ignores `count` and `sections`. |

### Campaign infrastructure

The normal API token does not include this data. It needs the subscription Threat Infrastructure Tracking and a client certificate. Without a certificate IOC Search shows the status "Not set up" and sends no request. API Keys settings show the same state under Kaspersky TIP.

An administrator sets these variables on the server:

| Variable | Content |
|---|---|
| `MANTIS_KTIP_INFRA_CERT` | Path of the client certificate |
| `MANTIS_KTIP_INFRA_CLIENT_KEY` | Path of its private key, when it is a file of its own |
| `MANTIS_KTIP_INFRA_USERNAME`, `MANTIS_KTIP_INFRA_PASSWORD` | Account for Basic authentication |

A certificate alone does not show that the subscription covers the data. Kaspersky decides that at the first check. MANTIS has not checked this service against the live API.

### Reading the result

- **Zones** are statements by Kaspersky. Green means that no threat is known, not that the object is safe.
- **Actors and software** come from the Kaspersky Threat Attribution Engine and rest on code similarity. MANTIS does not confirm them.
- **Direction**: `FileStartedObjects` are the objects that started the file, and `FileStartedBy` are the objects the file started. MANTIS shows this in words.
- **Values**: zero and "No" are answers. "Not reported" means that Kaspersky sent no value, and "Not returned" that the field was missing. Empty sections are listed under Data Feeds & References.
- **Dates** such as 1970-01-01 appear as "No valid date" with the original. The documentation does not explain them, so this reading is an assumption. The original value is never changed.
- **Reports and articles** are matches of a text search. They need not be about the object. Addresses of open sources are not links.
- Fields that MANTIS does not know appear under "Other fields" or "Other data from Kaspersky".

| Answer | Meaning in MANTIS |
|---|---|
| 404, or an answer without any finding | No records |
| 401 | The token was not accepted |
| 402 | The license has expired |
| 403 | The subscription does not include the service |
| 429 | Rate limit or quota. The lookup API does not document this status. |
| 451 | The Threat Intelligence Agreement was not accepted |
| Timeout | Unknown. The request can still count. |

The search reports a status for each source. A source that was refused is named instead of looking empty.

### Fields

| Type | Sections shown |
|---|---|
| Hash | General information, zone, related objects, detected objects, actors, software, related reports, accessed and download addresses, started, downloaded and unpacked files in both directions, ATT&CK techniques, vulnerabilities, certificates, containers' certificates, names, paths, data feeds, industries, similar files |
| IP address | General information, threat score, WHOIS with ASN, network and contacts, spam, phishing, DNS, hosted addresses, downloaded files, feed masks, data feeds, industries |
| Domain | General information, WHOIS with registrar and contacts, spam, phishing, DNS, subdomains, files, addresses in both directions, feed masks, data feeds, industries, similar domains |
| Web address | General information, WHOIS of the domain, spam, phishing, DNS, files, addresses in both directions, feed masks, data feeds, industries |

## License, quota and access

**Settings, API Keys, Kaspersky TIP, Check Access** reads the token status, the agreement status and the licenses with three read-only requests. It runs only on a click. Kaspersky does not document whether these requests count.

- `/api/v2/licenses` covers the Threat Analysis services only.
- The daily use of Threat Lookup is part of every lookup. MANTIS keeps the last value, so it is known without another request. It is a value of that moment, not a live counter.
- Accepting agreements and creating or revoking tokens is not possible in MANTIS.
- The server stores the last state under a hash of the token. The token itself is not stored there.

## Storage, export and AI

Kaspersky data is commercial intelligence. The license terms for storage, sharing and AI processing were not available, so MANTIS uses the stricter reading until the license holder confirms more.

### Where data is kept

These are separate mechanisms. Clearing one does not clear the others.

| Place | Content | How long | How to remove it |
|---|---|---|---|
| Memory of the server | Answers of IOC Search, Similar Files and Similar Domains, separate for each token | One hour, "no records" 15 minutes. Gone after a restart | Restart MANTIS |
| Lookup History in the browser | Complete results of the newest 50 lookups of each type, on this computer and in this browser profile | **No time limit.** It outlives the memory cache and a restart | Delete an entry or use Clear History |
| Threat Actor profiles on the server | Actor list, opened profiles and samples in `backend/data/intelligence_snapshots/kaspersky_threat_actors`, with one copy for each day | No time limit. Older than this phase and unchanged | Delete the folder |
| Reputation feeds on the server | Records of the four Kaspersky lists, only with a token | Replaced at each successful update. Switching a feed off or removing the token stops lookups and updates, but the records stay | Not available in MANTIS yet |
| Malware Lab | Sandbox and similarity results in the folder of the job | Until the job is deleted | Delete the job |
| Cases | What an analyst adds | Until it is removed from the case | Remove the evidence |
| Account state | License, quota and token dates, under a hash of the token | Until the next check | Delete `intelligence_snapshots/kaspersky_access` |

### What MANTIS AI receives

The rule is applied on the server and does not depend on the page. It covers local and external AI services.

| Path | State |
|---|---|
| IOC Search and saved lookups | Withheld, also for lookups saved by earlier versions |
| Matches in the Kaspersky reputation feeds | Withheld |
| Knowledge Base, Kaspersky actors and Kaspersky report search | Withheld from the page text. If the reader that removes it is missing or fails, no page content is sent, and the AI panel says so |
| Malware Lab, AI Combined Report | Kaspersky Sandbox and Similarity are left out. Without Triage or VirusTotal results the report is skipped. A command-line AI now works in an empty folder and no longer in the one with the sandbox results |
| Case Manager, AI draft | Evidence from Kaspersky is left out |
| AI cases, planning and assessment | Records from Kaspersky are left out, also those stored by earlier versions |
| Compare and attribution tools | Records that name Kaspersky as their source are left out |

**Limits**: MANTIS recognizes a record by its source. It cannot recognize text that an analyst writes, copies or pastes, a value without a source, or a statement in an AI answer of an earlier version. A command-line AI runs with the rights of MANTIS and can read other files if its own settings allow that.

### Export and access

- **Save Results** and the exports of AI cases leave Kaspersky records out, and Copy JSON is off. In a case on a Team Server, only title, link and note are saved.
- A case report names Kaspersky evidence with title and note, but not its details.
- The CSV export of Data Feeds includes a Kaspersky list only when it is selected and a token is set.
- On a Team Server the four lists use only the token of the server, and only with `MANTIS_TIP_SHARED_KEY=true`. Records that another token loaded, or a list that Kaspersky refused, are hidden.
- Actor profiles need a token in the request. Before, a request with an empty token was answered with the last token used on the server.
- MANTIS cannot check that a token is valid when it answers from stored data. On a Team Server, actor profiles and cases are shared by all analysts.

**Open questions for the license holder**: how long results and actor profiles may be stored, whether colleagues without a license may see them, whether exports may leave the organization, and whether an AI service, local or external, may process them.

## Capability matrix

"Certificate only" means Basic authentication with a client certificate. Response lists the first fields.

### Actor Profiles, 07.2026

Base address `https://tip.kaspersky.com`. Entitlement: APT, Crimeware or ICS reporting. Without it only basic profiles are returned. Quota: Not documented. MANTIS module: Knowledge Base, Threat Actors.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `GET /api/v2/actor-profiles` | Token or certificate | skip, count | skip, count, totalCount, items | Current | Yes |
| `GET /api/v2/actor-profiles/{id}` | Token or certificate | id | actorProfileV2BasicInf (id, name, aliases, geo, createdAt, updatedAt, ...) or actorProfileV2ExtInf (description, reports, softwares, cves, ttps) | Current | Yes |
| `GET /api/v2/actor-profiles/{id}/related-samples` | Token or certificate | id, skip, count | skip, count, totalCount, items | Current | Yes |

### Agreements & Service Access, 12.2026

Base address `https://tip.kaspersky.com`. Entitlement: Any account Quota: Not documented. MANTIS module: Settings, API Keys.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `GET /api/v2/licenses` | Token or certificate | - | threatAnalysis | Current | Yes |
| `GET /api/v2/legal/documents/ai-generated-summary` | Token or certificate | - | AiAgreementDocument (title, agreement, agreementKey) | Deprecated | No |
| `GET /api/v2/legal/agreements/ai-generated-summary` | Token or certificate | - | AgreementStatus (status) | Deprecated | No |
| `POST /api/v2/legal/agreements/ai-generated-summary/accept` | Token or certificate | agreementKey* | - | Deprecated | No |
| `POST /api/v2/token` | Certificate only | body: JSON durationDays | SelfToken (token, createdAt, expiresAt) | Current | No |
| `GET /api/v2/token` | Token or certificate | - | SelfTokenStatus (status, createdAt, expiresAt) | Current | Yes |
| `DELETE /api/v2/token` | Token or certificate | - | - | Current | No |
| `GET /api/v2/legal/agreements/tia` | Token or certificate | - | TIAgreementDocuments (agreement, consent, agreementKey) | Current | No |
| `GET /api/v2/legal/agreements/tia/status` | Token or certificate | - | AgreementStatus (status) | Current | Yes |
| `POST /api/v2/legal/agreements/tia/accept` | Token or certificate | agreementKey* | - | Current | No |

### Digital Footprint Intelligence, 04.2026

Base address `https://tip.kaspersky.com/api`. Entitlement: Digital Footprint Intelligence subscription Quota: Not documented. MANTIS module: Asset & Exposure Management.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `POST /dfi/threats/get_list` | Token or certificate | date_start, date_end | status, status_msg, return_data | Current | No |
| `POST /dfi/threats/{threatID}/attachment` | Token or certificate | threatID | octet-stream: binary | Current | No |
| `POST /dfi/reports/get_list` | Token or certificate | date_start, date_end | status, status_msg, return_data | Current | No |
| `POST /dfi/reports/get_one` | Token or certificate | publication_id*, include_info | status, status_msg, return_data | Current | No |

### Data Feeds, 12.2026

Base address `https://tip.kaspersky.com/api`. Entitlement: Each feed is licensed separately Quota: Not documented. MANTIS module: Data Feeds.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `GET /feeds/{feed_name}` | Token or certificate | feed_name, limit, format | csv: string | Current | Yes |
| `GET /feeds/{feed_name}/status` | Token or certificate | feed_name | generationDate | Current | No |
| `GET /feeds/{feed_name}/version` | Token or certificate | feed_name, version_format | version | Current | No |
| `GET /feeds/web-categories` | Token or certificate | category_names, context, limit | csv: string | Current | No |
| `GET /feeds/web-categories/status` | Token or certificate | - | generationDate | Current | No |
| `GET /feeds/web-categories/version` | Token or certificate | version_format | version | Current | No |
| `GET /feeds/open-source-software/status` | Token or certificate | - | generationDate | Current | No |
| `GET /feeds/open-source-software` | Token or certificate | since, include, severity, type, impact, name, os_version, kla_id, category | list of PackagesWithVulnerabilities (category, kla_id, modified, status, detection_date, severity, ...) or CompromisedPackage (category, kla_id, modif | Current | No |
| `GET /feeds/malicious-hash/status` | Token or certificate | - | generationDate | Current | No |
| `GET /feeds/malicious-hash/version` | Token or certificate | version_format | version | Current | No |
| `GET /feeds/malicious-hash` | Token or certificate | limit, format*, type*, indicator_type, context, header, skip, version | csv: string | Current | No |
| `GET /feeds/malicious-url/status` | Token or certificate | - | generationDate | Current | No |
| `GET /feeds/malicious-url/version` | Token or certificate | version_format | version | Current | No |
| `GET /feeds/malicious-url` | Token or certificate | limit, format*, type*, indicator_type, context, header, skip, version | csv: string | Current | No |
| `GET /feeds/phishing-url/status` | Token or certificate | - | generationDate | Current | No |
| `GET /feeds/phishing-url/version` | Token or certificate | version_format | version | Current | No |
| `GET /feeds/phishing-url` | Token or certificate | limit, format*, type*, indicator_type, context, header, skip, version | csv: string | Current | No |

### Hunt Hub, 12.2026

Base address `https://tip.kaspersky.com`. Entitlement: Hunt Hub access Quota: Not documented. MANTIS module: Hunting & Detection.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `GET /api/v2/hunts/edr` | Token or certificate | skip, count | skip, count, totalCount, items | Current | No |
| `GET /api/v2/hunts/detection-logic/edr` | Token or certificate | - | zip: binary | Current | No |

### Reporting, 12.2026

Base address `https://tip.kaspersky.com/api`. Entitlement: Reporting license for each report group Quota: Not documented. MANTIS module: CTI Articles, YARA Rule Explorer.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `POST /publications/get_list` | Token or certificate | date_start, date_end, count | AptReportListResponse (status, status_msg, return_data) | Current | No |
| `POST /publications/get_one` | Token or certificate | publication_id*, include_info, lang | AptReportResponse (status, status_msg, return_data) | Current | No |
| `POST /publications/get_master_ioc` | Token or certificate | report_group* | MasterIoCResponse (status, status_msg, return_data) | Current | No |
| `POST /publications/get_master_yara` | Token or certificate | report_group* | MasterYARAResponse (status, status_msg, return_data) | Current | No |
| `POST /ics/get_list` | Token or certificate | date_start, date_end, count | IcsReportListResponse (status, status_msg, return_data) | Deprecated | No |
| `POST /ics/get_one` | Token or certificate | publication_id*, include_info, lang | IcsReportResponse (status, status_msg, return_data) | Deprecated | No |
| `POST /ics/get_master_ioc` | Token or certificate | - | MasterIoCResponse (status, status_msg, return_data) | Deprecated | No |
| `POST /ics/get_master_yara` | Token or certificate | - | MasterYARAResponse (status, status_msg, return_data) | Deprecated | No |

### TAXII Collection, 08.2026

Base address `https://taxii.tip.kaspersky.com`. Entitlement: The collections follow the feed and report licenses Quota: Not documented. MANTIS module: Data Feeds.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `GET /taxii2/` | Token or certificate | - | Discovery (title, description, contact, default, api_roots) | Current | No |
| `GET /v2/` | Token or certificate | - | ApiRoot (title, description, versions, max_content_length) | Current | No |
| `GET /v2/collections/` | Token or certificate | - | Collections (collections) | Current | No |
| `GET /v2/collections/{collectionId}/` | Token or certificate | collectionId | Collection (id, title, description, can_read, can_write, media_types) | Current | No |
| `GET /v2/collections/{collectionId}/objects/` | Token or certificate | collectionId, added_after, limit, next, match[id], match[type] | Taxii21Envelope (type, id, spec_version, objects, more, next) | Current | No |
| `GET /v2/collections/{collectionId}/objects/{objectId}/` | Token or certificate | collectionId, objectId, match[id], match[type] | Taxii21Envelope (type, id, spec_version, objects, more, next) | Current | No |
| `GET /v2/collections/{collectionId}/manifest/` | Token or certificate | collectionId, added_after, limit, next, match[id], match[type] | Taxii21Manifest (objects, more, next) | Current | No |
| `POST /taxii` | Token or certificate | body: application/xml | xml: string | Deprecated | No |

### Threat Analysis, 06.2026

Base address `https://tip.kaspersky.com/api`. Entitlement: Sandbox, Threat Attribution Engine and Similarity are separate licenses Quota: Each analysis uses the quota of its technologies. MANTIS module: Malware Lab.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `GET /sandbox/channels` | Token or certificate | - | list of string | Current | No |
| `GET /sandbox/exec_env` | Token or certificate | - | Channels, ExecEnvs, AmaExecEnvs | Current | No |
| `POST /sandbox/tasks/file` | Certificate only | exec_env, exec_time, file_name*, processing_type, unzip_password, decrypt_https, click_on_links, channel, doc_password, cmd_line, body: */* | id | Deprecated | No |
| `GET /sandbox/tasks/file` | Token or certificate | status, count, skip | list of file_task_params_scheme (id, created, analyzed, url, status, error, ...) | Current | No |
| `GET /sandbox/tasks/file/{task_id}` | Token or certificate | task_id | file_task_params_scheme (id, created, analyzed, url, status, error, ...) | Current | Yes |
| `PUT /sandbox/tasks/file/{task_id}` | Certificate only | task_id, exec_env, exec_time, file_name*, processing_type, unzip_password, decrypt_https, click_on_links, channel, doc_password, cmd_line, body: */* | id | Deprecated | No |
| `DELETE /sandbox/tasks/file/{task_id}` | Token or certificate | task_id | - | Current | No |
| `POST /attribution/tasks/file` | Certificate only | file_name*, reset_similarity_thresholds, unpack, processing_type, body: */* | id | Deprecated | No |
| `PUT /attribution/tasks/file/{task_id}` | Certificate only | task_id, file_name*, processing_type, unzip_password, reset_similarity_thresholds, unpack, body: */* | id | Deprecated | No |
| `POST /analysis/tasks/file` | Certificate only | exec_env, exec_time, file_name*, processing_type, unzip_password, decrypt_https, click_on_links, channel, doc_password, cmd_line, reset_similarity_thr | id | Deprecated | No |
| `POST /analysis/tasks/file_from_url` | Certificate only | url*, exec_env, exec_time, file_name*, file_ext, processing_type, unzip_password, decrypt_https, click_on_links, channel, doc_password, cmd_line, rese | id | Deprecated | No |
| `GET /sandbox/tasks/file/{task_id}/report/data` | Token or certificate | task_id, section | octet-stream: binary | Current | Yes |
| `GET /sandbox/tasks/file/{task_id}/report/url` | Token or certificate | task_id, section | plain: string | Current | No |
| `GET /sandbox/tasks/{task_id}/container_file/{MD5_hash}` | Token or certificate | task_id, MD5_hash | octet-stream: binary | Current | No |
| `GET /sandbox/tasks/{task_id}/transferred_file/{MD5_hash}` | Token or certificate | task_id, MD5_hash | octet-stream: binary | Current | Yes |
| `GET /sandbox/tasks/{task_id}/drop_file/{MD5_hash}` | Token or certificate | task_id, MD5_hash | octet-stream: binary | Current | Yes |
| `GET /sandbox/tasks/{task_id}/dump_file/{MD5_hash}` | Token or certificate | task_id, MD5_hash | octet-stream: binary | Current | No |
| `GET /sandbox/tasks/{task_id}/debug_report` | Token or certificate | task_id | octet-stream: binary | Current | No |
| `POST /sandbox/tasks/file_from_url` | Certificate only | url*, exec_env, exec_time, file_name*, file_ext, processing_type, unzip_password, decrypt_https, click_on_links, channel, doc_password, cmd_line, body | id | Deprecated | No |
| `GET /sandbox/tasks/file_from_url` | Token or certificate | status, count, skip | list of file_task_params_scheme (id, created, analyzed, url, status, error, ...) | Current | No |
| `GET /sandbox/tasks/file_from_url/{task_id}` | Token or certificate | task_id | file_task_params_scheme (id, created, analyzed, url, status, error, ...) | Current | No |
| `PUT /sandbox/tasks/file_from_url/{task_id}` | Certificate only | task_id, url*, exec_env, exec_time, file_name*, file_ext, processing_type, unzip_password, decrypt_https, click_on_links, channel, doc_password, cmd_l | id | Deprecated | No |
| `DELETE /sandbox/tasks/file_from_url/{task_id}` | Token or certificate | task_id | - | Current | No |
| `POST /attribution/tasks/file_from_url` | Certificate only | url*, file_name*, file_ext, reset_similarity_thresholds, unpack, processing_type, body: */* | id | Deprecated | No |
| `PUT /attribution/tasks/file_from_url/{task_id}` | Certificate only | task_id, url*, file_ext, processing_type, unzip_password, reset_similarity_thresholds, unpack, body: */* | id | Deprecated | No |
| `GET /sandbox/tasks/file_from_url/{task_id}/report/data` | Token or certificate | task_id, section | octet-stream: binary | Current | No |
| `GET /sandbox/tasks/file_from_url/{task_id}/report/url` | Token or certificate | task_id, section | octet-stream: binary | Current | No |
| `POST /sandbox/tasks/url` | Token or certificate | url*, exec_env, exec_time, decrypt_https, channel, body: */* | id | Current | No |
| `GET /sandbox/tasks/url` | Token or certificate | status, count, skip | list of url_task_params_scheme (id, created, status, error, exec_env, exec_time, ...) | Current | No |
| `GET /sandbox/tasks/url/{task_id}` | Token or certificate | task_id | url_task_params_scheme (id, created, status, error, exec_env, exec_time, ...) | Current | No |
| `PUT /sandbox/tasks/url/{task_id}` | Token or certificate | task_id, url*, exec_env, exec_time, decrypt_https, channel, body: */* | id | Current | No |
| `DELETE /sandbox/tasks/url/{task_id}` | Token or certificate | task_id | - | Current | No |
| `GET /sandbox/tasks/url/{task_id}/report/data` | Token or certificate | task_id, section | octet-stream: binary | Current | No |
| `GET /sandbox/tasks/url/{task_id}/report/url` | Token or certificate | task_id, section | octet-stream: binary | Current | No |
| `POST /threat-analysis/tasks/upload-exec-file` | Token or certificate | original_file_name*, technologies*, unpack_password, sandbox_exec_env, sandbox_exec_time, sandbox_channel, sandbox_custom_file_name, sandbox_decrypt_h | id | Current | Yes |
| `POST /threat-analysis/tasks/download-exec-file` | Token or certificate | url*, technologies*, unpack_password, sandbox_exec_env, sandbox_exec_time, sandbox_channel, sandbox_custom_file_name, sandbox_decrypt_https, sandbox_c | id | Current | No |
| `POST /threat-analysis/tasks/{task_id}/upload-exec-file` | Token or certificate | task_id, original_file_name*, technologies*, unpack_password, sandbox_exec_env, sandbox_exec_time, sandbox_channel, sandbox_custom_file_name, sandbox_ | id | Current | No |
| `GET /threat-analysis/tasks/{task_id}/reports/similarity` | Token or certificate | task_id, format* | object | Current | Yes |
| `GET /threat-analysis/tasks/{task_id}/reports/similarity/general-info` | Token or certificate | task_id | object | Current | No |
| `GET /threat-analysis/tasks/{task_id}/reports/similarity/{analysed_file}/similar-files` | Token or certificate | task_id, analysed_file, skip*, count* | object | Current | Yes |
| `GET /threat-analysis/tasks/{task_id}/reports/similarity/archive-content` | Token or certificate | task_id, skip*, count* | object | Current | No |

### Threat Infrastructure, 04.2026

Base address `https://tip.kaspersky.com/api`. Entitlement: Threat Infrastructure Tracking subscription and a client certificate Quota: Not documented. MANTIS module: C2 & Infrastructure.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `GET /apt_cnc/{country}` | Certificate only | country | status, status_msg, return_data | Current | Yes |

### Threat Lookup, 09.2026

Base address `https://tip.kaspersky.com/api`. Entitlement: Threat Lookup license. General information has a quota of its own. Quota: One request uses one unit, with any number of sections. A timeout still counts. MANTIS module: IOC Search.

| Operation | Authentication | Parameters | Response | Status | In MANTIS |
|---|---|---|---|---|---|
| `GET /hash/{hash}` | Token or certificate | hash, count, sections, format | LicenseInfo, Zone, RelatedObjects, FileGeneralInfo, ExploitedVulnerabilities, DetectionsInfo, ... | Current | Yes |
| `GET /ip/{ip}` | Token or certificate | ip, count, sections, format | LicenseInfo, Zone, RelatedObjects, IpGeneralInfo, FilesDownloadedFromIp, HostedUrls, ... | Current | Yes |
| `GET /domain/{domain}` | Token or certificate | domain, count, sections, format | LicenseInfo, Zone, RelatedObjects, DomainGeneralInfo, FilesAccessed, FilesDownloaded, ... | Current | Yes |
| `GET /url/{url}` | Token or certificate | url, count, sections, format | LicenseInfo, Zone, RelatedObjects, UrlGeneralInfo, FilesAccessed, FilesDownloaded, ... | Current | Yes |
| `POST /search` | Token or certificate | body: JSON skip, count, sources, query | dark_web, surface_web, osint_articles, osint_summary, reporting, vulnerabilities | Current | Yes |
| `GET /zonelookup/domain/{domain}` | Token only | domain | LicenseInfo, Zone, DomainGeneralInfo | Current | As fallback |
| `GET /zonelookup/hash/{hash}` | Token only | hash | LicenseInfo, Zone, FileGeneralInfo | Current | As fallback |
| `GET /zonelookup/ip/{ip}` | Token only | ip | LicenseInfo, Zone, IpGeneralInfo | Current | As fallback |
| `GET /zonelookup/url/{url}` | Token only | url | LicenseInfo, Zone, UrlGeneralInfo | Current | As fallback |

## Possible next steps

None of these is implemented. Each one needs approval and a check of the subscription first.

| Module | Possible use | Note |
|---|---|---|
| Threat Actors | Already uses Actor Profiles | Compare the shown fields with version 07.2026 |
| CTI Articles | Full reports from Reporting, in addition to the search | Storage and display rights are open |
| Data Feeds | More feeds, or TAXII 2.1 for updates since a date | Four lists are in use. Licensed for each feed |
| YARA Rule Explorer | Master YARA rules for each report group | Redistribution rights are open. Do not mix with public rules |
| Malware Lab | Analysis from a web address, web address sandbox | Uses the analysis quota and sends data to Kaspersky |
| C2 & Infrastructure | Threat Infrastructure by country | Needs a client certificate |
| Hunting & Detection | Hunt Hub hunts and detection logic for EDR | Same questions as for YARA rules |
| Asset & Exposure Management | Digital Footprint Intelligence | Can hold data about people. Needs its own access rules |
| Agentic threat attribution | Provider statements as one input | Blocked until the AI question is settled |
