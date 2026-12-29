# IOC Search Providers

What MANTIS uses from its providers, what it leaves out, and which reputation feeds it stores. The state of all 55 sources is in [IOC Search closure](ioc-search-closure.md). Checked on 25 and 26 December 2026.

All lookups are passive. MANTIS does not scan, submit samples or contact addresses that a provider mentions.

**API keys**: a source is locked only when no key is available in the browser, in your account or as a shared key of the server. A refused key shows a warning and stays selectable. The states are in [Configuration](getting-started/configuration.md#state-of-a-key).

**Saved answers**: successful answers of ThreatBook, Pulsedive, GreyNoise, SANS ISC, MalwareBazaar, YARAify, MalShare, Triage and Hybrid Analysis also survive a restart of MANTIS, until they expire after 24 hours at most. They are in `backend/data/intelligence_snapshots/provider_answers`, without API keys. Errors and rate limits are never saved. Triage and Hybrid Analysis answers belong to the API key that requested them, and private Triage analyses stay in memory only. Pulsedive, ThreatBook, GreyNoise and abuse.ch publish no rule about caching.

## VirusTotal

- **Shown**: detections by result, file details, dynamic analysis, sandbox verdicts, matched rules, 16 relationships and community comments.
- **Counting**: timeouts, failures and unsupported engines are listed, but do not count toward the detection ratio.
- **Requests**: a relationship is requested when you open it. Saved lookups ask first.
- **Limits**: the comment list has no author names, and sandbox verdicts have no time.

## ThreatFox

- **Shown**: all fields of an IOC record, malware aliases, samples, tags, references, and the comment and credits after **View Details**.
- **Matching**: an address search also finds text matches such as `192.0.2.10` for `192.0.2.1`. They are listed apart.
- **Limits**: hash lookups need MD5 or SHA-256. Records expire after six months. ThreatFox does not define its confidence scale.
- **Not used**: recent IOC lists, label and type lists, exports, and submitting or deleting IOCs. They are bulk or write functions.

## AlienVault OTX

- **Shown**: pulses with author, TLP, dates, tags, references, malware families, ATT&CK techniques, countries and industries; file analysis; reputation; location; passive DNS; URLs; associated malware.
- **Pulse count**: OTX can report more pulses than it sends. Both numbers are shown.
- **Pulse indicators**: up to 200 are loaded when you open them.
- **Limits**: host names are looked up as domains. OTX does not document the reputation scale, so the value is shown without a rating.
- **Not used**: WHOIS and HTTP scan sections, CVE and network-rule lookups. Other sources cover them, or IOC Search has no such indicator type.

## Pulsedive

- **Shown**: reported and recommended risk, risk factors, historical threat associations, source feeds, dated properties, redirects and comments.
- **Words**: threat overview, linked indicators by risk with ports and technologies, techniques, related threats, news and source feeds.
- **Latest and Historical Properties** follow the `latest` flag of [the indicator API](https://docs.pulsedive.com/api/indicator/overview). Repeated and conflicting values stay separate.
- **Requests**: two for each lookup. Linked indicators and property history are one request each, when you load them.
- **Interpretation**: an associated threat or feed does not make an indicator malicious. A threat names a malware family only when the indicator itself has a high or critical risk.
- **Not used**: scans and submissions, and further pages of linked indicators.

## ThreatBook Community

MANTIS uses only the free [IP Report](https://docs.threatbook.io/api-reference/enrichment/ip-report-v1), for IPv4 and IPv6. ThreatBook states [50 free requests per day](https://docs.threatbook.io/api-reference/authentication). One lookup is one request, and an answer is reused for up to 24 hours while MANTIS runs.

**Setup**: bind the public IP address of the MANTIS server to the key in your ThreatBook account. Otherwise every request is refused.

| Field | Before | Now |
| --- | --- | --- |
| `summary.judgements` | Not read, because MANTIS looked for `judgments` | Shown as threat, network or other classification |
| `summary.whitelist`, `first_seen`, `last_seen` | Shown | Shown |
| `basic.carrier`, `basic.location` | Shown | Shown |
| `asn.number`, `info`, `rank` | Shown | Shown; the meaning of `rank` is not documented for this report |
| `ports` | Shown with empty columns | Shown without empty columns |
| `cas`: subject, issuer, validity, status, revocation | Partly shown | Shown for each certificate |
| `cas`: `fingerprint` | Dropped from the normalized result | Shown |

- **Classification** follows the [ThreatBook label guide](https://docs.threatbook.io/guide/threat-labels). CDN, Gateway, IDC and similar labels describe the network and are no threat finding.
- **Derived relationships** are names that MANTIS reads from certificate subjects. ThreatBook does not report them.
- **Not provided** by this report: score, confidence, severity, tags, references, and times for services.

### Other ThreatBook APIs

None of these is integrated. A Community key does not imply access. The documentation gives no quotas, license terms or storage rules for them, so check the contract first. All of them use the same API key and IP binding.

| Capability | Data | Access | Possible use | Overlap | Recommendation |
| --- | --- | --- | --- | --- | --- |
| Community IP Report | IP | Free, 50 per day | IOC Search | None | Currently available |
| IP, domain, URL and file intelligence | Verdicts, intelligence, samples, passive DNS | Paid | IOC Search | VirusTotal, OTX, Kaspersky TIP | Requires paid subscription |
| Compromise Detection | Outbound IPs and domains | Paid | IOC Search | Reputation Feeds, ThreatFox | Requires paid subscription |
| Report List and Report Detail | Reports with targets, techniques, IOCs, CVEs | Not stated | CTI Articles, Case Manager evidence | Partly CTI Articles | Requires entitlement verification; the most useful addition |
| Vulnerability Intelligence | CVE, exploitation, patches | Not stated | Vulnerability Intel | NVD, CISA KEV, VulnCheck | Requires entitlement verification |
| PIRS Intelligence Query | Vulnerabilities for priorities set in ThreatBook | Not stated, needs PIRS | Vulnerability Intel | Vulnerability Intelligence | Not recommended |
| Actors Feed | Actor profiles, STIX 2.1, daily | Feed package | Threat Actors | MISP, Kaspersky TIP, Malpedia | Requires paid subscription |
| Reports Feed | Reports with related objects, STIX 2.1, daily | Feed package | CTI Articles | Report List | Requires paid subscription |
| IP Reputation Feed, IOC Feed | Inbound IPs; outbound IPs and domains, STIX 2.1, hourly | Feed package | Reputation Feeds, IOC Registry | Existing feeds | Requires paid subscription |
| Hash Feed, URL Feed | Malicious hashes and URLs, STIX 2.1, daily | Feed package | Reputation Feeds, Malware & Tools | MalwareBazaar, URLhaus, phishing feeds | Not recommended |

Feeds can be requested for the last 90 days.

## AbuseIPDB

MANTIS uses `GET /check` with `verbose`, and `GET /reports` when you load more reports ([API documentation](https://docs.abuseipdb.com/api/v2)). The key is sent in a header. IPv4 and IPv6 addresses only.

- **Shown**: confidence score, reports, distinct reporters, last report, reporting period, network data, categories, activity over time, and each report with its categories, reporter country and collapsed comment.
- **Reporting period**: 90 days by default. A click on 30, 60, 180 or 365 days loads that period with one request. The original result stays.
- **Reports**: a check returns up to 100 reports on free plans. **Load Up to 100 More Reports** uses one request of the report quota. Charts count retrieved reports only.
- **Quota**: 1,000 checks and 100 report requests a day on the free plan. The remaining number is the one AbuseIPDB sent with that answer.
- **Limits**: reports are unverified claims. The score, a missing report or a whitelist entry proves nothing alone.
- **Not used**: the blacklist, reporting addresses, bulk reports and deleting reports. The existing C2 & Infrastructure search can check address ranges.

## GreyNoise

MANTIS uses the [Community API](https://docs.greynoise.io/docs/using-the-greynoise-community-api), `GET /v3/community/{ip}`, for public IPv4 addresses. The key is optional and sent in a header. If GreyNoise refuses a key, MANTIS shows the error and does not repeat the request without it.

- **Shown**: classification, scanner activity in the last 90 days, business service (RIOT), name, last observation, provider message and response status. An address can be in both datasets.
- **No record**: HTTP 404 is shown as **No records**. It does not mean that the address is benign.
- **Quota**: free business accounts have 50 lookups a week, shared with the GreyNoise website. Without a key there is a smaller daily limit; the documentation names both 10 and 100. Answers are kept for 24 hours.
- **Account access**: not tested. The table lists what GreyNoise documents, not what your account can use. `GET /ping` would show the plan and its modules.

### Other GreyNoise APIs

None of these is implemented. [Terms](https://www.greynoise.io/terms): internal business or noncommercial use for free access, no redistribution, and no training of machine learning models. Caching and retention are not mentioned.

| API | Purpose and data | Access | Use in MANTIS, overlap | Priority |
| --- | --- | --- | --- | --- |
| IP Lookup (`/v3/ip`, single, quick, bulk) | ASN, organization, country, first and last seen, last malicious activity, tags with CVEs, business service description, category and trust level 1 to 3 | Key. Plans can return part of the fields (HTTP 206 with `restricted_fields`) | IOC Search: replaces the Community request in the same view | High, if the plan covers it |
| CVE (`/v1/cve/{id}`, `/v3/cves`) | Observed exploitation: addresses in 1, 10 and 30 days, known exploits, actors and botnets, vendor, product, EPSS, KEV | Fields depend on the plan; bulk needs an entitlement | Vulnerability Intel: the observed activity is new, EPSS, KEV and product data are not | High, if the plan covers it |
| Threat Briefs (`/v3/articles`, RSS) | Research articles with category, author and date | Public RSS without a key; API and private RSS need an entitlement | CTI Articles and Today's Intelligence, see below | Medium |
| Tags, tag activity | Tag descriptions, CVEs, activity over 1 to 90 days | Key, entitlement for some scopes | Threat Monitoring trends | Medium |
| Business Services (`/v3/bsi`) | Lookup, search and download of known services | Entitlement | Reputation Feeds as a context list | Low, the lookup is in Community |
| Utility (`/ping`) | Plan, expiry and modules | Key | Settings: connection test | Medium |
| IP Timeline | Activity of one address over time | Extra subscription | IOC Search history | Low |
| GNQL, Recall | Search and hourly history of the dataset | Search entitlement | C2 & Infrastructure | Low |
| Blocklists, IOC Feeds | Query-based lists, prepared CSV files | Blocklists: one tag list free; files: Advanced or Elite | Reputation Feeds | Low |
| Event Feeds | Change events, kept for about 90 days | Entitlement | Threat Monitoring | Low |
| Callback | Callback addresses and files | Not stated. The old callback feeds are deprecated | C2 & Infrastructure | Low |
| Compare, Sessions, Tactics, Psychic, MCP server | Workspace comparison, sensor sessions, ATT&CK detections, offline model files, tool access for AI | Mostly entitlements | Outside the scope of MANTIS | Not planned |

**Threat Briefs recommendation**: the feed directory of MANTIS already lists the GreyNoise blog. The public feed `https://api.greynoise.io/v3/articles/rss` could be added next to it as one more CTI Articles source, which Today's Intelligence then reads too. Compare titles and links first, because both can announce the same research. Reuse terms for the briefs are not stated, so store the title, date, summary and link, not the PDF.

**CVE recommendation**: show observed exploitation in Vulnerability Intel after Inspect, for one CVE on request, with source and time, apart from EPSS, which is a prediction.

## SANS ISC

MANTIS uses `GET /api/ip/{address}` and `GET /api/domainage/{domain}` of the [SANS Internet Storm Center](https://isc.sans.edu/api/). No key is needed.

- **IP addresses** (IPv4 and IPv6): reported packets, distinct targets, first and last observation, network, country, threat feed listings, and SSH and web honeypot numbers.
- **Domains**: when SANS ISC first saw the exact domain. This is not the registration date.
- **Interpretation**: all of it is context. SANS calls its reports unfiltered, and the feed listings repeat other publishers.
- **Requests**: answers are kept for six hours. After HTTP 429 MANTIS waits for the `Retry-After` time, or five minutes.
- **Contact**: SANS asks for contact details in the User-Agent. Set `MANTIS_CONTACT` to an email address or website. Without it, MANTIS sends only its name. The same text is sent to GreyNoise.
- **License**: CC BY-NC-SA 4.0 with attribution. SANS allows protecting your own company and forbids reselling the data.
- **Limits**: the honeypot fields are not described in the documentation. Hashes, URLs and keywords are not supported.

### Other SANS ISC data

| Data | Content | Use in MANTIS, overlap | Priority |
| --- | --- | --- | --- |
| InfoCon | Threat level: green to red | Today's Intelligence, one small value | Medium |
| Port data (`port`, `porthistory`, `topports`) | Reports, targets and sources of a port by day | Threat Monitoring and Vulnerability Intel trends; new data | Medium |
| `dailysummary` | Reports, targets and sources a day | Threat Monitoring trend | Medium |
| `threatfeeds`, `threatlist`, `threatcategory` | Feed descriptions, their addresses and daily counts | Reputation Feeds; most lists are there already | Low, but the descriptions could explain feed names |
| `cloudips`, `cloudcidrs` | Address ranges of cloud providers | Reputation Feeds as a context list | Medium |
| `recentdomains`, `domaindata.json.gz` | Domains first seen on a day, list can be cut | Bulk collection | Not planned |
| `intelfeed`, `threatintel.txt` | Labelled addresses, daily | Reputation Feeds | Low |
| `topips`, `sources`, `block.txt`, `daily_sources` | Most active addresses. SANS: do not use `sources` as a blocklist | Overlaps with Blocklist.de and CINS | Low |
| Web honeypot and 404 reports, SSH user names | Requested paths, user agents, header and login statistics | Threat Monitoring; login data can be sensitive | Low |
| `ipdetails` | Reports of the previous day for one address | IOC Search on request | Low |
| `asnum`, `backscatter`, `survivaltime`, `openiocsources`, `glossary`, `handler` | Statistics and reference data | None | Not planned |
| Microsoft patch data | Patch day and CVE lists | NVD and MSRC cover it | Not planned |
| Handler diaries (RSS) | Articles | CTI Articles; the feed directory lists them already | Done |

SANS asks to download bulk files at most once an hour.

## MalwareBazaar

MANTIS uses `get_info` of the [MalwareBazaar API](https://bazaar.abuse.ch/api/) for MD5, SHA-1 and SHA-256, with the abuse.ch Auth-Key. One lookup is one request.

- **Shown**: hashes, file identification, structural fingerprints, family, tags, times, reporter, delivery method, YARA and ClamAV matches, vendor results, certificates with blocklist state, document analysis and comments. Fields that MANTIS does not know are under **Technical Details**.
- **No record**: `hash_not_found` is shown as **No records**. An unknown hash is not a clean file.
- **Related samples**: earlier versions sent up to about 20 more requests with every lookup. Now the search button next to a fingerprint or certificate starts one. Saved lookups still show their related samples.
- **Interpretation**: the country is where the sample was uploaded from. Vendor results are passed on by abuse.ch, so they do not confirm results of the same vendor in MANTIS.
- **Quota**: no number is published. The [terms](https://abuse.ch/terms-of-use/) allow noncommercial use, can require a subscription for commercial use, and forbid high-volume harvesting and AI training. Answers are kept for six hours, "no record" for one hour.

### Other MalwareBazaar functions

| Function | Purpose and limits | State in MANTIS | Priority |
| --- | --- | --- | --- |
| `get_taginfo`, `get_siginfo`, `get_file_type` | Samples of a tag, family or type, 100 by default, up to 1,000 | IOC Search, keyword types | Done |
| `get_imphash`, `get_tlsh`, `get_telfhash`, `get_gimphash`, `get_dhash_icon` | Samples with the same fingerprint | IOC Search, keyword types | Done |
| `get_yarainfo`, `get_clamavinfo` | Samples with a rule or signature match | IOC Search, keyword types | Done |
| `get_subjectinfo`, `get_issuerinfo`, `get_certificate` | Samples signed with a certificate, up to 100 | IOC Search, keyword types | Done |
| `get_recent` | Last hour or newest 100 samples | Today's Intelligence. Malware Repository does not use it | Done |
| `recent_detections` | Detections of the last 48 to 168 hours | Not used, overlaps with `get_recent` | Low |
| `get_cscb`, CSCB export | Certificate blocklist, every 5 minutes | Not used. A local copy could check certificates from other sources | Medium |
| `get_file` | Sample in a protected archive, 2,000 a day for each address | Sample Downloader, on request | Done |
| Exports | Recent and full lists. Need the Auth-Key in the address | Not used since the old addresses ended | Low, terms and key handling first |
| Hourly and daily archives | All samples | Not planned: bulk collection of malware | Not planned |
| `upload`, `update`, `add_comment` | Write functions | Not planned | Not planned |

## YARAify

MANTIS uses `lookup_hash` of the [YARAify API](https://yaraify.abuse.ch/api/) for MD5, SHA-1, SHA-256 and SHA3-384, with the abuse.ch Auth-Key. One lookup is one request.

- **Why lookups found nothing**: YARAify returns one object with the file and its scan tasks. MANTIS expected a list, so every file that YARAify knew was shown without data. Saved lookups from that time show their results now.
- **Reported by YARAify**: file details, matching YARA rules, ClamAV signatures and results of unpacked files, for each scan. Rules that YARAify hides because of their TLP are counted, not named.
- **Local rules that name this hash**: rules in the YARA Rule Explorer whose metadata has the hash, for example in `yarahub_reference_md5`. The author names a sample there. It does not prove that the rule matches the file or that YARAify has scanned it, so it is never counted as a detection.
- **No record**: YARAify has no scan of the file. This does not mean that the file is clean, and no local rule was run against it.
- **Quota**: no number is published. Answers are kept for six hours, "no record" for one hour.
- **License and sharing level** of the rules: see [YARA](features/yara.md#find-a-rule).

| Function | Purpose and limits | State in MANTIS |
| --- | --- | --- |
| `lookup_hash` | Scan results of a file | IOC Search |
| `get_yara`, `get_clamav`, `get_imphash`, `get_tlsh`, `get_telfhash`, `get_gimphash`, `get_dhash_icon` | Files with the same rule, signature or fingerprint. 25 by default, up to 1,000 | IOC Search, keyword types, up to 100. Started by the analyst |
| `malpedia-token` | Also returns Malpedia rules that are not public | Not used, needs a Malpedia account |
| `get_results`, `list_tasks` | Results of your own submissions | Not used, MANTIS does not submit files |
| File scan, `generate_identifier` | Upload functions | Not planned |

## MalShare

MANTIS uses the [MalShare API](https://malshare.com/doc.php). A hash lookup (MD5, SHA-1, SHA-256) is one `details` request; keywords use `search` or `type`.

- **Shown**: hashes, SSDEEP, file type, file names, reported sources, the time the file was added, the lookup method and the collection time. Missing fields are left out. Other fields are not shown.
- **Interpretation**: a record means that MalShare stores the file. MalShare says that not all of its files are malicious, so a record is context only. Several hashes of one file are one record.
- **Errors**: MalShare documents no error format. MANTIS tells apart no record, a rejected key, the request limit, an invalid request, a provider error and an unexpected answer. After a refused limit, it waits five minutes.
- **Key**: the documentation offers the API key only as part of the address. MANTIS never shows or logs that address.
- **Limits**: 2,000 requests a day for a standard key. The [terms](https://malshare.com/tos.php) ask for a notice of commercial use and for credit when data is redistributed.
- **Download**: only on request, after a confirmation, as an archive with the password `infected`.

### Other MalShare functions

| Function | Purpose | State in MANTIS | Priority |
| --- | --- | --- | --- |
| `details`, `search`, `type` | Record of a hash, free search, files of a type in the last 24 hours | IOC Search | Done |
| `getlimit` | Allowed and remaining requests | Sample Downloader, on request | Done |
| `getfile` | Sample | IOC Search, on request | Done |
| `hashlookup` | Many hashes in one request | Not used. Could check a whole Sample Downloader list with one request | Medium |
| `getlist`, `getsources`, `getfilenames`, `gettypes` | Hashes, sources, names and types of the last 24 hours | Not shown. Could give daily statistics | Low |
| `upload`, `download_url`, `download_url_check` | Submit files or addresses | Not planned: write functions | Not planned |

## Triage

MANTIS uses the public [Triage API](https://tria.ge/docs/) with read functions only. A lookup is one search and up to three overview reports.

- **Search**: `md5`, `sha1`, `sha256`, `sha512`, `family`, `tag`, `botnet`, `wallet`, `domain`, `ip` and `url`. Triage finds addresses in extracted configurations. A search returns up to 50 analyses, and **Load More Results** gets the next ones.
- **Sandbox Analyses**: a table to filter and sort, with every submission in its own row, even for the same file. Only rows with the same analysis ID are merged. The search has no scores, so other rows show **Not loaded** until you open them or use **Load Reports of This Page**.
- **View Details**: overview, static analysis, behavior of each task, signatures, ATT&CK techniques and tasks. Static and behavioral reports load when you open their tab.
- **Matched indicator**: says if the hash is the submitted file or a file inside the submission.
- **Interpretation**: the [score](https://tria.ge/docs/) from 1 to 10 is Triage's own. A low score does not show that a file is benign. An unfinished or failed analysis is not a negative result.
- **Ransom notes**: if the overview report has any, a **Ransom Notes** tab lists the family, email, wallet and web addresses, other contacts, the file path and the text (up to 20,000 characters). MANTIS shows them as plain text, removes control characters and opens no address. Notes are not sent to the AI provider and not added to the Ransom Notes module. The documented field `target` has no description and is not shown.
- **Private data**: extracted credentials and archive passwords are left out. Private analyses are marked and are not sent to the AI provider. Evidence that you add to a case is visible to everyone with access to the case.
- **Limits**: the documentation states no request limit. Answers are kept for one hour, "no record" for 30 minutes, and finished reports for 12 hours.

### Other Triage functions

| Function | Purpose | State in MANTIS | Priority |
| --- | --- | --- | --- |
| `/search`, overview, static and task reports | Existing analyses | IOC Search | Done |
| Sample, network capture | Files of an analysis | IOC Search, on request | Done |
| Dropped files, memory dumps, kernel logs | Files and raw logs | Not used | Low |
| Extracted ransom notes | Part of the overview report | IOC Search | Done |
| Extracted droppers | Part of the overview report | In the original report only | Low |
| Submission, profiles, YARA rules, deletion | Write functions | Not planned | Not planned |

## Malware.News

MANTIS uses the public search of the forum, `GET https://malware.news/search.json?q=<term>`, without an account.

- **Requests**: one for a keyword or hash. Domains, IPv4 addresses and URLs are also searched in a few defanged spellings, one request each, at the same time. Complete answers stay in memory for 30 minutes.
- **Result**: one entry per topic, in the order of Malware.News, with the original spelling first. More posts of a topic are counted as matching posts.
- **Exact indicators**: a hit is listed only if its title or excerpt shows the exact indicator. The page says how many hits were left out.
- **Interpretation**: an article that contains your term mentions it. MANTIS does not turn this into a link to a threat actor or malware family.
- **Dates**: **Topic created** is the date of the topic. **Posted** is the date of the matching post and is used when the topic has no date, and for older saved lookups. Neither is the date of the original publication.
- **Search, category, sorting and pages** work on the loaded articles and send no request.
- **References and indicators** loads one topic, only when you open it. Before, MANTIS loaded every topic that scrolled into view.
- **States**: a failed or unexpected answer is an error, not **No records**. If only some spellings fail, the page says so and the next lookup searches again.
- **Limits**: only the first answer of the search is loaded. The author is the forum account, often an import bot. The search returns no publisher, and a link to the original article only for topics that carry one.

## GitHub

MANTIS uses the [GitHub REST search](https://docs.github.com/en/rest/search/search) with your token. It only reads: nothing is cloned, downloaded or run, and links found in files are never opened.

- **GitHub** searches public code, or repositories for repository searches. **GitHub Intel Sources** searches only the repositories in **Settings -> GitHub Intel Sources**, at most ten of them.
- **Order**: as GitHub sends it. GitHub does not define its score, so MANTIS does not show it.
- **Exact text** means that your search term appears in the excerpt or path. A **general match** can be unrelated: a search for Lazarus also finds the Lazarus IDE. No result says anything about the repository or its owner.
- **Text references** are found in excerpts by pattern. They are not verified indicators.
- **Filters** work on the loaded results and send no request. Put a minus before a word to leave it out, for example `-delphi`.
- **Totals**: GitHub gives access to the first 1,000 results only, and says when a search was incomplete.
- **Domain searches** do not include GitHub, because the source list never offered it there. Use a keyword search.

| Action | Requests |
|---|---|
| Search, for each GitHub source | 1 |
| Load More | 1 |
| Repository Details | 5 |
| README, commits, issues, owner | 1 each |
| Check Repositories | 1 for each configured repository |

GitHub allows 10 code searches a minute with a token, and 30 other searches. MANTIS shows the remaining requests of the last answer, and does not poll or repeat a request.

**"GitHub could not search the configured repositories"**: GitHub refuses the whole search when one repository in the list does not exist or your token has no access to it. Click **Check Repositories** to see which one. Your list is not changed. For six hours, moved and unavailable repositories are left out of the search, and each result says so.

## Shodan

MANTIS uses the [Shodan API](https://developer.shodan.io/api) to read what Shodan has already indexed. It never starts a scan. Results are observations at the stated time, not the current state of a host, and no sign of malicious use.

- **IP lookup**: overview, services, certificates, reported vulnerabilities and history. Shodan [requires at least a Membership](https://help.shodan.io/developer-fundamentals/looking-up-ip-info) for IP lookups.
- **Vulnerabilities**: **Verified by Shodan** means that Shodan tested for the issue. **Implied by version** comes from the product version and [can be a false positive](https://help.shodan.io/mastery/vulnerability-assessment). Neither shows that an attack would work.
- **Missing data**: an answer without a vulnerability field is shown as such, not as a host without vulnerabilities.
- **JARM and JA3S** are separate. Older versions stored JA3S as JARM when JARM was missing. Such saved lookups are now shown correctly.
- **Domain searches** in IOC Search do not include Shodan, because they cost query credits. Infrastructure Search still supports domains.

| Action | Requests now | Before | Query credits |
|---|---|---|---|
| IP lookup | 1 | 3 | None documented |
| View History | 1 | The button did not work | None documented |
| Infrastructure search, keyword | 1 | 3 | 1 if the search has a filter |
| Infrastructure search, domain | 2 | 4 | About 2 |
| Load More | 1 | The button did not work | 1 |
| Check Access | 1 | New | None documented |

- **Your key comes first.** A key that fails is never replaced by the key of the server. In Team Server mode, the key of the server is used for analysts without a key only if the administrator sets `MANTIS_SHODAN_SHARED_KEY=true`. This rule applies to IOC Search, Infrastructure Hunting with its scheduled hunts, and OpenDir Hunt. Exposure Monitor always needs the key of the analyst.
- **Cache**: successful answers stay in the memory of the server, separate for each key and analyst: IP lookups 6 hours, history 24 hours, searches 30 minutes, DNS 24 hours, no records 1 hour. Errors are never kept.
- **Limits**: requests of one key are at least one second apart, as the [plan page](https://account.shodan.io/billing) asks. If Shodan sends a waiting time, MANTIS sends nothing until it is over. Nothing is repeated automatically.
- **Check Access** in **Settings -> API Keys** shows plan and credits. It does not prove that a plan covers a lookup.
- **Lookup History** keeps one normalized copy. The second, raw copy of IP lookups is no longer saved. Older entries stay unchanged and can still be opened.

**License**: Shodan allows use of the API in products if the data is [attributed to Shodan](https://account.shodan.io/billing). The terms page could not be read (HTTP 404 in December 2026), so the rules for storing and sharing results are not verified. InternetDB is [free for non-commercial use only](https://internetdb.shodan.io/) and is not used.

### Other Shodan clients in MANTIS

These follow the same rule for the key of the server. Their searches work as before:

- **OpenDir Hunt** uses the clients of IOC Search for Shodan, FOFA, ZoomEye and Censys, with their caches and waiting times.
- **Scheduled hunts** run without an analyst. On a Team Server that does not share its key, they skip Shodan and use the other providers. **Run due hunts** uses the key of the analyst who starts it.
- **Infrastructure Hunting** reads `MANTIS_SHODAN_API_KEY`, IOC Search reads `MANTIS_SHODAN_KEY`. `SHODAN_API_KEY` works everywhere.

## FOFA, ZoomEye, Netlas, LeakIX, Silent Push and Validin

These six work in the same way. They need an API key and only read what the provider has already collected.

| Provider | Offered for | Requests now | Before | What else it may cost |
|---|---|---|---|---|
| [FOFA](https://en.fofa.info/api) | Infrastructure Search | 1 | Up to 2 | F points, depending on the account |
| [ZoomEye](https://www.zoomeye.ai/doc) | Addresses, domains, Infrastructure Search | 1 | 1 to 2 | [One point for each result](https://www.zoomeye.ai/pricing) |
| [Netlas](https://docs.netlas.io/api-reference/) | Addresses, domains, Infrastructure Search | 1 | 1 | [One Search Coin for each document](https://docs.netlas.io/quick-start/account/) |
| [LeakIX](https://docs.leakix.net/docs/api/hostdetails/) | Addresses, domains | 1 | 1, domain 2 | Not documented |
| [Silent Push](https://help.silentpush.com/docs/get-started-with-api) | Addresses, domains, Infrastructure Search | 1, keyword 2 | Address 3, domain 5 | Calls of the subscription |
| [Validin](https://docs.validin.com/llms.txt) | Addresses, domains, Infrastructure Search | 2, each Load button 1 | Address 7, domain 9 | Daily and monthly limits of the plan |

A cached answer sends no request. FOFA needs a second request only the first time it refuses optional fields for a key.

- **Your key comes first.** A key that fails is never replaced by the key of the server. In Team Server mode, analysts without a key can use the key of the server only if the administrator sets the switch of the provider: `MANTIS_FOFA_SHARED_KEY`, `MANTIS_ZOOMEYE_SHARED_KEY`, `MANTIS_NETLAS_SHARED_KEY`, `MANTIS_LEAKIX_SHARED_KEY`, `MANTIS_SILENTPUSH_SHARED_KEY` or `MANTIS_VALIDIN_SHARED_KEY`. This also applies to Infrastructure Hunting, scheduled hunts and OpenDir Hunt.
- **Cache**: successful answers stay in the memory of the server, separate for each key and analyst. Errors are never kept.
- **Limits**: if a provider asks to wait, MANTIS sends nothing with this key until the time is over. Nothing is repeated automatically.
- **Infrastructure Search** in this table means a search for a network, an AS number or a fingerprint in IOC Search.
- **Errors**: a missing key, a rejected key, denied access, a plan restriction, a limit, a timeout and an unreadable answer have their own messages. HTTP 403 is called a plan restriction only if the provider says so. The text of the provider is under **Technical details** for Silent Push and Validin.
- **Interpretation**: records are past observations, not the current state. Scores and verdicts belong to the provider.
- **Lookup History** keeps one normalized copy. Lookups saved by older versions open in the new views without a request.
- **AI and exports**: the results are not sent to MANTIS AI, and **Save Results** leaves them out. **Copy JSON** is off for them too.

### FOFA

MANTIS asks for fields that not every plan includes. If FOFA refuses them, it asks once more without them and remembers this for the key. **Check Access** in **Settings -> API Keys** reads the account with one request. FOFA does not publish its error codes, so unknown codes are shown as sent.

### ZoomEye

MANTIS uses the current `/v2/search` function. Page counts describe the loaded records, not all records of ZoomEye. **Check Access** sends one request.

### Netlas

Netlas wraps its records, and MANTIS read them at the wrong level, so many fields were empty. Such older lookups are shown correctly now if their original answer was saved. A bare number is not searched, because it can be a port or an ASN. **Check Access** sends two requests.

### LeakIX

MANTIS keeps the kind of exposure, severity, time, host and software. Passwords, keys, file contents, file names, response bodies and details of datasets are removed before anything is saved or shown. LeakIX documents no function for account or quota.

### Silent Push

- A lookup is one enrichment request. Passive DNS, domain search and scan data are no longer requested automatically, because many accounts may not use them. Older lookups still show them.
- The [risk score](https://help.silentpush.com/docs/understand-risk-scores) goes from 0 to 100. Zero is also given to known benign, parked, expired and sinkholed indicators.
- Infrastructure Hunting now gets less data for its starting indicator: no passive DNS or scan data from Silent Push, and no certificates or pages from Validin.

### Validin

- A lookup loads the quick reputation and up to 100 DNS records. Registrations, certificates, HTTP observations, subdomains, source lists and more DNS records have a button. Each click sends one request, for up to 1,000 records.
- Filter, sorting and pages of the DNS table use loaded records only.
- The same DNS record is listed once, with all its periods.
- Names and addresses of domain owners are not kept.
- **Threat Context** shows what Validin says about the indicator: named threats, their sources, dates and references. It is part of the reputation answer and needs no further request.
- **Check Access** in the settings asks the [usage function](https://docs.validin.com/reference/getprofileusage.md) once and shows the remaining queries of the day and month. Validin states neither the plan nor whether this check counts.

### License

| Provider | Verified | Not verified |
|---|---|---|
| FOFA | [Terms](https://i.nosec.org/fofa_service_en_2024): personal, not transferable, no display elsewhere without consent. [Accounts must not be shared](https://en.fofa.info/api/limit) | AI, storage, part of the terms |
| ZoomEye | Nothing found | AI, storage, sharing |
| Netlas | [License](https://netlas.io/legal/license_agreement/): Community is personal and non-commercial, no redistribution, no sharing of keys with third parties | AI |
| LeakIX | [Terms](https://leakix.net/terms-and-conditions): confidential, no external or commercial use without agreement | AI |
| Silent Push | [Keys may be shared inside the own team](https://help.silentpush.com/docs/sharing-content-and-api-keys) | AI, storage, sharing: the terms could not be read |
| Validin | [Terms](https://www.validin.com/terms/): own internal security purposes, no redistribution or service for others. Stored output must be deleted when the contract ends. Limits must not be circumvented | AI |

Check the terms before you share a key on a Team Server. MANTIS uses the stricter reading where the terms are unclear.

### Deferred

More pages from the provider, new datasets, and separate requests for passive DNS and scan data of Silent Push. Some Infrastructure Hunting queries for page hashes in FOFA and ZoomEye, and for page text in OpenDir Hunt with ZoomEye may not match the documented syntax. The formats were tested with synthetic answers, not with live requests.

## Other external providers

| Provider | Request for one lookup | Limits and rules in MANTIS |
|---|---|---|
| Censys | Platform API v3, own token | Needs an organization ID for searches. A shared token needs a switch. History loads on a click |
| DNSDumpster | One request | Domain and address range. More pages are not loaded |
| Driftnet | A small summary first, details on a click | Up to three requests |
| Etugen | One request | Account and usage are not polled |
| URLScan.io | One search | Private and unlisted scans stay with their analyst. Pictures load only on a click |
| Internet Archive, Common Crawl | Index searches | An incomplete answer is never "no record". Pages are not opened |
| URLhaus | One request | URL and SHA-256 |
| PhishStats | One request | Reported addresses are text, not links |
| OpenPhish | Local copy of the feed | [Personal use only](https://openphish.com/terms.html). On a Team Server only with `MANTIS_OPENPHISH_AUTHORIZED` |
| ORKL CTI | One search | Matches in a report text are marked as words, not as indicators |
| ThreatCluster | One request, own key only | [Terms](https://threatcluster.io/terms). Credits are shown |
| MISP | Your own instance | TLP and distribution are respected. An analyst's key is never sent to the instance of the server |
| ThreatActorUsernames | One request | [Terms](https://threatactorusernames.com/terms). Equal names do not show that two accounts belong to one person |
| NetAPI | One request | Lists are [CC BY 4.0](https://netapi.com/compromised-ips/) |
| crt.sh | One request | Certificates are not downloaded |
| RIPEstat | Several data calls | [Commercial use needs permission](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions) |
| RansomLook, Ransomware.live | Up to two requests | Listings are claims of the group. [RansomLook](https://www.ransomlook.io/doc/) is CC BY 4.0, [Ransomware.live](https://www.ransomware.live/api) allows personal use only |
| Twitter/X | Retired | [TwitterAPI.io](https://twitterapi.io/) states that it ended on 19 December 2026. Saved lookups stay readable. X Monitor is not affected |
| ScanMalware | Retired | It was never a registered source. Saved keys stay |
| TweetFeed | Local copy | [CC0](https://tweetfeed.live/api.html) |

### Terms of eight providers

Public pages read on 27 December 2026. This is a summary by the author of MANTIS and no legal advice. "Not stated" means that the page says nothing. It is not a permission.

| Provider | Use | Passing on, storage | Not stated or not readable | Rule in MANTIS |
|---|---|---|---|---|
| [URLhaus](https://abuse.ch/terms-of-use/) | Not-for-profit for signed-in users. Commercial use may need a paid subscription | Copies and derived works need consent. No training or improving of AI without written consent | Storage period, attribution | AI and export only after confirmation |
| [YARAify](https://abuse.ch/terms-of-use/) | The terms say free under CC0. The API page says that commercial use may need a subscription | [Sharing levels](https://yaraify.abuse.ch/faq/) of each rule apply | Which of the two statements is valid | As above, and the level of each rule |
| [ORKL](https://orkl.eu/api/v1/doc/doc.json) | The terms could not be read by a program | Reports belong to their publishers | Everything except the technical description | Description and link only |
| [URLScan.io](https://urlscan.io/terms/) | Personal. Commercial use needs written permission or a plan that includes it | No passing on, no systematic copy into a database | AI, export, attribution | Private scans stay with their analyst |
| [Validin](https://www.validin.com/terms/) | Own internal security purposes | No passing on. Delete output when the contract ends | AI | Never to AI or export |
| [RIPEstat](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions) | Analysis, monitoring, research. Commercial use needs written permission | No repackaging. Name the source in publications | Storage period, AI | 8 parallel requests for each address. More than 1,000 requests a day need a registration |
| [OpenPhish](https://openphish.com/terms.html) | Personal only. The ban on commercial use names security operations and threat intelligence | No passing on, no derived works | Storage period, AI | Team Server only with `MANTIS_OPENPHISH_AUTHORIZED`. A workstation in a company needs a license too |
| [Ransomware.live](https://www.ransomware.live/t&c) | Free for non-commercial use. Commercial use needs prior written approval | No publishing of raw data. Name the source with a link. Do not contact victims | Storage period, AI | Listings are shown as claims of the group |
| [RansomLook](https://www.ransomlook.io/about) | CC BY 4.0, also commercial | Name the source | Terms of the sources behind it | Export allowed with the source |

### Prepared, but not switched on

Both functions were built from the public documentation and tested with invented answers. No page or lookup can send these requests.

| Function | Request | Needed before use |
|---|---|---|
| URLhaus: malware addresses of a domain or IPv4 address | `POST /v1/host/`, one for each lookup | Approval, the terms above, one live check, then a route and a button |
| ORKL: indicators that a program found in a report | `GET /library/entry/{uuid}/iocs`, one for each opened report | As above. Results stay marked "Extracted by machine" |

## Local sources

These ten sources read databases on this computer. A lookup never contacts the internet, also when nothing is stored yet. The module in the second column fills the database.

| Source | Filled by | Search types | What a match means |
|---|---|---|---|
| AOF Intelligence | AOF Intelligence, Data Feeds | Domain, address, URL, words, AS number | Listed by the publisher or in a published incident |
| C2 & Attack Tool Exposure | Exposure Monitor | Domain, address | Found by a saved search. Current, stale (last check older than a week) or historical (not in the last check). It does not confirm a C2 server |
| Local YARA Rules | YARA Rule Explorer | Hash, CVE, words | A rule names the value. No file was scanned |
| MISP Galaxy | Knowledge Base | Words | Name or alias in a catalog |
| Threat Actor KB | Knowledge Base | Words | Profile of a group. No proof of attribution |
| Malware & Tools KB | Knowledge Base | Words | Profile of a family or tool |
| Vulnerability Intel | Vulnerability Intel | CVE, words | A vulnerability exists. Public research, reported exploitation and your own exposure are separate questions |
| Local RSS | RSS collection | All except infrastructure | An article names the value, or its title has the words |
| CTI Articles | CTI Articles | All except infrastructure | An article names the value. Copies of one report count once |
| X Monitor | X Monitoring | All except infrastructure | A post names the value. Pictures are counted, not loaded |

**State of the data**: a lookup without a match says whether the data is up to date, missing, out of date, still loading, incomplete, not readable or switched off. Only complete and current data gives "No records". A source is out of date after 72 hours to 7 days, depending on its schedule.

**Hash search in YARA rules** reads metadata lines. A rule written on one line is found by its name and text, but not by a hash in its metadata.

## What the AI may read

| Group | Sources | Rule |
|---|---|---|
| Strictly withheld | CrowdStrike, Recorded Future, Google Threat Intelligence, FOFA, ZoomEye, Kaspersky TIP, Censys, Silent Push, Validin and others with clear or unclear restrictions | Never sent to the AI, and removed from copies, exports and case evidence |
| Withheld until confirmed | VirusTotal, AlienVault OTX, AbuseIPDB, GreyNoise, Shodan, Pulsedive, ThreatBook Community, Hybrid Analysis, Triage Sandbox, MalShare, GitHub, SANS ISC, Malware.News, ThreatFox, MalwareBazaar, YARAify, X Monitor, CTI Articles, Local RSS, Local Yara Rules | Sent only when an administrator names them in `MANTIS_AI_TERMS_CONFIRMED` |
| Allowed | The remaining sources | Sent |

A record that names several sources is withheld as a whole when one of them is withheld. The strict group cannot be opened with the variable.

**Articles**: without a permission, the AI gets title, publisher, date and extracted facts such as CVEs and countries. `MANTIS_AI_ARTICLE_DOMAINS` allows the texts of single sites, for example `example.org,blog.example.com`. This also applies to Country & Industry Reports and Today's Intelligence.

## What may leave MANTIS

**Save Results**, **Copy JSON** and details in cases on a Team Server need a permission of their own. A permission for the AI does not count.

| Group | Sources | Rule |
|---|---|---|
| Open license | NetAPI, RansomLook, TweetFeed, AOF Intelligence, MISP Galaxy, and the reputation feeds StevenBlack, NetAPI, IPsum, TweetFeed, mthcht and Carbon Black | Allowed. Name the source, as CC BY 4.0 requires for NetAPI and RansomLook |
| Titles and links | CTI Articles, Local RSS, X Monitor, YARA rules of others | The texts stay in MANTIS |
| After confirmation | VirusTotal, AlienVault OTX, ThreatFox and the other sources without clear terms | When an administrator names them in `MANTIS_EXPORT_TERMS_CONFIRMED` |
| Never | The strict group, unknown and retired sources | Only the state of the request is saved |

[IOC Search closure](ioc-search-closure.md) lists the rule of each source and the reported usage restrictions of Ransomware.live, OpenPhish and RIPEstat. The terms are summarized in [Terms of eight providers](#terms-of-eight-providers). An expert has not reviewed them.

## Hybrid Analysis

MANTIS uses the [Hybrid Analysis API v2](https://hybrid-analysis.com/docs/api/v2), specification 2.38.0, with read functions only.

- **Why lookups found nothing**: since version 2.35.0 the hash search returns `sha256s` and a list of short reports. MANTIS still read the earlier list of full reports, dropped every entry and showed **No records**. The search for domains, addresses, URLs and tags had the same problem. Both now read the current formats, and the wrong saved answers are not used again. An older lookup in Lookup History asks you to run it again.
- **Requests**: a hash lookup is one search and, if the file is known, one file overview. A report is one request when you open it.
- **Sandbox Reports**: one row for each run, also for the same file. The hash search gives only environment, status and verdict, so the table has only these columns and a hint. Date, score and family of a report appear in its row after **View Details**. Searches for domains, addresses and URLs list them directly.
- **View Details**: overview, static analysis with certificates, behavior, signatures and ATT&CK techniques.
- **Conflicts**: different verdicts are all shown.
- **Interpretation**: verdict and score belong to Hybrid Analysis. The score is not a probability, and a low score does not show that a file is benign.
- **Requests used**: Hybrid Analysis states limits and usage in the `Api-Limits` header of normal answers. **Source and Provenance** shows them with their time, so no extra request is needed. The specification does not describe the format of the header; MANTIS shows nothing if it cannot read it. After a restart, the values return with the next request.
- **States**: only a valid empty answer is **No records**. A missing or rejected key, missing permissions (HTTP 403), the rate limit and unexpected answers are shown as such. If only the file overview fails, the reports are still shown.

| Data | Retrieved | Shown |
| --- | --- | --- |
| Hashes, SSDEEP, imphash, file type, size, names, architecture, tags | Yes | Yes |
| Verdict, threat score and level, family, antivirus rate, scanner results | Yes | Yes |
| Environment, status, errors, warnings, times, submissions | Yes | Yes |
| Processes, domains, hosts, extracted files, signatures, ATT&CK, certificates | Yes | Yes |
| Community votes, related archives, machine learning models, detonation settings | Yes | Not shown |

### Other Hybrid Analysis functions

Free accounts that are not vetted have the level "restricted". It covers everything that MANTIS uses.

| Function | Level | State in MANTIS | Priority |
| --- | --- | --- | --- |
| `/search/hash`, `/search/terms`, `/overview/{sha256}`, `/report/{id}/summary`, `/report/{id}/state` | Restricted | IOC Search | Done |
| `Api-Limits` header | Restricted | IOC Search | Done |
| `/key/current` | Restricted | Not used: the header gives the same limits without a request | Not planned |
| `/report/{id}/children` | Restricted | Deferred, see the [roadmap](security-debt.md#integration-options) | Medium |
| `/feed/detonation`, `/feed/quick-scan` | See specification | Not used: collection in bulk | Low |
| Samples, network captures, memory dumps, dropped files, screenshots | Default | Not used | Low |
| `/overview/{sha256}/refresh`, submission, quick scan, abuse reports | Various | Not planned: they start new activity | Not planned |

## Kaspersky TIP

Hashes, IP addresses, domains, web addresses and keywords, with a commercial token. A lookup sends two requests, a keyword search one. Answers stay in memory for one hour and are not sent to MANTIS AI. [Kaspersky TIP](kaspersky-tip.md) has the fields, limits, license questions and a table of all ten APIs.

## Enterprise providers

CrowdStrike Falcon Intelligence, Recorded Future and Google Threat Intelligence. They are optional and need your own subscription. MANTIS was tested only with invented answers, not with a real account.

**Set up**: open **Settings -> API Keys -> Enterprise Intelligence**, enter the credentials and click **Verify**. Saving sends no request. Google Threat Intelligence can use your VirusTotal key. On a Team Server, an administrator can save shared credentials if the license covers the accounts of the server.

| State | Meaning |
|---|---|
| Not configured | No credentials. The provider is not shown on other pages |
| Ready to verify | Credentials are saved, but no provider has answered yet |
| Connected | The provider accepted the credentials |
| Limited access | The provider refused at least one capability. Open **Capabilities** |
| Authentication failed | The provider rejected the credentials |
| Rate limited | MANTIS waits for the time that the provider gives |
| Unavailable | No usable answer |

| Page | What you get |
|---|---|
| IOC Search | Score, evidence and relations of the provider, more on a click |
| Threat Actors, Malware & Tools | **Look Up** in the dossier. Similar names are listed separately and never merged |
| Vulnerability Intel | A tab with the ratings of the provider, apart from CVSS, EPSS and KEV |
| Malware Analysis | **External Intelligence**: lookup by SHA-256. Nothing is uploaded |
| CTI Articles | **Enterprise Reports**: titles, dates and links |
| Today's Intelligence | Records you loaded in the last 24 hours. It sends no request |
| Case Manager | A reference. The assessment only if you confirm that your license allows it |

Answers stay in memory for 10 minutes and belong to your account. They are never sent to MANTIS AI or Hermes and are left out of exports. MANTIS does not collect from these providers in the background.

Not supported: data feeds, detection rules, report files and uploads.

| Route under `/api/enterprise` | Use |
|---|---|
| `GET /providers/status` | Connection and capabilities, without credentials |
| `PUT`, `DELETE /{provider}/credentials` | Own credentials |
| `PUT`, `DELETE /{provider}/shared-credentials` | Shared credentials, administrators only |
| `POST /{provider}/probe` | Verify |
| `POST /{provider}/lookup`, `/pivot` | IOC Search |
| `POST /{provider}/profile`, `/related`, `/reports` | Actors, malware, CVEs, files and report references |
| `GET /opened` | Records loaded in the last 24 hours |

## Infrastructure and exposure providers

Seven optional providers with their own cards in **Settings -> API Keys**. MANTIS was tested only with invented answers, not with a real account.

| Provider | Group | What you get | Where |
|---|---|---|---|
| SecurityTrails | Infrastructure Intelligence | Current DNS records of a domain, and the history of each record type on a click | IOC Search, Infra Search |
| Snusbase | Exposure Intelligence | Number of matches of an own domain, and for each source | [Exposure Management](features/exposure-management.md#provider-checks) |
| LeakRadar | Exposure Intelligence | Figures from stealer logs and from combolists, apart | Exposure Management |
| HackCheck | Exposure Intelligence | Whether an own domain is in the index | Exposure Management |
| GrayhatWarfare | Exposure Intelligence | Whether an own storage bucket is in the index, and its number of files | Exposure Management |
| GitGuardian | Exposure Intelligence | Incidents of own repositories, without the secret | Exposure Management |
| Intruder | Vulnerability and Assessment Intelligence | Issues of completed scans | Exposure Management |

- The server keeps the key encrypted. The browser never gets it back. An administrator can save a shared key if the contract covers the accounts of the server.
- Saving sends no request. **Verify** sends one or two. For Snusbase and HackCheck this uses one request of your plan.
- Every other request follows a click too. MANTIS only reads: it changes nothing at a provider and starts no scan.
- MANTIS never asks for leaked records, passwords, secrets, file names or file content. If a leak index sends a record anyway, the whole answer is thrown away.
- Answers are never sent to MANTIS AI or Hermes and are left out of exports.

| State | Meaning |
|---|---|
| Configured, not verified | The key is saved, but the provider has not answered yet |
| Available | The provider accepted the key |
| Temporarily unavailable | No usable answer. An earlier result stays |

Other states name the reason, such as a rejected key, missing access or a used-up limit. HackCheck also refuses a key when the address of the MANTIS computer is not authorized there. GitGuardian needs a token with `incidents:read` and `sources:read`, and the region of your workspace. Intruder needs a token of an administrator.

## ThreatMiner

Retired on 25 December 2026. Its API and website have answered with HTTP 522 in every saved attempt since the end of October 2026. No shutdown notice was found. Saved ThreatMiner results and case evidence stay readable.

## CyberBriefing

Retired on 26 December 2026 because the website of the provider is unavailable. MANTIS sends no requests to it and has no replacement. Results in saved lookups and case evidence stay readable. A saved API key stays in the database but is no longer read.

## Reputation Feeds

Lookups search local copies in `backend/data/reputation_feeds.db` and contact no provider. IP addresses also match ranges, a URL matches only the same URL, and a domain does not match its subdomains.

MANTIS checks hourly which feeds are due. Each feed keeps its last good copy when an update fails, is empty or is much smaller than before. A feed is **stale** after three missed updates, at least two days, or when its publisher stopped maintaining it.

"Generic" means one value per line or CSV column, updated every 12 hours. Licenses are named only where the publisher states one.

| Feed | Types | Format and parser | Interval | Records | License | State and recommendation |
| --- | --- | --- | --- | --- | --- | --- |
| Emerging Threats Open | IP, domain, URL | Suricata rules, own parser | 24 h | 41,076 | Not stated | Keep |
| Spamhaus DROP | IP ranges, ASN | NDJSON, own parser | 12 h | 2,365 | Not stated | Keep |
| CINS Army | IP | Text, own parser | 12 h | 15,000 | Not stated | Keep |
| Blocklist.de | IP | Text, own parser | 6 h | 26,741 | Not stated | Keep |
| Tor exit nodes | IP | Text, own parser | 3 h | 1,346 | Not stated | Keep as context |
| StevenBlack hosts | Domain | Hosts file, own parser | 24 h | 91,971 | MIT | Keep as context, also lists advertising |
| C2IntelFeeds | IP, domain | CSV, own parser | 12 h | 273 | Not stated | Keep |
| Destroylist | Domain | JSON, own parser | 1 h | 247,247 | Not stated | Repaired: the format changed. 13 of 247,260 entries have an internationalized ending that MANTIS does not accept |
| ThreatBook ARTEX | IP | Text, own parser | 6 h | 747 | Not stated | Keep |
| ThreatBook CyberStrikeAI | IP | Text, own parser | – | – | Not stated | Unavailable: the only known address has no HTTPS, and ThreatBook documents no other |
| Exposed AI Agents (offensive.agency) | IP, domain | JSON, own parser | 6 h | 28,771 | Credit required | Keep |
| AOF Intelligence | IP, domain, URL | JSON, own parser | 24 h | 18,785 | Not stated | Keep as context |
| NetAPI active IPs, domains | IP, domain | JSON, own parser | 1 h, 24 h | 32,320, 286,305 | CC BY 4.0 | Keep; historical lists are searched by the NetAPI source |
| Kaspersky (4 lists) | IP, domain | API, own parser | 1 h | 521,726 | Contract | Keep, needs a Kaspersky TIP token |
| Phishing Army, CERT.PL, OpenPhish | Domain, URL | Generic | 12 h | 147,954, 130,312, 300 | Not stated | Keep |
| IPsum | IP | Generic | 12 h | 149,931 | Unlicense | Keep |
| SiberKapan, Binary Defense, GreenSnow | IP | Generic | 12 h | 20,412, 4,097, 2,517 | Not stated | Keep |
| FireHOL | IP ranges | Generic | 12 h | 4,618 | Not stated | Repaired: ranges now match |
| X4BNet VPN | IP ranges | Generic | 12 h | 11,450 | Not stated | Repaired: ranges now match; context |
| CERT-FR MISP hashes | MD5 | Generic | 12 h | 2,209 | Not stated | Repaired: hashes are now searched |
| threatview.io | IP, URL, MD5, SHA-1 | Generic | 12 h | 4,175 | Not stated | Repaired: hashes are now searched |
| ThreatCluster | IP, hashes | Generic | 12 h | 664 | Not stated | Repaired: hashes are now searched |
| TweetFeed | IP, URL, hashes | Generic | 12 h | 39 | CC0 | Repaired: hashes are now searched |
| Botvrij.eu SHA-256 | SHA-256 | Generic | 12 h | 20 | Not stated | Keep |
| mthcht VPN | IP | Generic | 12 h | 6,818 | MIT | Review: the new list has only 100 entries, the earlier copy is kept |
| Copies of CINS, Blocklist.de, Spamhaus, Tor, C2IntelFeeds and Emerging Threats | IP, URL | Generic | 12 h | Same lists | As above | Disable; they count as one origin |
| AlienVault reputation, fox-it Cobalt Strike, Carbon Black, APTnotes | IP, SHA-1, URL | Generic | 12 h | 10,250 | Carbon Black: MIT | Stale: last changed 2021, 2019, 2022 and 2024. APTnotes lists reports, not malware |
| abuse.ch exports (MD5, SHA-1, SHA-256, URL) | Hash, URL | Generic | Weekly | 6,074 old hashes | Not stated | Switched off: abuse.ch ended these addresses, exports need an Auth-Key since 21 October 2026. ThreatFox, MalwareBazaar and URLhaus cover them |
| abuse.ch SSLBL | IP | Generic | 12 h | 0 | Not stated | Switched off, discontinued: the file says it is deprecated since 3 January 2025 |
| Botvrij.eu MD5, SHA-1 | Hash | Generic | 12 h | 0 | Not stated | Switched off: the publisher's lists are empty. The directory also links SHA-1 to the MD5 list |
| ThreatMon | URL | Generic | 12 h | 0 | Not stated | Switched off: refuses automated downloads (HTTP 403) |
| urlabuse | URL | Generic | 12 h | 0 | Not stated | Switched off, discontinued: the publisher calls the download deprecated and points to its API |
| ELLIO, Snort, mthcht pipe names | None | None | None | 0 | Not stated | Already removed: the addresses do not return indicators |

Record counts are those stored on 25 December 2026; Destroylist is from a test import of the current file.

The update switches off the nine feeds marked **Switched off** once. Their settings, records and last update stay, but lookups no longer search them. **Data Feeds** shows the reason, and you can enable each one again. A feed that you switched off yourself is marked **Disabled manually**. MANTIS also tells apart an empty list, an unreadable format, an unexpectedly small list and a failed download.
