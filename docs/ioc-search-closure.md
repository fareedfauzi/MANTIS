# IOC Search: closure of the final audit

**Status: refinement completed (Phases 2.1 to 2.16C), closure approved on 26 December 2026. Live validation is outstanding.**

Date: 26 December 2026. This page reports what was corrected after the final audit, which stays unchanged as a record. All checks ran offline with synthetic answers or read-only local data. No provider was contacted.

## Findings

| ID | Finding | State | Evidence |
|---|---|---|---|
| D-01 | CVE lookup in CTI Articles | Fixed | `test_cti_lookup`: both spellings of a CVE find the article |
| D-02 | Local YARA was not asked for YARA searches | Fixed | `test_keyword_types_match_the_table` |
| D-03 | Knowledge bases contacted the internet with an empty cache | Fixed | 5 and 15 requests before, 0 now. `test_knowledge_bases_download_nothing_when_no_catalog_is_stored` |
| D-04 | Analysts could change shared configuration and read server files | Fixed | `test_shared_configuration_needs_an_administrator`, `test_analysts_reach_only_approved_folders`. Exposure Monitor refresh stays an analyst function because it uses the key of the analyst |
| D-05 | Server keys were shared without a switch | Fixed | `test_server_keys_need_a_switch_on_a_team_server`, `test_sample_repositories_follow_the_same_rule` |
| D-06 | Secondary routes ignored the saved key of the analyst | Fixed | All secondary lookup and sample routes read the key in the same way |
| D-07 | A VirusTotal domain search sent 11 more requests | Fixed | Browser: one lookup, then one request for each relation that the analyst loads |
| D-08 | Answers were shared between analysts | Fixed | Saved answers belong to one analyst and one key |
| D-09 | Restricted data could reach AI and exports | Fixed | `test_ioc_closure.py`: Country & Industry Reports and Today's Intelligence send titles and facts, no text and no record of a withheld source. Save Results, Copy JSON and shared cases have their own permission. See below |
| D-10 | Netlas lost the ASN | Fixed | `test_ioc_netlas.py` passes unchanged |
| D-11 | Unsafe AOF links, remote pictures from X | Fixed | No picture and no `javascript:` link in any of the ten views. X Monitoring: 0 pictures and 0 requests to X when the page opens, 1 picture after one click |
| D-12 | Limits and states were not shown | Fixed | Eight states for ten sources in the browser. Views name loaded and total records |
| D-13 | Old layouts | Fixed | New views for all ten local sources. The MISP tables have 5 columns instead of 7 and 8. They fit at 1500 px, and at 700 px only the table scrolls. All facts are still there |
| D-14 | Declared search types were not run | Fixed | Tables of types in `intel_query.py`, compared with the real dispatch by `test_ioc_dispatch.py` for all sources |
| D-15 | The fallback source list was wrong | Fixed | List corrected |
| D-16 | File versions and a missing style | Fixed | Versions raised, `rwx-line` added |
| D-17 | Documentation | Fixed | [IOC Search Providers](ioc-providers.md), changelog, `.env.example` |
| D-18 | ScanMalware was asked without being selected | Fixed | Retired: routes, card and code are removed. Saved keys stay |
| D-19 | Local RSS overlaps CTI Articles | Closed | Local RSS stays, because 1,003 of its 1,654 articles exist only there. See below |
| D-20 | Twelve failing tests | Fixed | See below |
| D-21 | Unused frontend functions | Fixed | 18 functions and the old local views removed |

20 fixed, 1 closed without a change.

Found during this work and corrected: every value typed into the search field was also saved as an API key named "input" for that analyst. A defanged domain in Local RSS could match its parent domain.

Found in the last round and corrected:

- VirusTotal, Kaspersky TIP and ThreatFox showed the raw text of a failed request. It could quote the address of a request, and for ThreatFox the answer of the provider. MANTIS now writes these messages itself.
- **Save Results** wrote an answer that held an error and records at the same time without a check.
- The chat of MANTIS AI could read article texts from the open page.

## Permissions

AI use and passing data on are two separate permissions. Both are closed until an administrator opens them, and MANTIS never fills in these settings itself.

| Setting | Effect | What it cannot open |
|---|---|---|
| `MANTIS_AI_TERMS_CONFIRMED` | The AI service may read the named sources | The strict group, such as Kaspersky TIP or RansomLook |
| `MANTIS_AI_ARTICLE_DOMAINS` | The AI service may read the text of articles from these sites | Articles without a valid address |
| `MANTIS_EXPORT_TERMS_CONFIRMED` | Records of the named sources may be saved, copied as JSON and kept in shared cases | The strict group and unknown or retired sources |

| Way out of MANTIS | Rule without any setting |
|---|---|
| AI requests | Titles, publishers, dates and extracted facts of articles. No texts. No records of withheld sources |
| Save Results | Full records of NetAPI, RansomLook, TweetFeed, AOF Intelligence and MISP Galaxy, whose licenses allow it. Reputation feeds only when they name an open license. Articles and posts as titles and links. Your own YARA rules. For all other sources only the state |
| Copy JSON | The same sources. For others the button is replaced by an explanation |
| Case on a Local Workstation | Details are saved, because it is your own work file |
| Case on a Team Server | Title, link, dates and note. Details only of sources that may be passed on. Existing evidence is not changed |
| Case report | Title, source, dates, link and note of the evidence. No details |

A classification without the article text is less precise. MANTIS marks such runs, so after a confirmation of `cti_articles` the articles can be classified again.

### Reported usage restrictions

The three providers stay active. The restrictions are what their pages said when they were read for this work. An independent check of the terms is still pending.

| Provider | Restriction | Consequence |
|---|---|---|
| Ransomware.live | [Personal use](https://www.ransomware.live/api) | Treat use in a company as not covered until the terms are checked |
| OpenPhish | [Personal use](https://openphish.com/terms.html) | As above. Its records never leave MANTIS |
| RIPEstat | [Commercial use needs permission](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions) | Ask RIPE NCC before commercial use |
| Netlas, Kaspersky TIP | Contract, no passing on | Strict group |

MANTIS does not know whether a use is commercial. It cannot enforce these terms.

## Requests

| Case | Before | Now |
|---|---|---|
| VirusTotal, one domain | 12 | 1, plus 1 for each relation on a click |
| ScanMalware when not selected | 1 | 0 |
| Threat Actor KB, Malware & Tools KB with an empty cache | 5 and 15 | 0 |
| AlienVault OTX during a rate limit | 5 to 6 | 1, then 0 while the pause lasts |
| Malware.News during a rate limit | 4 | 1, then 0 while the pause lasts |
| ThreatFox address during a rate limit | 2 | 1, then 0 while the pause lasts |
| Kaspersky TIP during a rate limit | 2 for each lookup | 2 once, then 0 for a minute |

## Local lookups

Time of the first and of a repeated lookup in milliseconds on the same data. Height is that of all cards at 1500 px. The heights use the same answers before and now.

| Source | Time before | Time now | Height before | Height now |
|---|---|---|---|---|
| AOF Intelligence, address | 152 / 185 | 18 / 3 | 51,295 px | 2,713 px |
| AOF Intelligence, word | 22 / 21 | 265 / 37 | | |
| C2 & Attack Tool Exposure | 25 / 1 | 10 / 0 | 574 px | 1,491 px |
| Local YARA, hash | 3,907 / 830 | 2,612 / 44 | 3,798 px | 2,735 px |
| MISP Galaxy | 125 / 172 | 175 / 29 | 1,423 px | 3,940 px |
| Threat Actor KB | 91 / 22 | 203 / 8 | 4,699 px | 4,854 px |
| Malware & Tools KB | 267 / 52 | 32 / 20 | 2,273 px | 3,876 px |
| Vulnerability Intel | 13,208 / 16 to 26 | About 1,500 "still loading" / 3 | 3,669 px | 5,187 px |
| Local RSS | 46 / 5 | 48 / 3 | 4,707 px | 1,731 px |
| CTI Articles, word | 40 / 50 | 177 / 40 | 7,133 px | 2,427 px |
| X Monitor | 21 / 7 | 17 / 4 | 2,896 px | 2,229 px |

Some first lookups are slower than before because more data is read once. Some views are taller because they have sections for provenance, relationships and freshness that did not exist.

## Failed requests

For each of the external sources that send a request, a rejected key, denied access, a rate limit, a server fault, an unreadable answer, a timeout and a missing connection were simulated: 301 checks. None was shown as "No records", and none repeated the key. OpenPhish is a stored list and has its own tests for a failed and an old copy.

## Tests

The whole suite with blocked network: **2,022 passed, 2 skipped, 0 failed**. The final audit began with 1,483 passed and 12 failed. 389 of these tests are in `test_ioc_closure.py`.

The two skipped tests: the live test of NetAPI, and the fingerprint search, which has its own form.

`test_ai_provider_ui_playwright.py` cannot run, because Playwright is not installed and new dependencies were not allowed. The pages were checked in a browser with a script instead. That does not replace the test for the AI settings page.

### Changed expectations of the last round

| Test | Before | Now | Reason |
|---|---|---|---|
| Restricted records stay out of files (`test_ioc_provider_details.py`) | ThreatFox was the example of a source that stays in | NetAPI is the example | ThreatFox names no license that allows it. The restricted source is still checked in the same way |
| The same for OpenPhish and Kaspersky TIP | The Tor list and ThreatFox stayed in | StevenBlack, MIT license | As above |
| Keys in error messages (`test_ioc_search_reliability.py`) | The address of the request had to be in the message | No part of the exception may be in it | Raw exceptions must not reach the page |
| Twitter/X (`test_ioc_social_providers.py`) | Search through TwitterAPI.io | The source is gone, saved lookups open, X Monitor keeps both collectors | Retirement |
| Number of routes (`test_ioc_ransomware_providers.py`) | 25 | 24, and none of the retired ones | Retirement |

### Changed expectations of the round before

Reviewed again. Each reason below still holds.

| Failing test | Cause | Correction |
|---|---|---|
| Netlas answer in one request | Application fault | Corrected in the application |
| FOFA kept out of AI | crt.sh is withheld since its review, as intended | The test uses MISP Galaxy as the allowed source |
| Telegram controller, history and chat ID (3) | The controller that could delete a webhook was removed, functions were renamed | Tests check that no webhook is changed, and use the present function |
| Stop of an unknown bot | An unknown target is an error, which the owner check needs | Expectation changed |
| Ransomware wallets (2) | The page moved to `ransomware_intel.py` | Same checks on the present function: parallel reading and row format |
| Harvester limits: file budget | The test double lacked the `errors` field that the importer returns | Test double completed |
| Harvester limits: extra extensions | MANTIS downloads only what its importer reads. The saved setting `extra_extensions` has no effect any more | Test checks the present file types |
| Sidebar comment | The test searched a comment | It now checks the behavior |
| NetAPI live test | It contacted netapi.com | Runs only with `MANTIS_LIVE_TESTS=1` |

Tests of what the AI reads now confirm the terms first with `MANTIS_AI_TERMS_CONFIRMED`. New tests check the default, which withholds.

## The 55 active providers

"Requests" is the number for one lookup with a synthetic answer. More can follow when a real answer names more data.

| Provider | Search types | Requests offline | AI use by default | May leave MANTIS | Status | Open point |
|---|---|---|---|---|---|---|
| AOF Intelligence | domain, ip, url, keyword, infra | 0, local | Allowed | Yes | Verified | None |
| VirusTotal | hash, domain, ip, url, infra | Up to 4 | Withheld until confirmed | After confirmation | Verified | None |
| ThreatFox | hash, domain, ip, url, keyword | Up to 2 | Withheld until confirmed | After confirmation | Verified | None |
| MalwareBazaar | hash, keyword | Up to 1 | Withheld until confirmed | After confirmation | Verified | None |
| YARAify | hash, keyword | Up to 1 | Withheld until confirmed | After confirmation | Verified offline, live check open | One live check |
| AlienVault OTX | hash, domain, ip, url, keyword | Up to 6 | Withheld until confirmed | After confirmation | Verified | None |
| Triage Sandbox | hash, domain, ip, url, keyword | Up to 1 | Withheld until confirmed | After confirmation | Verified | None |
| Hybrid Analysis | hash, domain, ip, url, keyword, infra | Up to 1 | Withheld until confirmed | After confirmation | Verified offline, live check open | Two live checks |
| MalShare | hash, keyword | Up to 1 | Withheld until confirmed | After confirmation | Verified | None |
| Kaspersky TIP | hash, domain, ip, url, keyword | Up to 2 | Strictly withheld | No | Verified offline, live check open | Five or six live checks |
| DNSDumpster | domain, infra | Up to 1 | Strictly withheld | No | Verified | None |
| URLScan.io | domain, ip, url, keyword, infra | Up to 1 | Strictly withheld | No | Verified | None |
| Reputation Feeds | hash, domain, ip, url | 0, local copy | Allowed | Feeds with an open license | Verified | None |
| C2 & Attack Tool Exposure | domain, ip | 0, local | Mixed FOFA, ZoomEye or Censys records withheld | By source of the record | Verified | The local database is empty, checked with synthetic records |
| ThreatBook Community | ip | 1 | Withheld until confirmed | After confirmation | Verified | None |
| ORKL CTI | domain, ip, url, keyword | Up to 1 | Strictly withheld | No | Verified | None |
| Shodan | ip, infra | 1 | Withheld until confirmed | After confirmation | Verified | None |
| Censys | ip, infra | 1 | Strictly withheld | No | Verified | None |
| Silent Push | domain, ip, infra | Up to 2 | Strictly withheld | No | Verified offline, live check open | One live check |
| Driftnet | domain, ip, infra | Up to 3 | Strictly withheld | No | Verified | None |
| Netlas | domain, ip, infra | 1 | Strictly withheld | No | Verified | None |
| ZoomEye | domain, ip | 1 | Strictly withheld | No | Verified | None |
| Pulsedive | domain, ip, url, keyword, infra | Up to 3 | Withheld until confirmed | After confirmation | Verified | None |
| Validin | domain, ip, infra | Up to 2 | Strictly withheld | No | Verified offline, live check open | Two live checks |
| Etugen | domain, ip, infra | Up to 2 | Strictly withheld | No | Verified | None |
| FOFA | infra | 1 | Strictly withheld | No | Verified | None |
| Internet Archive | domain, url | Up to 2 | Strictly withheld | No | Verified | None |
| AbuseIPDB | ip, infra | Up to 1 | Withheld until confirmed | After confirmation | Verified | None |
| ThreatCluster | hash, domain, ip | 1 | Strictly withheld | No | Verified | None |
| Local Yara Rules | hash, keyword | 0, local | Withheld until confirmed | Own rules, others as links | Verified | None |
| RansomLook | keyword | Up to 3 | Strictly withheld | Yes | Verified | None |
| Ransomware.live | domain, keyword | Up to 2 | Strictly withheld | No | Verified, restricted use | Terms allow personal use only |
| MISP Intelligence | hash, domain, ip, url | Not counted, needs an instance | Strictly withheld | No | Verified | Needs an instance for a live check |
| MISP Galaxy | keyword | 0, local | Allowed | Yes | Verified | None |
| Threat Actor | keyword | 0, local | Allowed | After confirmation | Verified | None |
| Malware & Tools | keyword | 0, local | Allowed | After confirmation | Verified | None |
| Vulnerability Intelligence | keyword | 0, local | Allowed | After confirmation | Verified | None |
| X Monitor | hash, domain, ip, url, keyword | 0, local | Withheld until confirmed | Titles and links | Verified | None |
| ThreatActorUsernames | keyword | Up to 1 | Strictly withheld | No | Verified | None |
| GitHub Threat Intel Repos | hash, keyword | Up to 1 | Withheld until confirmed | No | Verified | None |
| TweetFeed | hash, domain, ip, url | Up to 1 | Strictly withheld | Yes | Verified | None |
| GitHub | hash, url, keyword | 1 | Withheld until confirmed | After confirmation | Verified | None |
| Malware.News | hash, domain, ip, url, keyword | Up to 4 | Withheld until confirmed | After confirmation | Verified | None |
| Local RSS | hash, domain, ip, url, keyword | 0, local | Withheld until confirmed | Titles and links | Verified | None |
| CTI Articles | hash, domain, ip, url, keyword | 0, local | Withheld until confirmed | Titles and links | Verified | None |
| URLhaus | hash, url | Up to 1 | Strictly withheld | No | Verified | Only SHA-256 and URLs, MD5 and SHA-1 are deferred |
| GreyNoise | ip, infra | Not counted for the reserved test address | Withheld until confirmed | After confirmation | Verified | None |
| crt.sh | domain, infra | Up to 2 | Strictly withheld | No | Verified | None |
| RIPEstat | ip, infra | Up to 2 | Strictly withheld | No | Verified, restricted use | Commercial use needs permission |
| LeakIX | domain, ip | 1 | Strictly withheld | No | Verified | None |
| PhishStats | domain, ip, url | 1 | Strictly withheld | No | Verified | None |
| OpenPhish | domain, url | 0, local copy | Strictly withheld | No | Verified, restricted use | Terms allow personal use only |
| Common Crawl | domain | 1 | Strictly withheld | No | Verified | None |
| SANS ISC | domain, ip | Up to 1 | Withheld until confirmed | After confirmation | Verified | None |
| NetAPI | domain, ip, url, keyword, infra | Up to 1 | Allowed | Yes | Verified | None |

### Retired

No lookup asks these sources. Saved lookups still show their results, and no saved key or database was deleted.

| Source | Reason |
|---|---|
| Twitter/X through TwitterAPI.io | [Its homepage](https://twitterapi.io/) states: "permanently discontinued effective December 19, 2026". It does not say whether old keys still get answers. X Monitor keeps the Official X API and its stored posts. TwitterAPI.io can still be chosen there |
| ScanMalware | Never registered as a source. Its results were never part of a saved lookup |
| CyberBriefing | The website is unavailable |
| ThreatMiner | The service is no longer available |

### Consolidated

None. Local RSS was checked and stays a source of its own.

## Local RSS

It holds 1,654 articles, all from Malware.News. 651 of them (39 %) are also in CTI Articles, and 1,003 are only here. **Decision: it stays.** Both sources are searched and shown separately, each with its own origin, so an article in both is not counted as two confirmations. The recommendation to merge them is closed.

## The saved entry "input"

Older versions saved words from the search field as an API key named "input". This is no longer possible: the page saves only key fields, and the server refuses the name. The local database had one such entry, encrypted and never used.

**Removed on 26 December 2026** with `python auth_service.py --delete-invalid-keys`. A comparison before and after showed that all 13 other saved keys and all other tables are unchanged. The backup `users.db.before-input-cleanup-20261226-183721.bak` is in `backend/data/backups/`, which Git ignores. It still contains the encrypted entry.

For other installations, make a backup of `backend/data/users.db` first. `--list-invalid-keys` shows the entries without their values, and `--delete-invalid-keys` deletes only these.

## Remaining limitations

- **Live checks, outstanding**: Hybrid Analysis 2, YARAify 1, Kaspersky TIP 5 to 6, Silent Push 1, Validin 2. MISP needs an instance. Until then, their real answers are unconfirmed.
- **Infrastructure Hunting** could still export its candidates as JSON and CSV without the permission check. Corrected afterwards. It was recorded in [security and privacy debt](security-debt.md#5-security-and-privacy-debt-after-the-ioc-search-closure).
- **Telegram Monitoring**: the chat of MANTIS AI can read the text of messages on this page. Recorded in the same list.
- **The filters recognize the source of a record.** They cannot recognize text that a person selects and copies, or writes into a note.
- **Playwright**: see Tests.


## Readiness

**IOC Search refinement is completed.** All 21 findings are settled and no P0 or P1 fault is known. Outstanding: the live checks above, and the independent check of the terms of Ransomware.live, OpenPhish and RIPEstat.
