# API providers

MANTIS asks external providers with your own keys. None of them is required. This page helps you decide which ones to add. Exact fields and limits are in the [Provider reference](../ioc-providers.md).

![API Keys](../screenshots/settings/api-keys.png)

## Add a key

1. Create an account at the provider and copy the API key.
2. Open **Settings > API Keys**, find the provider and choose **Add Key**.
3. Use **Check Access** or **Verify** if the provider has it. Otherwise run a lookup of the matching type in [IOC Search](../features/ioc-search.md).

A good start without costs: abuse.ch, VirusTotal, AlienVault OTX, AbuseIPDB and URLScan.io.

Check the terms before you use a free key at work. VirusTotal and abuse.ch, for example, offer free keys for non-commercial use.

## Without a key

crt.sh, RIPEstat, SANS ISC, OpenPhish, ORKL, Malware.News, Internet Archive, Common Crawl, RansomLook, Ransomware.live, TweetFeed, ThreatActorUsernames, MISP Galaxy, NetAPI, PhishStats, OSV, CISA KEV and NVD, the reputation feeds and your local collections.

## Reputation and malware

| Provider | What you get | Lookup | Key |
| --- | --- | --- | --- |
| [VirusTotal](https://www.virustotal.com/) | Detections, relations, behavior. Samples in the Sample Downloader | Hash, IP, domain, URL | Free, downloads need Premium |
| [abuse.ch](https://auth.abuse.ch/) | ThreatFox, URLhaus, MalwareBazaar, YARAify. Samples | Hash, IP, domain, URL, keyword | Free, one Auth-Key for all |
| [AlienVault OTX](https://otx.alienvault.com/api) | Community reports, passive DNS | Hash, IP, domain, keyword | Free |
| [AbuseIPDB](https://www.abuseipdb.com/api) | Reports of abusive addresses | IP | Free plan |
| [GreyNoise](https://docs.greynoise.io/) | Scanners and known services | IPv4 | Free accounts have 50 lookups a week |
| [Pulsedive](https://pulsedive.com/) | Risk factors, threats, feeds | IP, domain, URL, keyword | Free plan |
| [ThreatBook Community](https://x.threatbook.com/) | IP report | IP | Free, 50 a day. Bind the public address of the MANTIS computer to the key |
| [ThreatCluster](https://threatcluster.io/api) | Groups of reports that mention an indicator | IP, domain, hash | Plan decides the period |
| [Hybrid Analysis](https://hybrid-analysis.com/) | Existing sandbox reports | Hash | Free account |
| [Triage](https://tria.ge/dashboard/api) | Existing sandbox reports and configurations | Hash, keyword | Account |
| [MalShare](https://malshare.com/register.php) | Sample metadata | Hash, keyword | Free |
| [PhishStats](https://phishstats.info/api-docs) | Phishing URLs | IP, domain, URL | Optional |
| [Kaspersky TIP](https://tip.kaspersky.com/account) | Reputation, relations, actors, reports, feeds | All types | Commercial, see [Kaspersky TIP](../kaspersky-tip.md) |

## Infrastructure

| Provider | What you get | Also used for | Key |
| --- | --- | --- | --- |
| [Shodan](https://developer.shodan.io/api) | Ports, banners, certificates | Infra Search, OpenDir Hunt, C2 & Tool Exposure | Searches need a paid plan |
| [Censys](https://docs.censys.com/reference/get-started) | Services, certificates, host history | The same | Searches need a paid plan and `CENSYS_ORG_ID` |
| [FOFA](https://fofa.info/), [ZoomEye](https://www.zoomeye.ai/) | Exposed services | The same | Account with API access |
| [Netlas](https://app.netlas.io/profile/) | Hosts, certificates | Infra Search | Account |
| [Silent Push](https://help.silentpush.com/docs/get-started-with-api) | Risk scores, DNS, registration | Infra Search | Account |
| [Validin](https://docs.validin.com/docs/manage-api-keys) | DNS history, certificates | Infra Search, C2 & Tool Exposure | Account |
| [Driftnet](https://driftnet.io/api-docs/getting-started) | Services, DNS, networks | Infra Search | Account |
| [Etugen](https://app.etugen.io/usage) | Observations, DNS | Infra Search | Account |
| [URLScan.io](https://urlscan.io/) | Existing scans of pages. MANTIS never submits one | IOC Search, Infra Search | Free plan |
| [DNSDumpster](https://dnsdumpster.com/developer/) | DNS records | IOC Search | Free plan, the map needs a paid one |
| [LeakIX](https://docs.leakix.net/docs/api/authentication/) | Services and reported exposures | IOC Search | Account |
| [NetAPI](https://netapi.com/help/api/) | Honeypot data, new domains | Data Feeds | Optional token |

## Infrastructure and exposure

These have their own cards with **Verify**. The server keeps the keys encrypted.

| Provider | What you get in MANTIS | Where | Status |
| --- | --- | --- | --- |
| SecurityTrails | Current DNS records and their history | IOC Search, Infra Search | Implemented |
| Snusbase | Number of matches of your own domain | Exposure Management | Implemented, figures only |
| LeakRadar | Figures from stealer logs and combolists | Exposure Management | Implemented, figures only |
| HackCheck | Whether your domain is listed | Exposure Management | Partial: yes or no only |
| GrayhatWarfare | Whether your storage bucket is indexed | Exposure Management | Implemented, no file names |
| GitGuardian | Incidents of your repositories, without the secret | Exposure Management | Implemented |
| Intruder | Issues of finished scans | Exposure Management | Implemented |

Snusbase, LeakRadar and HackCheck need a plan with API access. **Verify** uses one request at Snusbase and HackCheck. HackCheck also needs the public address of the MANTIS computer in its allow list. GitGuardian needs a token with `incidents:read` and `sources:read` and the right region. Intruder needs the token of an administrator.

All seven were tested with invented answers, not with a real account.

**Not available:** PublicWWW, LeakCheck, OSINTLeak, IntelID and bcadastro. Their terms or interfaces did not allow an integration that MANTIS can support.

## Vulnerabilities, breaches and others

| Provider | What you get | Key |
| --- | --- | --- |
| [NVD](https://nvd.nist.gov/developers/request-an-api-key) | CVE details. The key raises the limit from 5 to 50 requests in 30 seconds | Optional, free |
| [VulnCheck KEV](https://docs.vulncheck.com/community/vulncheck-kev/introduction) | Exploitation reports beyond the CISA catalog | Free community token |
| [Leak-Lookup](https://leak-lookup.com/docs/search) | Names of breach databases that list your domain. An administrator authorizes the domains | Account |
| [Ransomware.live PRO](https://api-pro.ransomware.live/docs) | Older months and more details | Optional |
| [GitHub](https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api) | Higher limits for code and repository searches | Free token without extra rights |
| X / Twitter | Posts for X Monitoring, through TwitterAPI.io or the official X API | Paid |
| Telegram | Channel monitoring with your account | Free API ID, see [Telegram](../features/telegram-monitoring.md) |

## Self-hosted

**MISP** and **MWDB** need the address of your own server and a key. They are in **Settings > API Keys > Self-Hosted Integrations**.

## Enterprise Intelligence

Google Threat Intelligence, CrowdStrike and Recorded Future have [their own guide](enterprise-intelligence.md).

## Personal and shared keys

- On a **workstation**, most keys are in the browser profile.
- On a **Team Server**, personal keys are saved encrypted for your account. Nobody else can use them.
- An administrator can set a key in `.env` and share it with its switch, for example `MANTIS_VT_SHARED_KEY=true`. Every switch is off by default. FOFA and Netlas, for example, forbid sharing.
- MANTIS uses your own key first.

Never put a key into a screenshot, an issue or a case.

## Common errors

| Message | Reason |
| --- | --- |
| API key rejected (401) | Wrong, expired or revoked key |
| Access denied (403) | The plan does not include this request, or your address is not allowed |
| Rate limited (429) | Too many requests. MANTIS waits and does not repeat them by itself |
| Quota exhausted | The daily or monthly amount is used up |
| Configuration required | Another setting is missing |

## Status of the tests

Provider answers were tested with invented data. Only the providers themselves know what your plan includes. If a page shows less than you expect, please open an [issue](https://github.com/fareedfauzi/MANTIS/issues) without your key and without confidential indicators.
