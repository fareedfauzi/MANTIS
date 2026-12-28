# Threat Intelligence

The Threat Intelligence group covers what is happening now: the daily brief, ransomware activity, CTI articles, country and industry reports, vulnerability exploitation, and malicious packages.

## Today's Intelligence

Sidebar: **Today's Intelligence** (`todays-intel`).

What your sources reported in the selected period, in four tabs:

- **Overview:** six headline numbers, the daily brief and the priorities. Each priority lists the evidence that gives it its rank. MANTIS does not know which products or suppliers you use.
- **Threat Activity:** vulnerabilities, ransomware claims, breaches, malware and infrastructure.
- **Research:** articles, advisories and news.
- **Sources:** the state of every source. An empty answer and a failed source are shown differently.

A headline number that is not available is shown as unavailable, never as zero. The period and the filters apply to all tabs.

### Daily collection

MANTIS collects this page once a day and stores the briefing in `backend/data/intelligence_snapshots/todays_intelligence`, with one compressed copy for each day.

- A collection starts when you open the page and today has no briefing, or when you click **Refresh**. Tabs, periods and filters only read the stored briefing.
- The line under the page title shows the date of the briefing, the time of the last refresh and the exact period. The date follows the clock and time zone of the computer that runs MANTIS.
- During a collection the earlier briefing stays visible. If most sources do not answer, it is kept, and a message says so. After a failure, MANTIS waits 10 minutes before it tries again when you open the page.
- If only some sources fail, the briefing is marked as incomplete. Records that a source delivered earlier the same day are kept.
- Articles, Telegram messages and other records that MANTIS receives later in the day appear after the next refresh. The same applies to an API key that you add.

### Tutorial: morning brief

1. Open **Today's Intelligence** and set period to **Past 24H**.
2. Read the priorities and click **Inspect** to see the evidence.
3. Click **Write brief with AI** for a short summary. Every statement links to its source, or says that no source is cited.
4. For a structured write-up, click **Create Report**. The report is stored in **IOC Lookup History** under AI Reports.
5. Open **Sources** if the button next to the tabs says that a source needs attention.

## Ransomware Intelligence

Sidebar: **Ransomware Intelligence** (`ransom-overview`). Sub-tabs (each has its own tab ID):

| Sub-tab label | Tab ID | What it shows |
| --- | --- | --- |
| Overview | `ransom-overview` | Claims in the period, compared with the period before. |
| Recent Victims | `ransom-victims` | One record for each claimed victim, with the reports of each source. |
| Ransomware Groups | `ransom-groups` | Group profiles, infrastructure and negotiation data. |
| Activity & Trends | `ransom-trends` | Activity over time, against an equal earlier period. |
| Regions & Countries | `ransom-regions` | Map of the claims that name a country. |
| Ransom Notes | `ransom-notes` | Collected ransom notes, plus your own custom notes. |
| Crypto Wallets | `ransom-crypto` | Wallets that public sources associate with groups. |

Data comes from Ransomware.live and RansomLook. Ransom notes also come from ThreatLabz, and wallets from Ransomwhere through RansomLook. Ransomware.live's PRO features and its older months need a PRO key.

- **Claims, not incidents.** Victims are named by the groups themselves. MANTIS does not verify them.
- **Joined reports.** Two reports become one record when the group matches, the name or website matches, and the dates are at most 45 days apart. The original reports stay in the record. When sources disagree, both values are shown.
- **Coverage.** Most reports name no country or sector. The pages show how many do, and percentages use only those.
- **Notes** are shown as plain text. Links and code in them are never active.
- **Wallets.** An association does not prove who controls a wallet.

### Tutorial: track a group

1. Open **Ransomware Groups** and search for the group.
2. Click **Inspect** to read its profile and infrastructure list.
3. Open **Recent Victims** and open a victim for detail.
4. Use **Ransom Notes** to compare the note text with other groups.

## CTI Articles

Sidebar: **CTI Articles** (`cti`).

A library of threat intelligence articles from RSS and vendor feeds, stored in `backend/data/cti_articles.db`.

- **Collect Articles** reads the enabled feeds and shows the progress.
- **Articles**, **Malware.news**, **Kaspersky TIP Reports** (with a Kaspersky key) and **Sources** switch the view.
- Filter by publisher, category and period, or search titles, CVEs, malware and indicators.
- General news and stories repeated from another site are hidden. Turn on **Include other topics and repeats** to see them.
- An article opens with three tabs: **Overview**, **Indicators** and **AI Summary**. Links that an article only cites are listed apart from its indicators.
- **Sources** lists the feeds with their status. **Articles refused** means that the site does not let MANTIS read its pages. Deleting a source also deletes its stored articles.

### Tutorial: from article to pivot

1. Search for a family or actor.
2. Open the article and run **AI IOC extraction**.
3. Send the extracted indicators to [IOC Search](ioc-search.md), or ask MANTIS AI to recommend pivots.

## Country & Industry Reports

Sidebar: **Country & Industry Reports** (`intel-reports`).

Shows which countries and industries the collected CTI articles write about. The numbers are articles, not attacks.

1. Click **Classify articles**. The configured AI provider reads the waiting articles, about six in each request.
2. Choose **Countries** or **Industries** and open a report. For countries, MANTIS separates targets, the origin of the actor, and other mentions.
3. Click **Write brief with AI** for a short brief. Every statement links to its source articles.

Articles classified by an earlier version have no country role. **Add country roles** classifies them again. This sends new requests to your AI provider.

## Vulnerability Intel

Sidebar: **Vulnerability Intel** (`poc-index`).

CVEs that have public exploit code or are in the CISA Known Exploited Vulnerabilities catalog. Other CVEs are not listed.

- **Lists:** Trending repositories, Newest CVEs, Most exploit code, Highest EPSS, All CVEs.
- **Filters:** severity, exploit source (GitHub, Nuclei, Metasploit, Exploit-DB, Vulhub) and status.
- **Known Exploited** means that the CVE is in the CISA catalog.
- **Inspect** loads more details for that CVE from NVD: weaknesses, affected versions, advisories and fixes, and the change history. MANTIS keeps the answer for 24 hours. An NVD key is optional and raises the request limit.
- With a **VulnCheck** token, Inspect also shows the exploitation reports of VulnCheck KEV. That list has CVEs that are not in the CISA catalog.
- The severity uses the newest CVSS version available. **Not scored** means that no score is published yet.

### Tutorial: prioritise a patch cycle

1. Open **Vulnerability Intel**, choose **Highest EPSS**, and set the status to **Known Exploited**.
2. Choose the exploit source **Nuclei** or **Metasploit** to see which items are easy to test.
3. Use the CVE link to pivot into IOC Search for exploitation reports.

## AOF Intelligence

Sidebar: **AOF Intelligence** (`aof-intel`). Tracks agentic offensive frameworks. See [Offensive AI Intelligence](offensive-ai-intelligence.md#aof-intelligence).

## Malicious Packages

Sidebar: **Malicious Packages** (`osv-malicious`).

Malicious open-source packages from OSV. MANTIS downloads the index at the first visit, which takes about a minute.

- Search by package name or `MAL-` ID, or choose an ecosystem.
- **Finding** is the text of the advisory and names who reported it.
- The API also supports looking up one package and version (`/api/osv/query`) and opening an advisory by ID (`/api/osv/vuln/{id}`).

## API reference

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

## Troubleshooting

| Symptom | Check |
| --- | --- |
| CTI Articles empty | Run **Sync**, then check **Sources** is enabled. |
| Ransomware.live needs attention | For older months and PRO data, add the Ransomware.live PRO key in **Settings -> API Keys**. |
| Intel report fails | Raise **Max Output To** in Settings -> AI. |
| PoC list slow on first open | Stats load separately; wait for the trending list. |
