# IOC Search

IOC Search is where most investigations start. You enter an indicator, pick the sources to query, and MANTIS returns one card per provider rather than a single merged verdict. Results can be pivoted, saved to history, exported, or handed to MANTIS AI.

## Supported inputs

| Type | Examples | Notes |
| --- | --- | --- |
| Hash | MD5, SHA-1, SHA-256 | Detected by length and format. |
| Domain | `example.com` | Subdomains are accepted. |
| IP | `192.0.2.10`, IPv6 | Public IPs get the widest source coverage. |
| URL | `https://example.com/a/b` | Parsed into host and path where a source needs it. |
| Keyword | `Cobalt Strike`, `CVE-2024-3400`, an actor name | Searches the local catalogs and keyword-capable providers. |
| Infrastructure | ASN, CIDR, certificate SHA-256 | Also available as the **Infra** type; see [Infrastructure Hunting](infrastructure-hunting.md). |

Leave the type on **Auto-detect** unless the value is ambiguous (for example, a keyword that looks like a domain).

## The screen

- **Search box**: the indicator. Press Enter or **Search**.
- **Type selector**: Auto-detect, Hash, Domain, IP, URL, Keyword, Infra.
- **Sources**: the provider list, grouped by category. Your selection is saved in the browser and does not change with the indicator type. Dimmed sources do not support the current type, and sources with a lock need an API key. The list closes when a search starts.
- **Lookup summary**: the indicator, its type, and how many sources were selected, eligible, queried, with results, without records and failed. **Cancel Lookup** keeps what has already arrived. **Retry Failed Sources** asks only the sources that failed or were cancelled.
- **Actions**: **Add to Case**, **Save Results** (JSON, with the state of every source and the [records that may leave MANTIS](ioc-providers.md#what-may-leave-mantis)) and **Copy Indicator**.
- **Providers**: a list with search and the filters All Sources, With Results, No Records and Failed. Its order is fixed, and the open provider changes only when you choose another one.
- **Result cards**: the records of the open provider, with the collection time. Some details load when you open them.
- **Pivots**: values inside a card (a domain, IP, hash, certificate) can be clicked to run a new lookup.

## Tutorial: investigate a suspicious domain

1. Open **IOC Intelligence -> IOC Search**.
2. Type `example.com` and leave the type on Auto-detect.
3. In **Sources**, keep the free sources (crt.sh, RIPEstat, OpenPhish) and add any keyed sources you configured, such as VirusTotal or URLScan.
4. Click **Search**. Wait for the cards to fill in. A source that errors shows its message on its own card, so one failing provider does not stop the rest.
5. Open the crt.sh card to see certificates. Click an IP in the passive DNS section to pivot to it.
6. Open the **MANTIS AI** panel and choose **Recommend Pivots** to see ranked next steps. Suppressed pivots (placeholders, noisy shared infrastructure, duplicates) are listed with a reason.
7. Use **Save Results** to download the results as JSON, or keep the page open and use **IOC Lookup History** to return to it later.

## Tutorial: hash triage

1. Enter a SHA-256 and search.
2. Read the detection and sandbox cards first (VirusTotal, Hybrid Analysis, Triage, MalwareBazaar, if configured).
3. Open the family or signature fields. A family name can be used as a keyword lookup, which shows related reports and Malware & Tools entries.
4. If the sample is a real binary you want to study, open **Sample Downloader** or the **AI Binary Analysis Lab** (see [Sample Downloader](vt_bulk_downloader.md) and [AI Binary Analysis Lab](ai_binary_lab.md)).

## Tutorial: keyword research

1. Set the type to **Keyword**.
2. Enter an actor, malware family or CVE.
3. Results come from the CTI article corpus, MISP galaxy, PoC and KEV indexes, and any configured keyword providers.
4. Use the result to open **Threat Knowledge -> Threat Actors** or **Malware & Tools** for the full profile.

## Sources

Free and local sources need no key: crt.sh, RIPEstat, SANS ISC, OpenPhish, PhishStats, ORKL CTI, Malware.News, RansomLook.io, MISP Galaxy, the CTI article database, the PoC/KEV/OSV indexes, Common Crawl and Wayback lookups, and the Telegram and X local caches.

API-backed sources need a key in **Settings -> API Keys**: VirusTotal, Abuse.ch (ThreatFox, MalwareBazaar, URLhaus, YARAify), AlienVault OTX, AbuseIPDB, URLScan.io, Hatching Triage, Hybrid Analysis, MalShare, Kaspersky TIP, Shodan, Censys, Silent Push, Driftnet, Validin, Pulsedive, FOFA, DNSDumpster, GreyNoise, LeakIX, ThreatBook Community, Ransomware.live PRO, GitHub, and Twitter/X via TwitterAPI.io.

A source with no key does not fail the search. It is locked in the source list and is not queried.

**No records** means that the source answered and does not know the indicator. It does not show that the indicator is benign. Timeouts, rate limits and errors are listed under **Failed**, because the records of those sources are unknown. **API key rejected** means that the provider did not accept the key. **Access denied** means that the key works, but the plan or the account does not allow this lookup.

**ThreatBook Community** supports IP addresses only, and needs the public IP address of the MANTIS server bound to its key.

**Kaspersky TIP** loads Similar Files and Similar Domains only on a click, because Kaspersky needs up to three minutes. See [Kaspersky TIP](kaspersky-tip.md).

**Reputation Feeds** searches local copies of the feeds and shows which feeds could answer. See [IOC Search Providers](ioc-providers.md) for the feed list and for what MANTIS uses from each provider.

## History

**IOC Lookup History** keeps the newest 50 lookups of each type in the browser profile. On a Team Server, history is therefore not shared between computers. Each account sees only its own lookups, but a person with access to the browser profile can read the others with developer tools.

- The table shows how many of the queried sources completed, the collection status (Completed, Partial, Failed or Cancelled) and the time. Lookups from older versions show "Not recorded".
- Search, type, date range, status, sorting and page stay as you left them when you return from a result.
- Click a row or **View Results** to open the saved results. No provider is contacted. VirusTotal relations and article references that were not saved have a button to load them.
- Saved Pulsedive lookups keep what the page shows, not the original answer. Contacts of a registration are left out.
- **Run Again** starts a new lookup with the sources that are selected now. Every lookup is its own entry, so earlier results are kept. Retrying sources of a saved lookup also creates a new entry.
- **Delete History Entry** and **Clear History** remove only saved lookups. Cases, the IOC Registry, evidence and settings are not changed.

## Data Feeds

The built-in **AOF Intelligence** source (data from Offensive AI Intelligence) synchronizes aggregated AI-framework infrastructure and curated incident IOCs without an API key. IOC cards retain all framework/source associations, ASN and service context, campaigns, actors, research, and distinct publication/synchronization dates. Data Feeds provides manual refresh, enable/disable, snapshot deltas, statistics, and full CSV/JSON export. See [Offensive AI Intelligence](offensive-ai-intelligence.md).

**Data Feeds** is the catalog of built-in threat sources (31 at last count, by type: hash, domain, IP, URL, infra, keyword). For each feed you can:

- Enable or disable it. **Enable visible feeds**, **Disable visible feeds** and **Clear selection** act on the current filter.
- Filter by **Enabled**, **Disabled**, **Built-in**, **Community**, or by configured or missing key.
- Click **Download selected CSV** to export the selected feeds.
- **Sync directory** to refresh the catalog.
- **Export API Keys** / **Import API Keys** to move keys between installs. Treat the export file as a secret.

### Exposed AI Agents (offensive.agency)

One built-in row, **Exposed AI Agents**, tracks offensive-AI agent consoles that answer on the public internet: ARTEX, CyberStrikeAI, PentAGI and similar frameworks. The data is collected by ONYPHE and published by offensive.agency, under a free read-only API with no key.

- Each host becomes one IP indicator (category `exposed-ai-agent`) with its address, country, ASN, ports, co-hosting C2 families, clusters and first/last seen dates. Its domains become domain indicators.
- CDN fronts are dropped from blocking feeds so a shared edge address does not look like an agent host.
- Confidence is `high` when the tracker has confirmed the fingerprint and `medium` when it is still probable.
- The source refreshes every six hours, but the tracker publishes once a day: a sync on an unchanged data day costs one status call and no download.

Search it like any other feed, or use the API:

| Endpoint | Purpose |
| --- | --- |
| `GET /api/feeds/offensive-agency/overview` | Local snapshot counters, no network call. |
| `POST /api/feeds/offensive-agency/refresh?force=false` | Sync the tracker into the feed store. |
| `POST /api/feeds/offensive-agency/lookup` | Match up to 10,000 IPs, networks or domains against the whole history. |

```bash
curl -b jar.txt -H 'Content-Type: application/json' \
  -d '{"indicators":["98.142.247.31","example-agent-domain.com"]}' \
  http://127.0.0.1:9999/api/feeds/offensive-agency/lookup
```

Credit ONYPHE and offensive.agency when you pass this data on. A match means an agent answers on that address; it is not an attribution and not proof of malicious intent.

Under **API Key Configuration**, each keyed feed shows configured or not configured. Under **GitHub Target Repositories**, set the repositories and branch to search, then click **Save Repositories**. Click **Save Settings** after changing the X source choice.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| A provider says "API key required" | Add the key in **Settings -> API Keys**. |
| Few results for a domain | Free passive sources cover limited data. Add a keyed source. |
| A provider says rate limited | The provider quota is used up for the day. Retry later or remove that source for this run. |
| Keyword search is slow the first time | Local indexes load on first use. |
