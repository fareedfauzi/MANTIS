# Offensive AI Intelligence

MANTIS includes [Offensive AI Intelligence](https://fareedfauzi.github.io/offensive-ai-intel/detections/ioc/) as a built-in, keyless, passive provider. One synchronized copy in `backend/data/reputation_feeds.db` powers Data Feeds, IOC Search, Infra Search, Infra Pivot, C2 & Tool Exposure, MANTIS AI, and TI cases.

## AOF Intelligence

The page **Threat Intelligence > AOF Intelligence** shows this data in seven tabs.

| Tab | Content |
| --- | --- |
| Overview | Totals, trend, map and a summary of every dataset. Each card opens its tab. |
| Frameworks | Documented frameworks and software seen only in infrastructure data. Inspect opens a profile with links to all related records. |
| Infrastructure | Totals by country, network, framework, port and source. It does not list the observed systems. **Check your own addresses** compares your IP addresses or ranges with the saved data and sends nothing out. |
| Indicators | Indicators from published incident reports. Open one in IOC Search, add it to a case, or export the list as CSV. |
| Artifacts | User agents, file paths, container images and other host or network traces. |
| Detections | Published rules in all formats. The full text is loaded when you open a rule. Sigma rules can be opened in the SIGMA converter. |
| Research | Articles and threat actors, with documented behaviour and related records. |

A framework name is matched only by its published name, its catalog ID, or a second name given in the catalog, such as "CAI (Cybersecurity AI)". Labels such as "ARTEX-associated activity" are shown as published and are not counted as a framework.

| Dataset | Published file |
| --- | --- |
| Infrastructure observations | `feed.json` |
| Incident indicators | `iocs.json` |
| Artifacts and detection rules | JSON catalogs |
| Source history | infrastructure summary |
| Framework catalog, research and threat actors | YAML catalogs in the repository |
| Full rule text | `detection-library/<number>.json`, only when you open a rule |

Each dataset is synchronized on its own, once a day or with **Synchronize**. When one fails, its last good copy stays and the others continue. The status button lists every dataset with its last success and last attempt.

- A country is the registration country of the network, from IPtoASN. It does not show where an operator is.
- One address can match several frameworks, so shares do not add up to 100%.
- The trend starts with the first saved day. The histories that single sources publish are shown separately and are not added together.

## Synchronization and provenance

The daily structured JSON feed is authoritative for aggregated framework infrastructure because it retains ASN, ASN name, country, all frameworks, source identifiers, service observations, publication time, and source catalog URLs. The raw `ioc.txt` list is intentionally not used as the primary store because it discards those fields. The curated IOC, article, and threat-actor YAML catalogs are merged by stable IDs and retain campaign context, analyst notes, first-seen dates, actors, tools, original research, and supporting publications.

The source refreshes every 24 hours and can be refreshed manually from **Data Feeds**. A refresh is accepted only after schema and minimum-size validation. Replacement is atomic, and a download, parse, schema, or suspicious record-count failure leaves the last known good records available. The page shows upstream publication time, local synchronization state, record count, latest additions/updates/removals, and statistics by type, country, framework, and source. Full-fidelity CSV and JSON exports are available.

An update without changes stores no new snapshot. Daily totals are kept in `offensive_ai_history` and outlive the snapshots. Each accepted update stores a compressed full snapshot plus indicator-level added, updated, and removed changes. The most recent 90 snapshots are retained. Feed publication time, local synchronization time, and curated first-seen dates remain separate.

## Searching and pivots

Enable **Offensive AI Intelligence** in the IOC Search source picker. It supports exact IPv4/IPv6, domain, curated URL, URL-host, ASN, CIDR membership, and framework/campaign/actor/source keyword searches. A hit renders the complete merged record, not a Boolean verdict. Frameworks, ASNs, actors, and indicators use the normal MANTIS pivots.

Infra Search candidates are locally bulk-correlated after provider discovery. Results identify previously published candidates and can be filtered by framework, source, country, or evidence class.

C2 & Tool Exposure uses the existing framework registry and normalized aliases. Supported profiles show unique published IP counts, source/country/ASN coverage, latest additions/removals, and freshness. Independently collected exposure observations remain separate from imported intelligence and are labeled when a record was already published.

## Cases and MANTIS AI

Case analysts can preview matches for every case IOC, save only matching full records, or enrich one IOC. Saving also offers evidence-backed framework/campaign tags and research references. Every saved record retains its feed version and observation timestamp, so rechecking after later snapshots does not rewrite the historical evidence. The external feed is never bulk-imported into the IOC Registry.

MANTIS AI routes targeted local queries to this provider and normalizes framework, ASN, source, campaign, actor, and research relationships. Evidence objects preserve source URLs and dates. Duplicate upstream reports carried by this aggregate must not be treated as independent corroboration.

## Interpretation

The provider separates `Curated Incident IOC`, `Framework Infrastructure Observation`, and `Aggregated Feed Association`. MANTIS does not label a host malicious merely because it appears in the feed, does not infer compromise or actor attribution from a framework match, and does not present historical data as a verified live exposure. Shared ASN or infrastructure is contextual evidence only.

## API

| Endpoint | Purpose |
| --- | --- |
| `GET /api/feeds/offensive-ai-intel/overview` | Freshness, deltas, status, statistics |
| `POST /api/feeds/offensive-ai-intel/refresh` | Manual synchronization |
| `POST /api/feeds/offensive-ai-intel/lookup` | Targeted local lookup |
| `POST /api/feeds/offensive-ai-intel/bulk-match` | Local case/candidate correlation |
| `GET /api/feeds/offensive-ai-intel/snapshots` | Snapshot history |
| `GET /api/feeds/offensive-ai-intel/changes` | Added/updated/removed records |
| `GET /api/feeds/offensive-ai-intel/export?format=csv|json` | Full-record export |

The AI tool registry also exposes `mantis.v1.offensive_ai_intel_lookup` for bounded, cited retrieval.
