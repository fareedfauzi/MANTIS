# Infrastructure Hunting

Candidates and hosts named in the seed lookup are also checked against the locally synchronized Offensive AI Intelligence dataset. Published framework, source, ASN, country, service, and curated-incident context is displayed separately and can be filtered. See [Offensive AI Intelligence](offensive-ai-intelligence.md).

Infrastructure Hunting starts from one seed (IP, domain, CIDR, ASN, or certificate SHA-256) and looks for other servers that show the same fingerprints. A shared fingerprint is a lead. It proves no common owner, no malicious use and no link to a threat actor.

Sidebar tabs: **Infra Search** (`infra`), **Infra History** (`infra-history`), **OpenDir Hunt** (`opendir`), **C2 Hunting Catalog** (`c2-hunting-catalog`), **C2 & Tool Exposure** (`exposure-monitor`).

## How a hunt works

```mermaid
flowchart TD
    Seed["Seed: IP, domain, CIDR, ASN, or cert SHA-256"] --> Extract["Fingerprint extraction<br/>infra_hunt_service.py"]
    Extract --> Signals["Signals: JA4, JARM, cert SHA-256, favicon MMH3, banner, title, ports, ASN"]
    Signals --> Match["Playbook match<br/>c2_hunting_catalog.py"]
    Signals --> Compose["Query composition<br/>multi-signal boolean queries"]
    Compose --> Engines["Engines: Shodan, Censys, FOFA, Netlas, URLScan, Silent Push, Driftnet, Validin, Etugen"]
    Engines --> Score["Comparison<br/>which searched values does each record show?"]
    Score --> Graph["Results: evidence, sources, limitations, export"]
```

1. **Extract.** MANTIS asks the providers for what they already know about the seed. It contacts no host itself.
2. **Match.** Fingerprints that the C2 playbook catalog also lists are shown as unverified leads.
3. **Compose.** Each engine gets at most one search. A technical value starts it, and general values such as a port only narrow it.
4. **Compare.** For each returned host, MANTIS checks whether its record shows the searched values. There is no score.

### Fingerprints

- **Technical:** certificate SHA-256 and subject, JARM, JA3S, JA4, JA4X and JA4T, favicon and page hashes, page title, banner.
- **Context:** certificate issuer, web server, port, ASN, registrar and name server. Many unrelated systems have the same values.
- Each value keeps its providers, the field, and the times that the provider stated. A missing time stays unknown.

### Reading the evidence

| Label | Meaning |
| --- | --- |
| Same technical value | The record of the host shows a technical value of the seed |
| Only general values | It shows only a value such as a port |
| Search result only | The engine returned the host, but its record does not show the value |
| Seed-associated host | A record about the seed names the host, for example a DNS record |
| Shared service | The seed or host is on a list of documented shared services, such as public DNS resolvers |
| Possibly shared | A provider names a content network. Other cloud hosts have no label, because MANTIS cannot tell |

Several providers can repeat the same source, so their number is no confirmation.

### Requests

**Investigate** asks the sources about the seed. The button **Search related hosts** then states how many requests it can send: one search to each selected engine. It uses the complete answers of a lookup from the last 10 minutes instead of asking again. Nothing is asked about single hosts. Tabs, filters, pages and exports send no requests.

### The result page

The overview of the seed stays above five tabs:

| Tab | Content |
| --- | --- |
| **Overview** | Key findings with their sources, threat statements, services, technical evidence and open directories |
| **Infrastructure** | Network, services, web pages, certificates, CVEs, statements of providers, history, technical values and hosts that records name |
| **Relationships** | Hosts that the engines returned. "Same technical value" means that the record shows the searched value. Other hosts are marked |
| **Search Details** | One row for each selected engine: executed or not, result, records and requests. Open a row for the query. Some are for manual use and are never sent |
| **Sources** | One row for each provider, and why some did not answer. The number of requests is folded below |

**How to read statements**

- A statement belongs to its provider. MANTIS combines no scores, and a missing answer is no negative result.
- A CVE is usually derived from the product version. Nobody tested the host.
- An open directory alone shows no malicious purpose. MANTIS reads listing titles and flags of providers and your own OpenDir Hunt records. It opens no directory.

**States in Sources**

| State | What to do |
| --- | --- |
| Not configured | Add the key in **Settings -> API Keys** |
| Invalid credentials | Check the key |
| Subscription limit, Access denied | Your plan or account does not cover the request |
| Quota exhausted, Rate limited | Try again later. MANTIS does not repeat the request |
| Configuration required | An administrator completes the named setting, for example `CENSYS_ORG_ID` |
| Partial response | The note names the missing part |

Open a row for its origins, times and limitations. "Unknown whether shared" does not mean that a host is dedicated or harmless.

## Tutorial: find related hosts from a seed

1. Open **Infra Search** (`infra`) and enter the seed in the search box: an IP, domain, CIDR, ASN or certificate SHA-256. Click **Investigate**. This looks up the seed.
2. Check **Infrastructure** and **Sources**. Then open **Search settings**, whose **Expansion engines** panel lists Shodan, Censys, FOFA, ZoomEye, Netlas, Silent Push, Driftnet, Validin, and Etugen. Engines without a configured key are unavailable, so leave them off.
3. Click **Search related hosts**. MANTIS searches the selected engines and compares the returned records with the seed.
4. Review the evidence of each host in **Relationships** and open **Sources** to see which ones did not answer. Check a match with a second, independent observation.
5. Click the search button at the end of a row to use that host as the next seed. This sends new requests.

## Save, reopen and use an investigation

- **Saved automatically.** Every **Investigate** appears in **Infra History**. **Search related hosts** completes the same entry, and a repeated lookup updates it. A finished search or a lookup with a title is never replaced, so a later lookup gets its own entry. Only you can open yours, also on a Team Server.
- **Title and notes.** Click **Save Investigation** in the overview of the seed. You can change both later.
- **Open again.** **Infra History** (`infra-history`) searches seeds, titles and notes. An opened investigation shows the earlier result and asks no provider. To get current data, click **Investigate**.
- **Records that are missing.** MANTIS saves only records whose sources allow it, and shows how many are missing. On a workstation these are VirusTotal, Shodan, GreyNoise and openly licensed sources. A Team Server starts with openly licensed sources only. An administrator can add others in `MANTIS_STORAGE_TERMS_CONFIRMED`, see `.env.example`.
- **Add to Case.** Open a row in **Infrastructure** or **Relationships** and click **Add to Case**. The case keeps the value, sources, times and limitations. The record stays unverified until an analyst confirms it. Leads cannot be added.
- **Older lookups.** Infrastructure lookups of IOC Search that this browser saved have their own list below the investigations.

## Saved hunts and scheduling

Saved hunts and their runs are stored in `backend/data/infra_hunts.db`. They are available through the API: save a hunt, run it, and compare it with its earlier runs, so that new hosts are marked. Runs of older versions keep their scores with a warning, because no evidence supported them. The page has no controls for them.

- **No unattended runs.** Saved hunts run only when a person starts them. `POST /api/infra-hunts/run-due` answers with HTTP 409 until scheduling has been reviewed.
- **Team Server.** Each person uses only own hunts. Hunts of older versions have no owner and are open to administrators only.

## Keys, roles and exports

- **Keys.** The key in the browser comes first, then your saved key, then a key of the server. A Team Server shares its key only when the administrator sets the switch of the provider, for example `MANTIS_SHODAN_SHARED_KEY=true` or `MANTIS_GREYNOISE_SHARED_KEY=true`.
- **Roles.** On a Team Server, only administrators change signature packs and the C2 Hunting Catalog. All analysts can read them.
- **Export.** **Relationships** and the hosts in **Infrastructure** have their own JSON and CSV export with the current filter. A host is left out when the terms of one of its sources do not clearly allow it. The page shows how many were left out. By default that is almost every host: only an administrator can open Shodan, GreyNoise and a few others with `MANTIS_EXPORT_TERMS_CONFIRMED`, and never FOFA, ZoomEye, Netlas, Censys, Silent Push, Driftnet, Validin or Etugen.
- **Original answers** of the providers are not part of results, history or exports.

## Signature packs

Custom signature packs hold your own fingerprint rules. Administrators create and edit them through `/api/infra-hunts/signatures`.

## C2 Playbook Catalog

**C2 Hunting Catalog** is a searchable list of curated hunting queries compiled from public research (including Awesome-Malicious-Infra-Hunting-Queries and 0x4bdo C2-Hunting).

- **Families:** Cobalt Strike, Sliver, Havoc, Metasploit, Mythic, PoshC2, Brute Ratel, ShadowPad, AsyncRAT, Redline Stealer, Deimos C2, Pikabot, and phishing panels.
- **Engines:** Shodan, Censys, FOFA (Base64-encoded payloads), Netlas, URLScan.io, Etugen WHOIS and DNS.
- **Filters:** family, category (C2, Phishing, Proxy, Admin Panel), engine, and text search.
- Each query has a link that opens the engine's search with the query pre-filled.

The page has two tabs. **Frameworks** lists the curated framework profiles. Search takes a whole name or alias. A dossier shows the review status, unknown facts, provenance, each reference with its own citation check, and the counts of the bundled records. Labels without a profile are listed in groups. All profiles are pending review. **Reference Queries** holds the queries described above; its list is not filtered by the framework you opened.

## C2 & Tool Exposure

**C2 & Tool Exposure** (`exposure-monitor`) tracks saved exposure queries per tool. An administrator can add, edit or delete queries under a tool. Click **refresh** to rerun them. Hosts are marked as new only when this check and the one before it were complete. A tool is checked once at a time, and a check stops after 100 requests (`MANTIS_EXPOSURE_MAX_REQUESTS`). It reads one Shodan page for each query unless you choose more, and MANTIS asks first. A check uses the keys of your browser, and for Validin also the key of your account. The badge of each provider says if a key is missing, is not in this browser, or was refused. The Telegram toolkit also reads exposure data (see [Telegram Toolkit](telegram-toolkit.md)).

## OpenDir Hunt

**OpenDir Hunt** shows open web directories that threat intelligence or a provider connects with attacks. Records are in `backend/data/opendir_hunt.db`.

| Tab | Content |
| --- | --- |
| **Directories** | Threat-related directories. Unverified associations and the review area are collapsed below |
| **Artifacts** | Listed files with type, size, dates and source |
| **Hunt History** | Earlier and running hunts. Opening one asks no provider |
| **Bookmarks** | Your marked directories with notes |
| **Evidence Collection** | Files from folders that you approved, uploads and samples, with hashes and origin |

**Start a hunt**

1. Click **New Hunt** and select the kind:

   | Kind | What it does |
   | --- | --- |
   | Name on a listing page | Searches for a file or folder name in FOFA, ZoomEye, Shodan or Censys |
   | Listing patterns | Searches with built-in patterns or your own text in the syntax of the provider |
   | Direct check | Reads the listing of one address. You must confirm it, because the server sees the address of MANTIS |

2. Select the providers. The dialog shows the highest number of requests, and why a provider cannot be used.
3. Click **Start Hunt**.

**State of the API keys**

| Text in New Hunt | What to do |
| --- | --- |
| No API key | Add it in **Settings -> API Keys** |
| The key is only in this browser | Team Server only: enter it again in the settings, so that it is saved for your account |
| The saved key cannot be read | Enter it again |
| The server has no Censys organization ID | The administrator sets `CENSYS_ORG_ID` |
| Key not verified | MANTIS has not seen an answer of the provider for this key yet |
| The provider did not accept this key | Check the key with the provider. You can still try again |
| The plan of this key did not allow the search | Check your subscription |

On a workstation, keys that are only in this browser are sent with each hunt and are not saved with it.

**Which directories are shown**

| Group | Rule |
| --- | --- |
| Threat-related | A curated incident, an indicator of a CTI article, a current C2 or malware tool result, or a malicious label of Shodan or Censys |
| Unverified associations | An equal name, a dual-use tool, an older result, or your mark **Relevant** |
| Review area | No connection to a threat, software mirrors, and false positives |

File names, types and exposed private files alone never make a directory threat-related. MANTIS does not verify the reports of sources.

**Work with a directory**

- **Brief**: what was observed, what sources report, what follows from it and what is open.
- **Artifacts**: "unknown" means that no listing was read. It does not mean that the directory is empty.
- **Intelligence**: references with a link to the local record. An equal name identifies neither malware nor an actor.
- **Timeline**: earlier checks. **Compare** shows added, removed, changed and unknown entries of two checks.
- **Review**, **Bookmark** and **Add to Case** are at the top.

**Limits**

- Searches contact no reported host. MANTIS never opens or downloads a listed file, and nothing runs on a timer.
- Sensitive files such as keys and backups are shown as metadata, without an address.
- Records of providers without confirmed terms stay in memory for one hour. See `MANTIS_STORAGE_TERMS_CONFIRMED`.
- On a Team Server, each analyst sees only their own hunts, directories and notes. Direct checks are for administrators.

### Evidence Collection

Collects files that you already hold. MANTIS does not download files from open directories.

1. Open **OpenDir Hunt > Evidence Collection**. Click **Approve Folder** to allow a local folder or a mounted share. On a Team Server an administrator does this. Uploads need no approval of a folder.
2. Click **New Collection** and select the source and the mode:

   | Mode | What it does |
   | --- | --- |
   | Selected files | Copies the files that you mark |
   | Entire folder | Copies a folder with its subfolders |
   | Metadata only | Lists names, sizes and dates, without content |
   | Automatic collection | Looks through the approved folder once and copies new or changed files. It does not watch the folder |

3. Check the limits, select a case if you want, confirm the scope and start.
4. You can pause, resume or cancel. After an upload was interrupted, select the same files again.

**Work with the files**: every file starts as "unknown". Mark it as evidence or confirmed malware. The menu of a file has static facts, an encrypted ZIP (password `infected`), the Malware Repository, Binary Lab and a hash lookup. The last two only fill in a field, and you start the work there.

- **Save Listing as Evidence** in a directory keeps the names that MANTIS already stored. The server is not contacted.
- **Restricted** folders keep names, hashes and files inside Evidence Collection. A case gets only the ID, state, owner and handling note.
- A collection that a case uses cannot be deleted. Remove it from the case first.
- Each analyst sees only own collections.

| Message | What to do |
| --- | --- |
| A whole drive or home folder is too wide | Approve a smaller folder that holds only evidence |
| Links are not followed | Copy the real file into the folder |
| The size limit of the collection is reached | Raise the limit, or start a second collection |
| The stored file is missing | Antivirus software may have removed it. Exclude `backend/data/evidence/`, or restore the file and collect it again |

## API reference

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

## Troubleshooting

| Symptom | Check |
| --- | --- |
| No related hosts | Open **Sources**. The seed may have no technical value to search for, or no engine has a key. |
| An engine is greyed out | Its key is missing. See **Settings -> API Keys**. |
| Many hosts are unrelated | Use more signals per query in **Search settings**. Look up single hosts in IOC Search, which also asks GreyNoise. |
| **Search related hosts** is missing | Click **Investigate** first and wait for the lookup. |
| "Not available for cases" | A source of the record does not clearly allow it. See [Save, reopen and use an investigation](#save-reopen-and-use-an-investigation). |
| "The settings changed" | The result still belongs to the old settings. Start the lookup again to use the new ones. |
