# Data and Storage

MANTIS keeps everything local: a set of SQLite databases and folders under `backend/data/`. Nothing is stored in a hosted service unless a feature calls an external API you configured.

## Where data lives

| Path | Holds |
| --- | --- |
| `backend/data/users.db` | Users, roles, password hashes and encrypted API keys. Answers of [enterprise providers](ioc-providers.md#enterprise-providers) are kept in memory for 10 minutes. A case can keep a reference and, after a confirmation, a short assessment. |
| `backend/data/cti_articles.db` | CTI articles and sources. |
| `backend/data/pocindex/` | Vulnerability data, exploit links and the malicious package index. |
| `backend/data/infra_hunts.db` | Infra hunts. |
| `backend/data/opendir_hunt.db` | Open directory hunts, listed file names, snapshots, reviews and bookmarks, with the owner of each record. |
| `backend/data/evidence_collections.db` | Evidence Collection: approved folders, collections, file names and hashes. `MANTIS_EVIDENCE_DB` moves it. |
| `backend/data/evidence/` | The collected files, named by their SHA-256 and not encrypted. They can be malware. `MANTIS_EVIDENCE_DIR` moves the folder. Back it up together with the database. |
| `backend/data/exposure_monitor.db` | C2 & tool exposure queries and results. |
| `backend/data/telegram_intel.db` | Telegram channels, targets, bots and messages. |
| `backend/data/x_monitor.db` | X accounts and posts. |
| `backend/data/state/x_media/` | Optional pictures for X Monitoring that you put there yourself. |
| `backend/data/credential_stealer.db` | Stealer sources, parsers and credentials. |
| `backend/data/sample_similarity.db` | Similarity families, sample features and past comparisons. Uploaded samples are not kept. |
| `backend/data/malware_db.db` | Malware repository index. |
| `backend/data/ti_cases.db` | Case Manager: cases, shared indicators, evidence records, links and history. New tables are added at start, existing records are not changed. |
| `backend/data/aem.db` | Exposure Management: profiles, assets, software, findings, references to leaks, figures of external providers, daily figures and the log of changes. Holds no password. Shows weak points of an organization, so protect it and its backups. |
| `backend/data/threat_hunting.db` | Threat hunting library data. |
| `backend/data/mantis_ai.db` | MANTIS AI chat history and settings. |
| `backend/data/mantis_ai_cases.db` | AI case records. |
| `backend/data/yara-rules/` | YARA rule corpus. |
| `backend/data/c2_hunting_rules/` | C2 hunting rule files. |
| `backend/data/binary_lab/` | AI Binary Analysis Lab working files. |
| `backend/data/hermes/` | Optional Hermes Agent connection: settings, analyses with the evidence that was sent, changed skills and `home/`, the Hermes folder of MANTIS. Hermes keeps the login of your provider there, so protect the folder and its backups. `MANTIS_HERMES_HOME` moves `home/`. |
| `backend/data/reports/` | Generated reports. |
| `backend/data/cti_images/` | Cached article covers and publisher logos. Safe to clear. |
| `backend/data/state/` | Settings and lists that MANTIS writes itself, such as update intervals and removed YARA rules. `hibp_breaches.json` holds names, domains and dates of the public breach list of Have I Been Pwned (CC BY 4.0), without accounts. |
| `backend/data/ransomware_snapshots/restricted/`, `backend/data/intelligence_snapshots/vulncheck_kev/` | Records read with a commercial key, in a folder for each account and key. MANTIS removes them when the key changes, when access is refused, and after 7 or 30 days without use. |
| `backend/data/logs/` | Server log `mantis.log` with startup timings, background messages, warnings and errors. Up to 5 MiB, and three older files. Passwords, keys, tokens, cookies and the query of addresses are removed. Safe to delete while MANTIS is stopped. |
| `backend/data/backups/` | Copies of databases made before an update changes them. See [UPGRADE.md](../UPGRADE.md). |
| `backend/data/archive/` | Copies of databases of removed features. MANTIS does not open them. |
| `backend/data/temp/` | Temporary files; safe to clear when no job is running. |

Set `MANTIS_AI_DB` to move the AI database elsewhere. The Telegram path can be set with `TG_DB_PATH`.

## Data of removed features

Threat Assessment & Triage was removed. Data that it wrote is kept, but not shown or calculated again:

| Where | What | Why it stays |
| --- | --- | --- |
| Lookup History in the browser and exported JSON files | `threat_assessment`, `threat_assessment_summary`, `threat_assessment_ai_model`, `i2a` | Part of saved lookups. The provider results next to them still open |

No table or column belonged to this feature alone.

### Infra Pivot

Infra Pivot was removed. Its investigations stay in `backend/data/infra_pivoting.db`, but MANTIS no longer opens, changes or shows this file. Putting the file back from a backup does not bring the feature back.

To make a checked copy with restricted access, run this once for each installation:

```bash
python backend/data_safety.py archive-retired
```

- The copy is `backend/data/archive/infra_pivoting.db.retired-<date>.bak`, a normal SQLite file. Only your account and the administrators of the computer can open the folder. MANTIS has no page or endpoint for it, and Git ignores it.
- The original file is not changed, and it keeps its old access rights. When you have checked the copy, you can move `infra_pivoting.db` and its `-wal` and `-shm` files to a protected place.
- The investigations never stored who created them. No owner was added.
- **Open question:** the file holds original provider answers. How long they may be kept, and whether they may be shared, depends on your contract with each provider. This was not checked. Do not pass the file on before it is.

## Backups

Stop the server, then copy `backend/data/` as a whole. Copying a database while the server writes to it can produce an inconsistent copy.

```bash
cd /workspace/MANTIS
# stop the server first (Ctrl+C in its terminal, or cancel the process that runs it)
tar -czf mantis-data-$(date +%F).tgz backend/data
```

Back up `.env` too if you use one. It holds your keys.

Before an update changes the structure of a database, MANTIS copies it to `backend/data/backups/`. See [UPGRADE.md](../UPGRADE.md).

## Article retention

MANTIS keeps every collected article. To delete articles after a number of days, set `MANTIS_RETENTION_DAYS`, for example `MANTIS_RETENTION_DAYS=365`.

Structured intelligence follows its article:

- **Retention limit:** MANTIS removes the quotes. Approved records stay and are marked as "no longer stored", if the terms of the article text are confirmed. A Team Server also needs `cti_articles` in `MANTIS_STORAGE_TERMS_CONFIRMED`. All others are hidden.
- **Deleting a source:** MANTIS removes the quotes, also in cases, and hides the records. Decisions and their history stay.

## CTI database

`cti_articles.db` gets new columns and one new table for structured intelligence. Nothing is removed or rewritten.

**Before the restart**

1. Stop MANTIS.
2. Copy `backend/data/` as described in [Backups](#backups).

**At the restart**

3. MANTIS copies the database to `backend/data/backups/cti_articles.db.before-v3-<date>.bak`. If the copy fails, MANTIS stops and changes nothing.
4. MANTIS adds the columns and the table at the first use of structured intelligence. It can repeat this step without effect. Opening the Knowledge Base, Country Threat Landscape or a CVE also counts as a use.

**Check the result**

5. Open an article and then **Structured Intelligence**. The page shows **Not extracted** or the stored records.

**Go back**

6. Stop MANTIS and put the copy back, as described in [UPGRADE.md](../UPGRADE.md#go-back-to-a-backup). Move the files that end in `-wal` and `-shm` as well. You lose what was collected and decided after the copy.

An earlier version of MANTIS should also open the changed database, because the changes only add. This was not tested, so use the copy when you go back to an earlier version.

**Damaged database.** MANTIS renames the file to `cti_articles.db.malformed-<date>.bak`, creates a new one and copies every readable row, including decisions.

**Quotes in copies.** Backups and `.malformed` files still contain the quotes of deleted articles. If a removal is mandatory, delete these copies too.

## Sensitive data

- `users.db` stores password hashes, not passwords. Restrict access to the file.
- The Credential Stealer and Telegram stores hold personal or sensitive data. Restrict who can read them and delete sources you no longer need.
- API keys live in **Settings -> API Keys** and in `.env`. See [Team Server](deployment/team-server.md#api-keys-on-a-server).

## Resetting data

- To reset one feature, delete its database file while the server is stopped. MANTIS recreates an empty one on next start.
- Do not delete `users.db` unless you intend to recreate the admin account. Setting `MANTIS_ADMIN_PASSWORD` does not change an admin that already exists in the database.
