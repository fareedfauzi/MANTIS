# Monitoring

Monitoring covers three sources that MANTIS watches for you: X accounts, breach and leak feeds, and credential-stealer log reports.

## X Monitoring

Sidebar: **X Monitoring** (`x-monitor`).

Follows public X accounts and shows their posts in one timeline. Data is kept in `backend/data/x_monitor.db`.

- **Manage Accounts** adds, edits, pauses and removes accounts. Removing an account keeps its posts unless you choose **Remove account and posts**.
- **Collect Posts** fetches recent posts. It needs an X provider key in **Settings -> API Keys**.
- **Collection Status** shows the provider, the last attempt and the last successful check. A saved key does not mean that the provider accepts requests; the provider health shows that.
- **Historical posts** means that the last successful collection is older than two days. The posts then do not show what the accounts post now.
- Search the posts, choose a period and an order, select a category, or open **Filters** for more options. **Gallery** and **Feed** change the layout.
- **Extracted values** lists domains, IP addresses, hashes and CVEs from the text. An ordinary link is not an indicator. Addresses that a post reports are shown defanged and are no links.
- **Promotional** posts are offers, courses and events. **Other** posts have no recognized threat intelligence content.
- **Update Labels** appears for administrators when stored posts were labelled by older rules. MANTIS makes a backup in `backend/data/backups/` first. The posts are not changed.

### Pictures

Pictures are on servers of X. When your browser loads one, X receives your IP address. They are therefore off by default.

| You want | Do this |
| --- | --- |
| The pictures of one post | Click **Show** |
| All post and account pictures | Select **Load pictures from X**. The choice is kept in this browser |
| Pictures without a request to X | Put files that you may use in `backend/data/state/x_media/`: `post-<post ID>` or `avatar-<username>`, as `.jpg`, `.png` or `.webp`, up to 5 MB. MANTIS shows them at once and never downloads them |

### Tutorial: follow a threat-research account

1. Open **X Monitoring**, click **Manage Accounts**, and add the handle.
2. Click **Collect Posts** to pull new posts.
3. Choose **Last 7 days**, open **Filters**, and select **With hashes** or **With CVEs**.
4. Open a post, then use **Recommend Pivots** in MANTIS AI to get next steps.

## Breach Monitoring

Sidebar: **Breach Monitoring** (`breach-watcher`).

- **Live Breach Feed.** Reports of one incident are grouped, and each original report stays listed with its source. *Confirmed* means the organization or a regulator reported it, or HIBP verified the data. *Reported* comes from news coverage. *Unverified* is a claim, often by the attacker.
- **HaveIBeenPwned Catalog.** Known breaches. Select one for its description and exposed data.
- **Leak-Lookup Search.** Search by domain, email address, username or IP address (needs a Leak-Lookup key). A match shows that a database reports the identifier, not that the organization was compromised. Values stay masked until you choose **Show values**.

Search only identifiers you are authorised to check, and handle results as personal data.

<a id="credential-stealer"></a>

## Stealer Intelligence

Sidebar: **Stealer Intelligence** (`credential-stealer`). Data is stored in `backend/data/credential_stealer.db`; passwords and queued excerpts are encrypted with `credential_stealer.key`. Back up both files together.

1. **Overview.** Totals, charts, and recent activity.
2. **Exposure Explorer.** Search and filter records. Passwords are masked, and exports are masked by default. In Team Server mode only administrators can reveal or export passwords.
3. **Watchlist.** Monitored domains, email domains, and keywords. A domain also matches its subdomains.
4. **Sources.** Import files, add a local path or Telegram channel, and set the weekly schedule. External links in Telegram messages are not followed. In Team Server mode only administrators can add or scan paths on the host.
5. **Parsers.** Inspect, test, and add parsers, and resolve files no parser recognized. MANTIS AI suggestions receive only a redacted excerpt.
6. **Jobs.** Import and synchronization history. *Partial* means some files failed; *Skipped* means there was nothing to process.

Uploads are limited to 200 files and 2 GB. Set `MANTIS_CS_MAX_UPLOAD_MB` to change the size limit.

Handle these dumps as sensitive data. Keep the store on a machine you control and delete sources you no longer need.

## API reference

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
| `/api/breach-watcher/leak-lookup/search` | POST | Leak-Lookup search. |
| `/api/credential-stealer/overview`, `/jobs`, `/credentials`, `/credentials/{id}` | GET | Stealer Intelligence views. |
| `/api/credential-stealer/sources`, `/parsers`, `/watchlist` | GET, POST | Sources, parsers and watchlist. |

## Troubleshooting

| Symptom | Check |
| --- | --- |
| **X API key required** | Add the key from **Open API Settings**. |
| Breach feed empty | Click **Refresh**. Sources that could not be reached are named above the feed. |
| Leak-Lookup returns nothing | Check the Leak-Lookup key is set in **Settings -> API Keys**. |
| Stealer rows missing | Add a parser for the log format, then rescan the source. |
