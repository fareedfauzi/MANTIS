# Getting Started

This guide covers installing MANTIS, choosing a deployment mode, signing in, and adding API keys.

## 1. Requirements

- Python 3.10 or newer (3.11+ recommended).
- A modern browser.
- Optional, feature-specific:
  - `ssdeep` needs libfuzzy headers and is **not** installed by default.
  - IDA Pro (`idat64`) or Ghidra (`analyzeHeadless`) for the Binary Lab and richer Similarity features.
  - Telegram API credentials for Telegram monitoring.
  - Provider API keys for the sources you want (see [API keys](#5-add-api-keys)).

## 2. Install and launch

### Windows (workstation)

```cmd
run.bat
```

The first run asks for a **Deployment Mode** and saves it to `.env`. The default address is `http://127.0.0.1:9999`.

```cmd
set MANTIS_PORT=8000
run.bat --server          # Team Server mode
run.bat --workstation     # Workstation mode
run.bat --reconfigure     # Ask for the deployment mode again
```

### Windows Server (team)

```cmd
start_windows_server.bat  :: binds 0.0.0.0, shows the network IP, opens login
test_server_auth.bat      :: runs the auth and multi-user checks
```

### Linux

```bash
chmod +x start_linux.sh
./start_linux.sh                 # first run prompts for the mode
./start_linux.sh --server        # Team Server mode
./start_linux.sh --workstation
```

The script creates `backend/venv`, installs dependencies, and starts the backend in the foreground.

### Manual (development)

```bash
pip install -r requirements.txt
python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 9999
```

### Launch flags and variables

| Setting | Effect |
| --- | --- |
| `--server` / `-s` | Force Team Server mode. |
| `--workstation` / `-w` | Force Workstation mode. |
| `--reconfigure` / `--setup` | Ask for the deployment mode again. |
| `MANTIS_MODE=workstation\|server` | Deployment mode, read from `.env` or the shell. |
| `MANTIS_PORT` | Port (default `9999`). |
| `MANTIS_SKIP_DEPS=1` | Skip dependency checks at launch. |
| `MANTIS_FORCE_DEPS=1` | Run `pip install -r requirements.txt` again. |
| `MANTIS_RELOAD=1` | Uvicorn reload, for development. |
| `MANTIS_YARA_STARTUP_BUILD=1` | Build YARA repositories during startup. |

## 3. Choose a deployment mode

| | Workstation (default) | Team Server |
| --- | --- | --- |
| Use for | One analyst's laptop or desktop | A shared internal server (Linux or Windows) |
| Bind address | `127.0.0.1` | `0.0.0.0` |
| Sign-in | Bypassed; a local analyst profile is used | Required; admin and analyst roles |
| File pickers | Native Windows dialogs | Disabled; use drop zones |
| RE tools | Enter the path, or browse | Auto-detected from `backend/data/tools/` or `PATH` |
| Samples and stealer logs | Browse locally or drag and drop | `backend/data/staging/` drop zones |

You can switch modes later in **Settings -> Deployment Mode** without restarting the server, and check tool discovery and staging counts there.

## 4. First sign-in (Team Server)

Team Server mode requires an admin account.

1. Start the server. The console prints an administrator password on first start.
2. Open the URL shown in the console and sign in as `admin`.
3. Open **Settings -> Team Management** and click **Change My Password**. The new password is written to `.env` so restarts keep it.

To set the password yourself before the first start, set `MANTIS_ADMIN_PASSWORD` (minimum 8 characters; use 12 or more for a shared server). Setting it does not change an admin that already exists in the database.

From the server shell, you can reset the admin password:

```bash
python backend/auth_service.py --reset-admin [new_password]
```

> **Note:** the server generates a new admin password on every start unless `MANTIS_ADMIN_PASSWORD` is set. Restarting invalidates existing sessions, so set the variable in `.env` for any server that restarts.

### Roles

- **Admin**: all analyst features, user provisioning, deployment configuration.
- **Analyst**: all investigation workbenches and a personal key vault.

### Personal key vault

Each analyst stores their own provider keys in **Settings -> API Keys**. Keys are encrypted at rest with AES-256-GCM using the server secret `MANTIS_SECRET_KEY`. One analyst cannot read another's keys or spend another's quota.

## 5. Add API keys

Open **Settings -> API Keys** and paste the keys for the providers you use. Every page shows the same state of a key:

| State | Meaning |
| --- | --- |
| Configured, or only in this browser | This browser has the key. On a Team Server, enter it again if your account does not have it yet |
| Saved in account | The server keeps the key for your account. IOC Search, Infra Search, OpenDir Hunt and the Sample Downloader use it |
| Server key | You have no key of your own, and the administrator lets you use the key of the server |
| Saved key unreadable | The server cannot decrypt the key. Enter it again |
| Setup incomplete | The key is there, but the server lacks a setting, such as the organization ID of Censys |
| Key rejected, Limited by plan | What the provider last answered, with the date. MANTIS forgets it after a restart. You can still try again |
| Not verified | No provider has answered yet with this key. An available key does not prove that your plan covers a request |

A lookup uses the key of the browser first, then the key of your account, then a shared key of the server. These features use only a key that is in your browser: C2 & Tool Exposure (except Validin), sandbox submissions of the AI Binary Lab, Kaspersky actor profiles and reports, Leak-Lookup, and X Monitoring. They say so when your key is only in the account.

On a Team Server, the keys in a browser belong to the account that entered them. When somebody else signs in, MANTIS sets them aside and restores them only for their owner. Keys from before this rule have no owner, so enter them again.

You can also set server-side environment variables, for example:

```bash
export SHODAN_API_KEY=...
export RANSOMWARE_LIVE_API_KEY=...
export GREYNOISE_API_KEY=...
export MANTIS_CONTACT=...        # optional contact for providers that ask for one, such as SANS ISC
```

Supported names include `GITHUB_TOKEN`, `CENSYS_PAT`, `CENSYS_API_KEY`, `DRIFTNET_API_TOKEN`, `SILENT_PUSH_API_KEY`, `VALIDIN_API_KEY`, `ETUGEN_API_KEY`, `NETLAS_API_KEY`, `ZOOMEYE_API_KEY`, `PULSEDIVE_API_KEY`, and `IOCINTEL_*` / `MANTIS_*` variants read by `intel_query.py`. The VirusTotal downloader accepts `IOCINTEL_VT_KEY`.

In Team Server mode, the Shodan key of the server is used only for analysts without their own key, and only with `MANTIS_SHODAN_SHARED_KEY=true`. This includes Infrastructure Hunting and OpenDir Hunt. Infrastructure Hunting uses the GreyNoise key of the server only with `MANTIS_GREYNOISE_SHARED_KEY=true`. FOFA, ZoomEye, Netlas, LeakIX, Silent Push and Validin have the same rule with `MANTIS_FOFA_SHARED_KEY`, `MANTIS_ZOOMEYE_SHARED_KEY`, `MANTIS_NETLAS_SHARED_KEY`, `MANTIS_LEAKIX_SHARED_KEY`, `MANTIS_SILENTPUSH_SHARED_KEY` and `MANTIS_VALIDIN_SHARED_KEY`. Check the terms of the provider first.

Keyless sources (crt.sh, RIPEstat, OpenPhish, the local CTI and PoC databases, and others) work without any key.

## 6. Configure MANTIS AI

Open **Settings -> AI** (or the MANTIS AI panel) and choose a provider, model, timeout and max output. Click **Test** to check connectivity before a long run.

Reasoning models spend output tokens on hidden reasoning. If you see "The AI provider used its whole output budget before writing any answer", raise **Max Output To**. The Intel Reports and Binary Lab paths now use a higher floor (8192 tokens) by default.

## 7. Configure GitHub sources

Under **Settings -> GitHub**, list the repositories the GitHub Threat Intel Repo search should query. These are used by the source GitHub Threat Intel Repos. It searches at most ten repositories. If a search fails, click **Check Repositories** in the result to find entries that were moved or are not available.

## 8. Data locations

Runtime data lives under `backend/data/`. Keep it out of version control. See [Data and Storage](data-and-storage.md).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Port already in use | Set `MANTIS_PORT` to a free port and relaunch. |
| Login rejected after restart | The admin password rotated. Set `MANTIS_ADMIN_PASSWORD` or reset it from the shell. |
| Source shows "API key required" | Add the key under **Settings -> API Keys**, or set its environment variable, then restart. |
| A page shows "Loading" forever | Check the server console for a traceback and confirm the backend answers `/` with HTTP 200. |
| Module stuck on first use after a fresh install | Some engines build local indexes on first use. Wait, then refresh; check **Data Feeds** for sync status. |
