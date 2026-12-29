# Configuration

Almost everything is set in the browser under **Settings**. Environment variables are for servers and special cases.

## API keys

You do not need every provider. Start with the ones you already have. Many sources work without a key.

![Settings, API Keys](../screenshots/settings/api-keys.png)

1. Open **Settings > API Keys**.
2. Search for the provider and choose **Add Key**. **Get Key** opens the page of the provider.
3. Paste the key and save it.
4. If the provider has **Check Access** or **Verify**, use it. For the others, run a lookup.

[API providers](../integrations/api-providers.md) describes what each provider supplies.

### State of a key

| State | Meaning |
| --- | --- |
| Configured, or only in this browser | This browser has the key. On a Team Server, enter it again if your account does not have it yet |
| Saved in account | The server keeps the key encrypted for your account |
| Server key | You use a key that the administrator shares |
| Saved key unreadable | The server cannot decrypt the key. Enter it again |
| Setup incomplete | Another setting is missing, for example the Censys organization ID |
| Key rejected, Limited by plan | The last answer of the provider, with its date |
| Not verified | No provider has answered with this key yet |

MANTIS uses the key in your browser first, then the key of your account, then a shared key of the server.

## GitHub Intelligence Sources

**Settings > GitHub Intel Sources** holds the repositories that IOC Search queries, ten at most for each search. Add a repository and choose **Save Sources**. If a search fails, **Check Repositories** in the result finds entries that moved.

![GitHub Intelligence Sources](../screenshots/settings/github-sources.png)

## MANTIS AI

**Settings > MANTIS AI** connects an AI provider or a local model. It is optional. See [MANTIS AI](../features/mantis-ai.md).

## Analysis Tools

**Settings > Analysis Tools** finds, connects and verifies IDA Pro, Ghidra, ILSpyCmd and GoReSym. **Verify** runs an engine once on a few harmless bytes. See [Malware Analysis](../features/malware-analysis.md#set-up-the-engines).

![Analysis Tools with a verified engine](../screenshots/settings/analysis-tools.png)

## Telegram Auth Settings

Channel monitoring needs your own Telegram account and API ID. See [Telegram](../features/telegram-monitoring.md#connect-your-account).

## Data updates

MANTIS updates its reference data by itself, partly at the start and partly on a schedule. The indicator next to **Quick Lookup** lists the datasets and offers **Retry** after a failed download. Feeds have their own page, [Data Feeds](../features/data-feeds.md). Rule repositories are updated in [SIGMA](../features/sigma.md#manager) and the [Threat Hunting Library](../features/threat-hunting-library.md).

## Environment variables

Copy `.env.example` to `.env` and change what you need. Every setting is explained there. The most common ones:

| Variable | Effect |
| --- | --- |
| `MANTIS_MODE` | `workstation` or `server` |
| `MANTIS_PORT` | Port, default 9999. Set it in the shell |
| `MANTIS_HOST` | Address to listen on. Do not open a workstation to the network, because it has no sign-in |
| `MANTIS_ALLOWED_ORIGINS` | Other addresses under which MANTIS is opened, for example behind a reverse proxy |
| `MANTIS_SKIP_DEPS=1` | Start without checking the Python packages |
| `MANTIS_FORCE_DEPS=1` | Install the Python packages again |
| `MANTIS_ACCESS_LOG=1` | Log each request without its query |
| `MANTIS_BINARY_LAB_MAX_JOBS` | Analysis jobs at the same time, 1 to 16 |
| `MANTIS_YARA_STARTUP_BUILD=1` | Compile the YARA rules during the start |
| `MANTIS_RETENTION_DAYS` | Delete CTI articles after this number of days |

Provider keys can also be set there, for example `SHODAN_API_KEY`. Restart MANTIS after a change.

Launcher options: `--workstation`, `--server`, and `--reconfigure` to choose the mode again.
