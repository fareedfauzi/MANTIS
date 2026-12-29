# Troubleshooting

Errors and startup messages are in the console and in `backend/data/logs/mantis.log`. Passwords and keys are removed from this log.

## Start and installation

| Problem | What to do |
| --- | --- |
| `python not found on PATH` | Install Python 3.10 or newer and open a new terminal |
| Packages cannot be installed | Activate your virtual environment, then run `pip install -r requirements.txt` and read the first error |
| Port already in use | Set `MANTIS_PORT` to a free port. Another MANTIS may still run |
| Page looks broken after an update | Reload with **Ctrl+F5** |
| "Unknown host name" | Add the address to `MANTIS_ALLOWED_ORIGINS`, then restart |
| The upgrade stops | Follow the message. See [UPGRADE.md](../../UPGRADE.md#the-upgrade-stops) |
| Lists are empty after a new installation | The first downloads take time. Open the indicator next to **Quick Lookup** |

## Sign-in (Team Server)

| Problem | What to do |
| --- | --- |
| Password rejected after a restart | The first password changes at each start until you choose your own. Use the newest one in the console |
| Administrator password lost | [Reset it on the server](../deployment/team-server.md#lost-administrator-password) |
| Sign-in does not last behind HTTPS | Check the [HTTPS settings](../deployment/team-server.md#https) |

## API providers

| Message | Meaning |
| --- | --- |
| API key required, source has a lock | No key is available. Add it under **Settings > API Keys** |
| API key rejected | The provider does not accept the key. Copy it again, without spaces |
| Access denied, Subscription limit | The key works, but your plan does not include this request |
| Rate limited, Quota exhausted | Wait, or leave the source out. MANTIS does not repeat the request |
| Configuration required | A second setting is missing. The message names it, for example `CENSYS_ORG_ID` |
| Saved key unreadable | Enter the key again. This happens when the server secret changed |
| No records | The source answered and does not know the indicator |

## Malware analysis

| Problem | What to do |
| --- | --- |
| Engine not found | Set its path in **Settings > Analysis Tools** |
| Engine found, but not ready | Choose **Verify** and read the reason. IDA must have an accepted license, Ghidra needs its JDK |
| A stored sample is missing | Security software may have removed it. Work on a computer that is set up for malware analysis, and agree on the handling of samples with the people who run your endpoint protection. Do not turn the protection off |
| Job waits | Two jobs run at the same time by default. See `MANTIS_BINARY_LAB_MAX_JOBS` |
| Similarity reports insufficient evidence | The file is packed or too small. Unpack it first |

## MANTIS AI

| Message | What to do |
| --- | --- |
| The provider used its whole output budget | Raise **Max Output To**, or choose a model that reasons less |
| Test Connection fails | Check key, model name and address. For a local model, check that its server runs |
| Article text is withheld from AI | The site is not confirmed for AI processing. This is intended |

Problems with Hermes are in [Agentic AI](../features/agentic-ai.md#problems).

## Monitoring

| Problem | What to do |
| --- | --- |
| Telegram feed is empty | Check the login in **Telegram Auth Settings**, add a channel, then **Refresh Feed** |
| Telegram code does not arrive | Use the international phone format and wait before you ask again |
| X posts are old | Look at the collection status. A saved key does not mean that the provider accepts requests |
| Leak-Lookup is turned off | An administrator lists your own domains in `MANTIS_LEAKLOOKUP_DOMAINS` |

## Questions

**Do I need all API keys?** No. MANTIS works without any. Each key adds one source.

**Does MANTIS run samples?** No. Analysis is static. Sandbox services run a sample only when you select them for an analysis.

**Does MANTIS scan targets?** No. It asks providers for existing data. The direct check of an open directory contacts one address, after you confirm it.

**Can I move MANTIS to another computer?** Yes. Install the same version, stop it, and copy `backend/data/` and `.env`. Browser history and keys saved only in the browser do not move with it.

## Ask for help

Open an [issue](https://github.com/fareedfauzi/MANTIS/issues) with the version from the `VERSION` file, your operating system, the steps, and the error text. Remove indicators, names, keys and paths that you do not want to publish.
