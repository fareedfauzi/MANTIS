# Security and privacy

What MANTIS stores, what leaves your computer, and what you should protect.

## What stays local

Investigations, samples, rules and settings are stored in `backend/data/` on the computer that runs MANTIS. MANTIS has no cloud account and sends no usage statistics.

## What leaves your computer

| Action | Goes to |
| --- | --- |
| IOC Search and Infra Search | The indicator goes to every external source you selected |
| Sample Downloader | The hash goes to the selected repository |
| Malware Analysis | Nothing by default. Sandboxes, AI and external lookups are separate options, and **What will run** lists them before the start |
| MANTIS AI | The selected text goes to your AI provider. A local model keeps it on your network |
| Agentic AI | The evidence that you approve goes to the model provider configured in Hermes |
| OpenDir Hunt, direct check | The server that you check sees the address of MANTIS |
| X Monitoring, pictures | X sees your address, only after you allow pictures |
| Telegram Toolkit | Telegram and the bot that you query |
| Updates of feeds and rules | Public servers see a normal download |

Providers can log what you search. Do not send indicators that would reveal an ongoing investigation, or select only local sources.

## Data rules

- Records of commercial providers are not sent to MANTIS AI or Hermes. They are left out of exports unless the terms clearly allow it.
- Records marked TLP:RED and rules with limited sharing stay out of AI requests.
- Article texts are sent to an AI provider only for the sites that are listed in `MANTIS_AI_ARTICLE_DOMAINS`. Without it, the AI gets only titles and extracted facts. See [Provider reference](../ioc-providers.md#what-the-ai-may-read).

## What to protect

- **Passwords and keys.** Accounts are stored with password hashes. API keys on a Team Server are encrypted with a key on the same server, so somebody with full access to the server can read them.
- **Stealer logs.** Passwords are encrypted in the database and masked on the page. The key file is next to the database.
- **Samples** are stored as they are, not encrypted. MANTIS reads them and never runs them. Handle live malware in an isolated environment.
- **Backups** contain the same data.

Recommendations:

1. Keep a workstation on `127.0.0.1`.
2. Put HTTPS and network rules in front of a Team Server.
3. Encrypt the disk that holds `backend/data/`.
4. Use an own Python environment, and update the packages together with MANTIS.
5. Keep the sharing switches for provider keys off unless the contract allows sharing.
6. Load only data that you may handle. Leak and stealer data is personal data in most countries.

## Report a security problem

Do not post details of a vulnerability in a public issue. Use **Report a vulnerability** on the Security tab of the [repository](https://github.com/fareedfauzi/MANTIS), if it is offered, or contact the author first.

Known open points are listed in [Known limitations](../troubleshooting/known-limitations.md) and in the [deferred security debt](../security-debt.md).
