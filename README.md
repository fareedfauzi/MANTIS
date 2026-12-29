# MANTIS — An Open-Source Threat Intelligence and Investigation Workbench

MANTIS brings the daily work of a threat intelligence or malware analyst into one browser interface. You look up indicators, follow infrastructure, read and structure threat reports, analyze samples, write detections and keep the evidence in cases. It runs on your own computer or on a server of your team, and your data stays there.

The name stands for Multi-source Analysis and Threat Intelligence Search.

[Website](https://fareedfauzi.github.io/MANTIS/) · [Documentation](docs/README.md) · [Installation](docs/getting-started/installation.md) · [Releases](https://github.com/fareedfauzi/MANTIS/releases)

![MANTIS IOC Search with results of several providers](docs/screenshots/investigation/ioc-search-results.png)

*The screenshots show invented data, except for public datasets such as MISP Galaxy and SigmaHQ.*

## Features

### Indicator and infrastructure investigation

Look up IP addresses, domains, URLs, hashes and keywords across local feeds and external providers. Every source keeps its own result, so you can see who reported what and when. Infra Search finds servers that share certificates, favicons or other fingerprints with a known one. OpenDir Hunt and C2 & Tool Exposure cover open directories and exposed attack tools.

![Infra Search with related hosts](docs/screenshots/investigation/infra-search-relationships.jpg)

[IOC Search](docs/features/ioc-search.md) · [Infra Search](docs/features/infra-search.md) · [OpenDir Hunt](docs/features/opendir-hunt.md) · [C2 & Tool Exposure](docs/features/c2-and-tool-exposure.md) · [Data Feeds](docs/features/data-feeds.md)

### Threat intelligence research

A daily overview, a library of threat reports, ransomware claims, exploited vulnerabilities, malicious packages, and profiles of actors and malware. Facts from an article can be recorded with the sentence they come from, after you approve them.

![Country Threat Landscape](docs/screenshots/threat-intelligence/country-threat-landscape.png)

[Today's Intelligence](docs/features/todays-intelligence.md) · [CTI Articles](docs/features/cti-articles.md) · [Ransomware](docs/features/ransomware-intelligence.md) · [Countries and industries](docs/features/country-threat-landscape.md) · [Vulnerabilities](docs/features/vulnerability-intelligence.md) · [Malicious Packages](docs/features/malicious-packages.md) · [AOF Intelligence](docs/features/aof-intelligence.md) · [Knowledge Base](docs/features/knowledge-base.md)

### Malware analysis and similarity

Analyze Windows, Linux, macOS, Go and .NET files without running them. MANTIS works with IDA Pro, Ghidra, ILSpyCmd and GoReSym if you have them, and shows static facts without them. Compare samples with your own malware families and see exactly which functions and strings match.

![A finished malware analysis](docs/screenshots/malware-analysis/job-overview.png)

[Malware Analysis](docs/features/malware-analysis.md) · [Reverse Engineering Utilities](docs/features/reverse-engineering.md) · [Similarity](docs/features/malware-similarity.md) · [Repository](docs/features/malware-repository.md) · [Sample Downloader](docs/features/sample-downloader.md)

### Hunting and detection

Search Sigma, YARA and hunting queries from public repositories, check ATT&CK coverage, convert rules for your SIEM, and test your own YARA rules on files.

![SIGMA rules](docs/screenshots/hunting-and-detection/sigma-rules.jpg)

[SIGMA](docs/features/sigma.md) · [YARA](docs/features/yara.md) · [Threat Hunting Library](docs/features/threat-hunting-library.md) · [Stealer Intelligence](docs/features/stealer-intelligence.md)

### Cases and reports

A case collects indicators, samples, techniques, evidence and diagrams, and turns them into an editable report. The IOC Registry shows where an indicator appeared before.

![Choosing the sections of a case report](docs/screenshots/investigation/case-report.png)

[Case Manager](docs/features/case-manager.md)

### Asset and exposure management

Compare your inventory and your own scan results with vulnerabilities, leaks and threat reports. Each match says why it matters, and a finding stays open until somebody verified the fix. MANTIS itself does not scan.

![Exposure Management](docs/screenshots/exposure-management/dashboard.png)

[Exposure Management](docs/features/exposure-management.md)

### Monitoring

Follow Telegram channels, X accounts and public breach reports, and see which messages mention your keywords.

[Telegram](docs/features/telegram-monitoring.md) · [X](docs/features/x-monitoring.md) · [Breaches](docs/features/breach-monitoring.md)

### Visualization

Draw diagrams, flow charts, mind maps, maps and charts for reports, and preview Mermaid and Markdown.

![Diagram editor](docs/screenshots/visualization/diagram.jpg)

[Visualization Tools](docs/features/visualization-tools.md)

### Optional AI

[MANTIS AI](docs/features/mantis-ai.md) summarizes results and drafts texts with a provider that you choose, or with a local model. [Agentic AI](docs/features/agentic-ai.md) hands selected evidence to a Hermes Agent and is **experimental**. MANTIS works completely without both.

## Quick start

You need Windows or Linux, Python 3.10 or newer, and Git.

**Windows**

```cmd
git clone https://github.com/fareedfauzi/MANTIS.git
cd MANTIS
python -m venv .venv
.venv\Scripts\activate
run.bat
```

**Linux**

```bash
git clone https://github.com/fareedfauzi/MANTIS.git
cd MANTIS
chmod +x start_linux.sh
./start_linux.sh
```

Open <http://127.0.0.1:9999>.

API keys, disassemblers, AI providers and Hermes are all optional. The [installation guide](docs/getting-started/installation.md) covers updates and backups.

## Deployment modes

| | Workstation | Team Server |
| --- | --- | --- |
| For | One analyst on one computer | A small team on an internal server |
| Access | Only this computer, no sign-in | Network, with accounts and roles |
| API keys | In your browser | Encrypted for each account |
| Guide | [Workstation](docs/deployment/workstation.md) | [Team Server](docs/deployment/team-server.md) |

macOS is not verified, and Docker is not supported.

## Integrations

MANTIS uses public sources without a key, among them crt.sh, RIPEstat, SANS ISC, MISP Galaxy, OSV, CISA KEV, RansomLook and reputation feeds. With your own keys you can add, for example:

- **Reputation and malware:** VirusTotal, abuse.ch, AlienVault OTX, AbuseIPDB, GreyNoise, Hybrid Analysis, Triage
- **Infrastructure:** Shodan, Censys, FOFA, ZoomEye, Netlas, Silent Push, Validin, URLScan.io, SecurityTrails
- **Commercial intelligence:** Google Threat Intelligence, CrowdStrike, Recorded Future, Kaspersky TIP
- **Exposure:** GitGuardian, Intruder, Snusbase, LeakRadar, GrayhatWarfare
- **Your own servers:** MISP, MWDB

You bring your own accounts and subscriptions, and the terms of each provider apply. The [provider guide](docs/integrations/api-providers.md) lists what each one supplies. Several integrations were tested only with invented answers, see [Known limitations](docs/troubleshooting/known-limitations.md).

## Documentation

- [Getting started](docs/getting-started/first-steps.md)
- [Installation](docs/getting-started/installation.md) and [Configuration](docs/getting-started/configuration.md)
- [Feature guides](docs/README.md#feature-guides)
- Workflows: [investigation](docs/workflows/investigation.md), [malware and detection](docs/workflows/malware-and-detection.md)
- [API providers](docs/integrations/api-providers.md) and [Enterprise Intelligence](docs/integrations/enterprise-intelligence.md)
- [Malware Analysis](docs/features/malware-analysis.md)
- [MANTIS AI](docs/features/mantis-ai.md) and [Agentic AI](docs/features/agentic-ai.md)
- [Team Server](docs/deployment/team-server.md)
- [Security and privacy](docs/deployment/security-and-privacy.md)
- [Troubleshooting](docs/troubleshooting/README.md)
- [Upgrading](UPGRADE.md) and [Changelog](CHANGELOG.md)

## Responsible use

MANTIS is made for defensive research. Use it only with data, accounts and systems that you may investigate. Its data folder can contain malware samples and personal data, so protect `backend/data/`.

## Project

- **Author:** Fareed Fauzi
- **License:** [MIT](LICENSE)
- **Bugs and ideas:** [Issues](https://github.com/fareedfauzi/MANTIS/issues). Remove keys, names and confidential indicators first.
- **Contributing:** open an issue before a larger change, so that we can agree on it. Then send a pull request against `main`. Do not include real samples, keys or personal data.
- **Status:** version 0.3.0 is being prepared and is not released yet. The [changelog](CHANGELOG.md) lists the changes.

### Data and licenses of others

- Malpedia YARA Signator rules by Felix Bilstein, [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), [source](https://github.com/malpedia/signator-rules)
- YARAify rules keep their authors and licenses, see [YARAify](https://yaraify.abuse.ch/faq/)
- NetAPI and NetAPI Nightwatch, CC BY 4.0
- Breach catalog of [Have I Been Pwned](https://haveibeenpwned.com), CC BY 4.0
- RansomLook, CC BY 4.0
- Exposed AI Agents by ONYPHE and offensive.agency

Names and logos of providers belong to their owners. Their mention does not mean that they support or recommend MANTIS.
