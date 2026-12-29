# MANTIS documentation

Start with [Installation](getting-started/installation.md), then pick the guide for the feature you want to use.

## Getting started

- [Installation](getting-started/installation.md): requirements, first start, updates and backups
- [Configuration](getting-started/configuration.md): API keys, settings and environment variables
- [First steps](getting-started/first-steps.md): the interface and a first lookup

## Deployment

- [Workstation](deployment/workstation.md): one analyst, one computer
- [Team Server](deployment/team-server.md): several analysts on a shared server

## Workflows

- [Investigation workflows](workflows/investigation.md): an indicator, infrastructure, a research topic, an organization and a report
- [Malware and detection workflows](workflows/malware-and-detection.md): analyzing a sample, comparing samples, writing detections, agentic analysis

## Feature guides

**Investigation**

- [IOC Search](features/ioc-search.md) and lookup history
- [Infra Search](features/infra-search.md) and Infra History
- [OpenDir Hunt](features/opendir-hunt.md) and Evidence Collection
- [C2 & Tool Exposure](features/c2-and-tool-exposure.md) and Reference Queries
- [Data Feeds](features/data-feeds.md)
- [Case Manager](features/case-manager.md), IOC Registry and reports
- [Exposure Management](features/exposure-management.md)

**Threat Intelligence**

- [Today's Intelligence](features/todays-intelligence.md)
- [Ransomware Intelligence](features/ransomware-intelligence.md)
- [CTI Articles](features/cti-articles.md) and Structured Intelligence
- [Country Threat Landscape](features/country-threat-landscape.md) and industries
- [Vulnerability Intel](features/vulnerability-intelligence.md)
- [AOF Intelligence](features/aof-intelligence.md)
- [Malicious Packages](features/malicious-packages.md)
- [Knowledge Base](features/knowledge-base.md): Threat Actors, Malware & Tools

**Threat Monitoring**

- [Telegram](features/telegram-monitoring.md)
- [X Monitoring](features/x-monitoring.md)
- [Breach Monitoring](features/breach-monitoring.md)

**Malware Lab**

- [Malware Analysis](features/malware-analysis.md)
- [Reverse Engineering Utilities](features/reverse-engineering.md)
- [Malware Repository](features/malware-repository.md)
- [Sample Downloader](features/sample-downloader.md)
- [Malware Similarity](features/malware-similarity.md)

**Hunting & Detection**

- [Threat Hunting Library](features/threat-hunting-library.md)
- [SIGMA](features/sigma.md)
- [YARA](features/yara.md)
- [Stealer Intelligence](features/stealer-intelligence.md)

**Specialized Tools**

- [Telegram Toolkit](features/telegram-toolkit.md)
- [Discord Intelligence](features/discord-intelligence.md)
- [Visualization Tools](features/visualization-tools.md)

**AI**

- [MANTIS AI](features/mantis-ai.md)
- [Agentic AI](features/agentic-ai.md) (experimental)

## Integrations

- [API providers](integrations/api-providers.md): what each provider supplies and how to set it up
- [Enterprise Intelligence](integrations/enterprise-intelligence.md): Google Threat Intelligence, CrowdStrike, Recorded Future
- [Provider reference](ioc-providers.md): fields, limits, feeds and data rules in detail
- [Kaspersky TIP](kaspersky-tip.md)

## Help

- [Troubleshooting](troubleshooting/README.md)
- [Known limitations](troubleshooting/known-limitations.md)
- [Security and privacy](deployment/security-and-privacy.md)
- [Data and storage](data-and-storage.md)
- [Upgrading](../UPGRADE.md)

## Development

- [API reference](api-reference.md) and [endpoints by feature](development/api-by-feature.md)
- [Hermes bridge](hermes_bridge/README.md): MCP server and tools for external agents
- [Deferred security debt](security-debt.md)

The screenshots in these guides show invented data, except for public datasets such as MISP Galaxy, SigmaHQ and OSV.
