# First steps

This page shows where things are and walks through a first lookup.

## The interface

![Home](../screenshots/overview/home.png)

- **Home** searches an indicator with your selected sources and lists your recent work. Opening a recent entry shows the saved result and asks no provider.
- **Quick Lookup** in the header does the same from every page.
- **The sidebar** has five groups:

| Group | Contains |
| --- | --- |
| Investigation | IOC Search, C2 & Infrastructure, Case Manager, Exposure Management |
| Threat Intelligence | Threat Intelligence, Knowledge Base, Threat Monitoring |
| Analysis & Detection | Malware Lab, Hunting & Detection, Stealer Intelligence |
| Specialized Tools | Telegram Toolkit, Discord Intelligence, Visualization Tools |
| System | API Reference, Settings |

- **MANTIS AI** opens a side panel on result pages. It works only after you connect an AI provider.
- **Background activity**, next to Quick Lookup, shows downloads of reference data.

## A first lookup

1. Open **Investigation > IOC Search**.
2. Enter an indicator, for example a domain from a phishing report. Leave the type on Auto-Detect.
3. Open **Sources**. Sources with a lock need an API key. crt.sh, RIPEstat and the local feeds work without one.
4. Choose **Search**.
5. Select a provider on the left to read its records.
6. Choose **Add to Case** to keep the indicator in a new case.

A source without records does not show that an indicator is harmless. It only does not know it.

## Next

- [IOC Search](../features/ioc-search.md) explains the results in detail.
- [Investigation workflows](../workflows/investigation.md) show how the pages work together.
