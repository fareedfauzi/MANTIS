# Known limitations

State of version 0.3.0, which is not released yet.

## Platforms

- Tested on Windows 11 and on Linux under WSL 1. A native Linux installation has not been tested completely.
- macOS is not verified. Docker is not supported.
- Upgrades were tested from `v0.1.1` (Team Server) and `v0.2.0` (both modes), not from `v0.1.0`.

## Security

- A workstation has no sign-in. MANTIS does not stop you from opening it to the network with `MANTIS_HOST`, so leave that setting empty.
- `run.bat` installs missing Python packages during the start, into the Python that it finds first. Use a virtual environment.
- Static Triage reads files inside the MANTIS process. Use an isolated computer for hostile samples.
- A Team Server needs a reverse proxy for HTTPS.

## Providers

- External and enterprise providers were tested with invented answers, not with real accounts. Fields or access rules can differ from what MANTIS expects. Please [report](https://github.com/fareedfauzi/MANTIS/issues) differences.
- HackCheck shows only whether a domain is listed.
- PublicWWW, LeakCheck, OSINTLeak, IntelID and bcadastro are not available.
- Kaspersky TIP covers lookups, actors and reports. Its data feeds and other products are only partly used, see [Kaspersky TIP](../kaspersky-tip.md#capability-matrix).
- Terms of the providers limit what MANTIS can save, export or send to AI. Counters show how much was left out.

## AI

- Agentic AI is experimental. It was tested with invented evidence and a made-up model, not with a real one.
- AI answers can be wrong. MANTIS checks where a statement comes from, not whether it is true.

## Analysis

- Analysis is static. MANTIS has no sandbox or debugger of its own.
- .NET files need ILSpyCmd. Native code needs IDA Pro or Ghidra for functions and decompiled code. [Static Triage](../features/malware-analysis.md#static-triage) works without them.
- Similarity cannot separate family code from shared libraries while you have only a few families.

## Data

- Saved infrastructure hunts do not run on a timer.
- IOC lookup history is kept in the browser, 50 entries for each type, and is not shared between computers.
- Victims in Ransomware Intelligence are claims of the attackers.
