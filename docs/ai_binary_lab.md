# AI Binary Analysis Lab

The **AI Binary Analysis Lab** is an integrated reverse-engineering and automated malware analysis workbench inside MANTIS. It bridges low-level static reverse engineering with modern AI reasoning, allowing analysts to triage native binaries, managed assemblies, and disassembler databases into decompiled source workspaces, semantic function catalogs, and comprehensive threat intelligence reports.

---

## Architecture Overview

```mermaid
flowchart TD
    classDef input fill:#172033,stroke:#5b8cff,color:#ffffff
    classDef engine fill:#332612,stroke:#f2b84b,color:#fff3d1
    classDef ai fill:#311547,stroke:#b76cff,color:#ffffff
    classDef out fill:#12332c,stroke:#2bd4a3,color:#dfffee

    Input["Target Sample(s)<br/>PE, ELF, Mach-O, IDB/I64, Ghidra Project, .NET"]:::input --> Dispatch["Backend Dispatcher<br/>backend/binary_lab.py"]:::engine

    Dispatch -->|Native PE / ELF / Mach-O| Disassembler["Disassembler Engine<br/>IDA Pro (Headless) or Ghidra (Headless)"]:::engine
    Dispatch -->|Go Binaries| GoReSym["Go Symbol Recovery<br/>GoReSym integration"]:::engine
    Dispatch -->|Managed .NET| ILSpy["ILSpy Decompiler<br/>ilspycmd C# reconstruction"]:::engine

    Disassembler --> Extracted["Normalized Telemetry<br/>Disassembly, decompiled pseudo-C, CFGs, xrefs, strings, imports"]:::engine
    GoReSym --> Extracted
    ILSpy --> Extracted

    Extracted --> AIRenamer["Semantic Analysis<br/>Function & variable renaming, behavioral classification"]:::ai
    AIRenamer --> Autonomous["Autonomous Investigation<br/>Multi-pass hypothesis testing, call-chain tracing"]:::ai

    Autonomous --> Reports["Deliverables<br/>HTML / Markdown / PDF report, AI Workspace ZIP"]:::out
    Reports --> CaseBridge["Case Manager<br/>Add to Case with selected IOCs"]:::out
```

---

## Supported File Formats & Tooling

| Binary Type | Supported Extensions / Formats | Primary Engine | Capabilities |
| --- | --- | --- | --- |
| **Windows Native** | `EXE`, `DLL`, `SYS`, `SCR`, `CPL` | IDA Pro / Ghidra | PE headers, imports, exports, resources, code disassembly, pseudo-C decompilation, CFGs. |
| **Linux Native** | `ELF` (32-bit & 64-bit), shared objects (`.so`) | IDA Pro / Ghidra | ELF headers, sections, PLT/GOT resolution, syscall mapping, strings, decompiler output. |
| **macOS Native** | `Mach-O` (x86_64, ARM64) | IDA Pro / Ghidra | Mach-O headers, load commands, Objective-C / Swift symbol resolution, decompilation. |
| **Disassembler Databases** | `.idb`, `.i64`, Ghidra `.gzf` / `.gpr` | IDA Pro / Ghidra | Direct ingestion of existing reverse-engineering projects; enriches existing user comments and types. |
| **Go Binaries** | Stripped Go executables | GoReSym + IDA/Ghidra | Restores stripped Go function names, package paths, types, and standard library boundaries. |
| **Managed .NET** | `.NET EXE`, `.NET DLL` | ILSpy (`ilspycmd`) | Reconstructs full C# source trees, CIL disassembly, assembly metadata, strings, and embedded resources. |

---

## Core Capabilities

### 1. Dual Disassembler Backends (IDA Pro & Ghidra)
* **IDA Pro (Headless)**: Uses headless IDA (`idat.exe` / `idat64.exe` on Windows, `idat` / `idat64` on Linux) driven by IDAPython automation scripts. If the Hex-Rays decompiler is licensed, MANTIS extracts high-level pseudo-C.
* **Ghidra (Headless)**: Automatic fallback and native alternative for environments without IDA Pro licenses. Invokes `support/analyzeHeadless` to perform disassembly, control-flow extraction, and decompiler analysis.
* **Automatic Detection**: Under **Engine Settings**, MANTIS tests and detects installed disassembler binaries automatically.

### 2. AI Semantic Renaming (Functions & Variables)
* **Function Renaming**: Replaces generic symbols (e.g., `sub_401080`) with descriptive names (e.g., `decrypt_c2_payload_rc4`, `inject_hollow_process`, `beacon_dns_query`) based on basic blocks, string references, crypto constants, and API calls.
* **Variable & Parameter Renaming**: Renames register arguments and stack variables into semantic identifiers without altering underlying stack offsets.
* **Address-Preserving Names**: Preserves the original virtual address in renamed labels for easy cross-referencing against disassemblers.

### 3. AI Workspace Export
Analysts and autonomous coding agents can download an offline **AI Workspace bundle** containing:
* `decompiled/`: Full C# source files or pseudo-C decompilation.
* `catalogs/`: Structured JSON catalogs indexing functions, local variables, strings, imports, exports, and call graphs.
* `cfg/`: Control Flow Graphs in DOT, SVG, and JSON formats for high-complexity routines.
* `asm/`: Complete linear assembly listing.
* `AGENTS.md` & `skills/*/SKILL.md`: Structured instructions for AI coding assistants to conduct further offline triage without executing malware.

### 4. Autonomous Binary Investigation
* Multi-pass analysis investigates binary behaviors without human prompting.
* Formulates hypotheses regarding binary capabilities (persistence, anti-analysis, C2 beacons, credential dumping).
* Traces data flow between functions to identify decryption keys, configuration structures, and communication protocols.

### 5. Multi-Format Report Generation
* **Formats**: Generates interactive **HTML**, **Markdown**, and printable **PDF** reports.
* **Sections**:
  * Executive Overview & Verdict.
  * Malware Capabilities Taxonomy (MITRE ATT&CK mapping).
  * High-Value Indicators (contacted IPs, domains, mutexes, file drops, registry keys).
  * Function catalog and decompiler highlights.
  * Extracted configuration blocks and decryption routines.
  * Suggested YARA detection rules.

### 6. Case Manager and AI Sessions
**Add to Case** links the finished analysis to an existing or new case in Case Manager. The case keeps a reference, and the analysis stays in Binary Lab. Network indicators are added only when you select them. **Start AI Session** opens a separate MANTIS AI session about the sample.

---

### 7. Static Triage

**Static Triage** in the Sample Queue shows hashes, sections, imports, addresses and other facts about a file. It needs no disassembler and no AI, and never runs the file. The notes are leads and not a verdict.

### Uploads and waiting jobs

- ZIP files are unpacked, also with AES encryption. MANTIS tries common passwords such as `infected`, and you can enter another one. Files that were not analyzed are listed in the job with the reason.
- The same file is analyzed once for each job.
- On a Team Server, you see only your own jobs, reports and sandbox results. Administrators see all, also older jobs without an owner.
- Stopping a job also stops its waiting sandbox work. A file that was already sent stays with the provider.
- Files of [Evidence Collection](infrastructure-hunting.md#evidence-collection) open with the path `evidence:<number>`.
- Two jobs run at a time and the others wait. `MANTIS_BINARY_LAB_MAX_JOBS` in `.env` changes this (1 to 16).

## Workbench Interface & Job Navigation

The workbench is organized into three primary views:

1. **New Analysis**:
   * **Input Mode**: Drag and drop binaries or specify a server-side directory.
   * **Engine Options**: Select disassembler backend (IDA Pro or Ghidra), toggle GoReSym, toggle .NET decompilation.
   * **Analysis Controls**: Enable function renaming, variable renaming, AI workspace generation, and autonomous analysis depth.
   * **Report Options**: Select output formats (HTML, Markdown, PDF) and AI token budgets.
2. **Jobs**:
   * Live queue monitoring active, completed, and failed analysis runs with progress percentages.
   * **Job Detail Sub-tabs**:
     * `Queue`: Sample metadata, architecture, file hashes, and disassembler exit codes.
     * `Analysis`: Investigation findings and executive brief with interactive Markdown / HTML preview.
     * `Functions`: Searchable table of renamed functions, addresses, and AI confidence ratings.
     * `Variables`: Catalog of renamed variables and parameter types.
     * `Disassembler Log`: Real-time streaming console output with noise filtering and auto-scroll.
     * `Reports`: One-click downloads for HTML, MD, and PDF reports.
     * `Events`: Chronological milestone event log.
     * `Artifacts`: Interactive file explorer allowing analysts to view or download individual CFGs, catalogs, disassembly listings, or the complete job ZIP archive.
     * `Add to Case`: links the analysis to a case in Case Manager.
     * `Start AI Session`: opens a MANTIS AI session about the sample.
3. **Engine Settings**:
   * Configuration for IDA Pro executable path (`idat.exe` / `idat64.exe`).
   * Configuration for Ghidra install directory or `analyzeHeadless` executable.
   * GoReSym and ILSpy (`ilspycmd`) paths.
   * AI provider configuration: Toggle between shared MANTIS AI settings or custom endpoints.

---

## API Reference

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/binary-lab/status` | `GET` | Report engine availability (IDA, Ghidra, GoReSym, ILSpy status). |
| `/api/binary-lab/settings` | `GET`, `POST` | Retrieve or save Binary Lab disassembler and AI configuration settings. |
| `/api/binary-lab/test-provider` | `POST` | Test connection to the configured AI provider. |
| `/api/binary-lab/jobs` | `GET` | List all historical and active binary analysis jobs. |
| `/api/binary-lab/jobs/{job_id}` | `GET`, `DELETE` | Retrieve detailed status or delete a specific job and its uploaded files. |
| `/api/binary-lab/jobs/upload` | `POST` | Upload one or more sample binaries and queue an analysis job. |
| `/api/binary-lab/jobs/path` | `POST` | Queue an analysis job for files located in a local server path. |
| `/api/binary-lab/jobs/{job_id}/triage` | `GET` | Static facts about one sample (`sample_index`). |
| `/api/binary-lab/jobs/{job_id}/cancel` | `POST` | Cancel a waiting or running job. On a Team Server only for its owner or an administrator. |
| `/api/binary-lab/jobs/{job_id}/resume` | `POST` | Resume a job. Finished samples are not analyzed again. |
| `/api/binary-lab/jobs/{job_id}/catalogs` | `GET` | Retrieve JSON catalogs of functions, variables, strings, and imports. |
| `/api/binary-lab/jobs/{job_id}/ida-log` | `GET` | Retrieve the raw disassembler execution log. |
| `/api/binary-lab/jobs/{job_id}/artifacts` | `GET` | List all generated artifact files for a job. |
| `/api/binary-lab/jobs/{job_id}/artifacts/{path}` | `GET` | View or download a specific artifact file. |
| `/api/binary-lab/jobs/{job_id}/download` | `GET` | Download the complete AI Workspace and analysis results as a ZIP archive. |
| `/api/binary-lab/jobs/{job_id}/case` | `POST` | Start a MANTIS AI session with the analyzed sample and its extracted IOCs. This is not a Case Manager case. |

---

## Setup & Prerequisites

1. **Python Dependencies**:
   ```bash
   pip install headless-ida dnfile Pillow reportlab py-tlsh
   ```

### Install and configure tools on Linux

Install the tools on the machine that runs the MANTIS backend. Open **Binary Analysis Lab → Engine Settings** to paste the paths. Replace the examples below with your actual install locations. The account running MANTIS must be able to access and launch each tool.

| Tool | Installation | Example Engine Settings path |
| --- | --- | --- |
| **IDA Pro** | Download the Linux installer from My Hex-Rays, make the `.run` installer executable with `chmod +x`, and run it from a terminal. Activate your license and set up IDAPython. Use `idat64` if your installation ships that headless binary. [IDA installation guide](https://docs.hex-rays.com/getting-started/install-ida) | `/opt/idapro-9.3/idat` |
| **Ghidra** | Extract a Ghidra release and install the JDK specified in its release notes. Enter the path to `support/analyzeHeadless` or the extracted installation folder. [Ghidra releases](https://github.com/NationalSecurityAgency/ghidra/releases) | `/opt/ghidra/support/analyzeHeadless` |
| **GoReSym** | Download and extract the Linux release for your system. Run `chmod +x ./GoReSym` from the extracted directory if necessary. Binary Lab calls GoReSym from the IDA workflow. [GoReSym releases](https://github.com/mandiant/GoReSym/releases) | `/home/analyst/tools/GoReSym` |
| **ILSpyCmd** | Install the .NET 8 SDK and run the command below as the account running MANTIS. Binary Lab looks for `ilspycmd` on that account's `PATH` and in its `~/.dotnet/tools` directory. [Download .NET 8](https://dotnet.microsoft.com/en-us/download/dotnet/8.0) | `/home/analyst/.dotnet/tools/ilspycmd` |

```bash
dotnet tool install --global ilspycmd --version 9.1.0.7988
"$HOME/.dotnet/tools/ilspycmd" --version
```

Select **IDA Pro**, **Ghidra**, or **Auto-detect** under **Default Disassembler**, then click **Save Settings**. For a first run, analyze a known benign ELF. To check ILSpyCmd, analyze a benign managed assembly with **.NET assemblies** set to **Decompile and export**.

On Windows, **Engine Settings** provides the native file picker and shows examples for the Windows executables. The Ghidra headless launcher is `support\analyzeHeadless.bat`.
