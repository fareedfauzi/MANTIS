# Installation

MANTIS runs on your own computer or server and opens in the browser. You need no API key, no disassembler and no AI provider to start it.

## Requirements

- Windows or Linux. macOS is not verified, and there is no supported Docker setup.
- Python 3.10 or newer, with pip. On Linux also the `venv` module.
- Git, to download and update MANTIS.
- A current browser.
- A few gigabytes of free disk space. Threat feeds, rules and vulnerability data are downloaded after the first start.

Optional, and only for single features:

| Tool | Used for |
| --- | --- |
| IDA Pro or Ghidra | Disassembly and decompilation in [Malware Analysis](../features/malware-analysis.md) |
| ILSpyCmd | .NET files |
| GoReSym | Function names in Go files |
| Hermes Agent | [Agentic AI](../features/agentic-ai.md), experimental |

You can add them later under **Settings > Analysis Tools**.

## Install on Windows

```cmd
git clone https://github.com/fareedfauzi/MANTIS.git
cd MANTIS
python -m venv .venv
.venv\Scripts\activate
run.bat
```

`run.bat` uses the first Python in your PATH and installs missing packages there. With an activated virtual environment, they stay apart from your other Python programs. Activate it again before each start.

The first start uses Workstation mode. Use `run.bat --reconfigure` to choose another mode.

## Install on Linux

```bash
git clone https://github.com/fareedfauzi/MANTIS.git
cd MANTIS
chmod +x start_linux.sh
./start_linux.sh
```

The script creates `backend/venv`, installs the packages and asks for the deployment mode. When it cannot ask, for example in a service, it uses Team Server mode.

## Windows package

The repository contains the files to build a portable Windows version (`packaging/windows`). No package of version 0.3.0 has been published yet. If a package is offered on the [releases page](https://github.com/fareedfauzi/MANTIS/releases), unpack the whole folder and start `MANTIS.exe`. It needs no Python and keeps your data in `backend\data` next to the program.

## Open MANTIS

Open <http://127.0.0.1:9999>. On a workstation the browser opens by itself. Keep the console window open. **Ctrl+C** in this window stops MANTIS.

![MANTIS Home with the search box and shortcuts](../screenshots/overview/home.png)

During the first minutes MANTIS downloads reference data. An indicator next to **Quick Lookup** shows how many datasets are ready. You can use every page in the meantime.

## Next: initial configuration

1. Add the API keys you have under **Settings > API Keys**. See [Configuration](configuration.md).
2. Run a [first lookup](first-steps.md).
3. For a shared server, read [Team Server](../deployment/team-server.md) before you let others connect.

## Update

1. Stop MANTIS.
2. Get the new version and its packages, with your virtual environment active:

   ```bash
   git pull
   pip install --upgrade --upgrade-strategy eager -r requirements.txt
   ```

   On Linux use `backend/venv/bin/pip`.
3. Start MANTIS and reload the page with **Ctrl+F5**.

Your databases, keys and settings stay. MANTIS copies a database before it changes it. Details and recovery are in [UPGRADE.md](../../UPGRADE.md).

## Back up and restore

Your data is in `backend/data/` and `.env`. Both contain secrets, so protect the copies.

1. Stop MANTIS.
2. Copy `backend/data/` and `.env` to another disk.

To restore, stop MANTIS and put both back in the same place. [Data and storage](../data-and-storage.md) lists what each file holds.

## Uninstall

Stop MANTIS and delete its folder. This also deletes your investigations, so make a backup first if you may need them.
