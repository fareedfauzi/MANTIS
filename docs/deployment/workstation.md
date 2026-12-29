# Workstation deployment

Workstation is the default mode, for one analyst on one computer. MANTIS listens only on `127.0.0.1`, and there is no sign-in.

## Start

```cmd
run.bat --workstation
```

```bash
./start_linux.sh --workstation
```

The choice is saved in `.env`, so later starts need no option. MANTIS opens at <http://127.0.0.1:9999>.

## What to know

- **No sign-in.** Everybody who can reach the address can use MANTIS and your keys. Do not set `MANTIS_HOST=0.0.0.0` on a workstation. Use [Team Server](team-server.md) mode when others need access.
- **Files.** You can pick files and folders with the normal Windows dialogs, drop them into the browser, or enter a path.
- **API keys** are kept in the browser profile. Another browser or profile does not have them. **Data Feeds** can export and import them. Treat that file as a secret.
- **History** is saved in the browser profile too. Clearing the browser data deletes your lookup history, but not your cases.
- **Another port:** `set MANTIS_PORT=8000` before `run.bat`, or `MANTIS_PORT=8000 ./start_linux.sh`.
- **Another host name:** a workstation refuses unknown host names. If you use a reverse proxy or an entry in the hosts file, add the address to `MANTIS_ALLOWED_ORIGINS`.

## Protect the computer

`backend/data/` can hold malware samples, stealer logs and case data. Use disk encryption, and keep MANTIS away from computers with other sensitive work if you handle live samples. See [Security and privacy](security-and-privacy.md).
