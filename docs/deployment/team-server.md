# Team Server deployment

Team Server mode lets several analysts work on one MANTIS. Everybody signs in, and each analyst has their own API keys. It is meant for a small team on an internal network. Larger installations have not been tested.

![Sign-in page of the Team Server](../screenshots/overview/sign-in.png)

## Install

1. [Install MANTIS](../getting-started/installation.md) on a Windows or Linux server.
2. Start it in Team Server mode:

   ```bash
   ./start_linux.sh --server
   ```

   On Windows: `run.bat --server`.
3. The console prints a password for the user `admin`. Open the address and sign in.
4. Open the account menu at the bottom of the sidebar and choose **Change Password**. Until you do, each start prints a new password.

MANTIS listens on all network interfaces in this mode. Allow access only from the networks of your team, and put HTTPS in front of it before others sign in.

## HTTPS

MANTIS itself speaks HTTP. Use a reverse proxy such as nginx or Caddy for HTTPS.

- **Proxy on the same server:** set `MANTIS_HOST=127.0.0.1`, so that nobody can go around the proxy.
- **Proxy on another computer:** set `MANTIS_COOKIE_SECURE=true`, or name the proxy in `FORWARDED_ALLOW_IPS`.
- Add the public address to `MANTIS_ALLOWED_ORIGINS`, for example `https://mantis.example`.

## Accounts

Administrators add accounts, reset passwords, and disable or delete accounts in **Settings > Users & Team**. Everybody changes their own password in the account menu.

![Users & Team](../screenshots/settings/users-and-team.png)

| Role | Can do |
| --- | --- |
| Analyst | All investigation pages, own API keys, own analyses |
| Administrator | Also accounts, analysis tools, Telegram login, shared keys, and deleting shared files, cases and indicators |

### Lost administrator password

On the server:

```bash
python backend/auth_service.py --reset-admin
```

Use the Python that MANTIS uses, on Linux `backend/venv/bin/python`. You can also set `MANTIS_ADMIN_PASSWORD` for one start. Remove it after you signed in, because each start sets this password again.

## API keys on a server

- **Personal keys** are saved encrypted for each account. Other analysts cannot see or use them.
- **Shared keys** come from the administrator. Set the key in `.env`, for example `SHODAN_API_KEY`, and turn on its switch, for example `MANTIS_SHODAN_SHARED_KEY=true`. All switches are off by default. Many providers forbid sharing an account, so check the terms first.
- Enterprise, infrastructure and exposure providers have a field for shared credentials in **Settings > API Keys**.

A personal key is always used before a shared one.

## Shared Storage

**Settings > Deployment & Storage > Shared Storage** is an intake area for the team, for example for samples and stealer logs. Everybody who is signed in can see, upload and analyze these files. Only administrators can delete them. MANTIS never deletes them by itself.

![Deployment & Storage](../screenshots/settings/deployment.png)

You can also copy files into `backend/data/staging/samples` and `backend/data/staging/stealer_logs` on the server.

## Who sees what

| Data | Visible to |
| --- | --- |
| Cases, IOC Registry | All analysts |
| Analysis jobs, Infra Search investigations, OpenDir hunts, evidence collections | Their owner. Administrators also see analysis jobs |
| Exposure Management profiles | Their owner and administrators, or everybody when shared |
| Stealer Intelligence | All analysts, with masked passwords. Only administrators can reveal them |
| IOC lookup history | The browser of the analyst |

## Differences from a workstation

- File dialogs of the server are off. Use uploads or Shared Storage.
- Direct checks in OpenDir Hunt, changes to signature packs and to the query catalog are for administrators.
- Automatic Telegram collection (Mode A) is for administrators.

## Run as a service

MANTIS has no service files. If you use systemd or a Windows service, start the launcher with `--server`, use an account with few rights, and stop the service before backups and updates.
