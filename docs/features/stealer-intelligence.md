# Stealer Intelligence

Stealer Intelligence reads infostealer logs that you are allowed to hold and shows which accounts and domains appear in them.

![Stealer Intelligence, invented records](../screenshots/hunting-and-detection/stealer-intelligence.jpg)

## How to use

1. Open **Analysis & Detection > Stealer Intelligence**.
2. Add data under **Sources**: upload files, enter a folder on this computer, or follow a Telegram channel you can access.
3. Follow the import under **Jobs**. **Partial** means that some files failed.
4. Search in **Exposure Explorer**, or add your domains to **Watchlist**.
5. Files that no parser recognized are listed under **Parsers**, where you can test and add one.

## Handle the data with care

- Load only data for which you have a legal basis. It contains personal data of real people.
- Passwords are encrypted in the database and masked on the page and in exports. On a Team Server only administrators can reveal them.
- Do not test a login. Give affected accounts to the people who can reset them.
- Delete sources that you no longer need.
- Back up `credential_stealer.db` and `credential_stealer.key` together. Without the key, the passwords cannot be read.

## Limits

One upload can have 200 files and 2 GB (`MANTIS_CS_MAX_UPLOAD_MB`). An entry shows that a computer with this login was infected at some time. The password may have been changed since then.

## Related features

[Exposure Management](exposure-management.md) shows references to these records for the domains of a profile, without passwords.
