# Upgrading MANTIS

An update with `git pull` keeps your databases, uploaded files, API keys, settings and history. Everything that belongs to you is in `backend/data/` and `.env`, and Git does not track your databases or keys.

## Update

1. Stop MANTIS.
2. Get the new version and its dependencies from the MANTIS folder:

   ```bash
   git pull
   pip install -r backend/requirements.txt
   ```

3. Start MANTIS the way you normally do.
4. Reload the browser page with `Ctrl+F5`.

API keys that you saved in the browser stay in that browser. Keep using the same address and port.

## What happens at the first start

- If the new version changes a database, MANTIS first copies it to `backend/data/backups/`, for example `cti_articles.db.before-v2-20261225-132810.bak`. This happens once for each change. MANTIS keeps the two newest copies for each database and version.
- The copies need as much free disk space as the databases themselves. A 2 GB database can take a minute.
- MANTIS then adds the missing columns and tables. It does not empty or recreate a database. The changes are safe to repeat, so an interrupted start continues at the next one.
- Articles collected earlier are checked once in the background with the current rules for indicators, publishers and dates. The article text does not change.

Some features have moved or were removed from the interface. Their stored records stay in the database. For Infra Pivot, see [Data of removed features](docs/data-and-storage.md#data-of-removed-features).

## The upgrade stops

If a copy cannot be made, MANTIS stops before it changes that database and shows the reason.

| Message | What to do |
| --- | --- |
| `needs … GB of free disk space for its backup` | Free disk space and start again. |
| `Another MANTIS process is still upgrading the data` | Wait for the other process, or stop it. |
| `does not hold the present records` | Close other programs that use the database, then start again. |
| `could not be copied` or a file in use | Close programs that have the database open, then start again. |

If you already have your own backup, you can start once with `MANTIS_SKIP_UPGRADE_BACKUP=1`. MANTIS then makes no copies.

## `git pull` refuses to run

Git stops when you changed a file that the update also changes. See which files these are with `git status`. To keep your changes:

```bash
git stash
git pull
git stash pop
```

Do not use `git clean -x` or `git reset --hard`, and do not delete `backend/data/`. `git clean -x` deletes your databases.

## Go back to a backup

1. Stop MANTIS.
2. In `backend/data/`, rename the current database, for example to `cti_articles.db.old`. If files with the same name and `-wal` or `-shm` at the end exist, move them too.
3. Copy the backup to the original name:

   ```bash
   cp backend/data/backups/cti_articles.db.before-v2-20261225-132810.bak backend/data/cti_articles.db
   ```

4. To stay on the earlier version, check it out before you start MANTIS: `git log --oneline` lists the versions, `git checkout <version>` selects one, and `git checkout main` returns to the newest.
5. If you stay on the new version, it repairs the structure of the restored database at the next start.

## Your own full backup

Stop MANTIS, then copy `backend/data/` and `.env` to another disk. Do this before large updates. When you have checked that everything works, you can delete the files in `backend/data/backups/`.

## Containers

The repository has no Docker files. If you run MANTIS in your own container, mount `backend/data/` as a volume and keep the volume name when you rebuild the image.

## For developers

- Raise the number in `SCHEMA_VERSIONS` in `backend/data_safety.py` when a database gets a new column, table or one-time rewrite.
- Migrations only add, can run again without effect, and never empty or recreate a user's database.
- Files that MANTIS writes go through `data_safety.runtime_file()`, not into a file that Git tracks.
- Add the database of a removed feature to `RETIRED_DATABASES` in `backend/data_safety.py`. Do not delete it.
- Do not change storage paths or the names of existing settings.
