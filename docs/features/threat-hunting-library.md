# Threat Hunting Library

The Threat Hunting Library collects hunting queries from public GitHub repositories and makes them searchable in one place.

![Threat Hunting Library](../screenshots/hunting-and-detection/threat-hunting-library.jpg)

## How to use

1. Open **Analysis & Detection > Hunting & Detection > Threat Hunting Library**.
2. In **Queries Explorer**, search or filter by platform, category and data source.
3. Open a query, read its source and copy it, or add it to a case.
4. **Convert Query** translates it for another product with [MANTIS AI](mantis-ai.md). Test the result before you use it.
5. In **Manager**, add or remove repositories. **Sync Repos** loads changes now. Otherwise MANTIS does this daily.

## Understanding the results

The same query from several repositories is listed once, with all its sources. Platform and category are often derived by MANTIS and marked as such. Respect the license of the original repository.
