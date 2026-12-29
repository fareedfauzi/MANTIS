# Malicious Packages

Malicious Packages lists open-source packages that OSV reports as malicious, for npm, PyPI and other ecosystems.

![Malicious Packages](../screenshots/threat-intelligence/malicious-packages.jpg)

## How to use

1. Open **Threat Intelligence > Malicious Packages**. The first visit downloads the index, which takes about a minute.
2. Search for a package name or a `MAL-` ID, or choose an ecosystem.
3. Open **Details** for the advisory, the affected versions and who reported it.
4. Use **Live OSV lookup** to ask OSV directly about a package.

**Show withdrawn** includes advisories that were taken back. A package that is not listed has not necessarily been checked.

To compare your own software list with this data, import an SBOM in [Exposure Management](exposure-management.md#import-assessments).
