# Exposure Management

Shows which vulnerabilities and threats concern the assets of one organization or lab, and why. Open **Investigation > Exposure Management**.

MANTIS never scans. It compares your inventory and your own assessment results with the intelligence that is already on this computer. It uses no AI and no paid service.

## Start

1. Create a profile with the name, sector, country, domains and networks of the organization.
2. Add assets with their software, or import an inventory file.
3. Import results of assessments that you are authorized to run.
4. Select **Run Correlation**. It works without a provider request.

Correlation needs the data of Vulnerability Intel. Articles come from CTI Articles, and claims from Ransomware Intelligence.

## Tabs

| Tab | Use |
| --- | --- |
| Overview | Urgent findings, new alerts, states of evaluated CVEs, and the age of the data. |
| Organization | Profile, scope, technologies without an asset, new and deleted profiles. |
| Asset Inventory | Assets and software. **Pending Review** holds assets that an import found. **Different Versions** holds assets whose sources disagree. |
| Assessment & Sources | File import, and a library that describes public checks of Nuclei and Nmap. MANTIS neither stores nor runs these checks. |
| Exposure Findings | Problems with priority, owner, due date and history, and the CVEs evaluated for your software. |
| Threat Relevance | Articles, ransomware claims and malicious packages that match the profile. |
| Actions | Planned work, and a log of changes. |

## Imports

| Format | Create it with | Notes |
| --- | --- | --- |
| Inventory (CSV or JSON) | Your own list | Columns: `type, value, name, criticality, exposure, platform, owner, vendor, product, version, cpe, ecosystem`. Only `value` is needed. |
| Nuclei JSONL | `nuclei -jsonl` | Results of severity info are kept as observations, not findings. |
| Nmap XML | `nmap -oX`, with `-sV` for versions | Results of `vulners` and `vulscan` are skipped, because they only guess from the version. |
| SARIF 2.1.0 | Many scanners | Enter the asset when the results name files instead of addresses. |

- A file can have 25 MB. The same file is imported once.
- Requests, responses and the text of secret findings are not stored. Other text loses known secret formats first. This cannot catch every secret, so check files before you share them.
- In an exported CSV, observed rows are marked as observed. Clear their origin before you import them as your own statement.

## States of a CVE

| State | Meaning |
| --- | --- |
| Confirmed affected | An approved asset has a recent version in the affected range, and a verified check from another source found it in the last 30 days. Or an analyst decided it. |
| Version match | The version is in the affected range. |
| Potentially affected | A Linux distribution may already contain the fix, or only a scanner reported it. |
| Configuration unknown | It depends on a module or setting. |
| Version unknown | The version of the product is not known. |
| Product match | Only the product matches. **Load versions** asks NVD about this one CVE and sends nothing about the organization. |
| Insufficient evidence | Sources disagree, or the inventory is older than 90 days. |
| Not applicable | The version is outside the affected range. |
| Remediated | The CVE applied before, and a recent inventory now lists a version outside the range. |

**Decide** replaces a state with your own and needs a note. The decision ends when the version changes. **Export VEX** writes CycloneDX.

## Priority

There is no score. A finding shows five facts: applicability, exposure, threat activity, criticality and age of the evidence.

| Priority | Rule |
| --- | --- |
| Immediate | Reachable from the internet, affected, on a critical or high asset, and exploited (KEV) or EPSS of at least 50%. An exposure without a CVE counts when you confirmed it and it is severe. |
| High | Exploited or EPSS of at least 50%, or severe and either on the internet or on an important asset. |
| Low | Not applicable, remediated, informational, or on a shared network. |
| Normal | Everything else. |

A finding never closes by itself. **Not seen again** means that the latest import does not report it, which is no proof of a fix. A resolved finding opens again when a later import reports it. It then needs validation, because a tool never confirms a finding.

A finding is not Immediate while its evidence is older than 30 days or its asset is not approved.

## Threat relevance

- **Tier 1** · Exact matches on approved assets: a CVE that applies to a version you use, your domain or name in the context of an incident, or a malicious package in an affected version.
- **Tier 2** · Matches to review, such as sector and country together, a product without a CVE, or a CVE whose version is unknown.

Each item says what happened, why it matters here, what is confirmed and what is unknown or unproven. **Create finding** turns it into work.

## Access and data

- A profile is visible to its owner and to administrators. When it is shared, everybody on the server can also change its assets and findings. Only the owner and administrators can change or delete the profile itself.
- Everything is in `backend/data/aem.db`. Deleting a profile removes its assets, findings and history. Copies in backups stay.
- Only administrators can load the assessment library, from `cves.json` of nuclei-templates or `script.db` of an installed Nmap.
