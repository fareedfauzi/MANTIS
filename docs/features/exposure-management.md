# Exposure Management

Exposure Management shows which vulnerabilities, leaks and threats concern the assets of an organization, and why. It compares your inventory and your own scan results with the intelligence in MANTIS. It does not scan and does not use AI.

![Dashboard of the fictional company Northwind Finance](../screenshots/exposure-management/dashboard.png)

The screenshots show Northwind Finance, an invented company.

## How to use

1. **Create a profile.** Open **Investigation > Exposure Management**. Only the name is needed. Add domains and networks so that MANTIS recognizes what belongs to the organization.
2. **Add assets.** Import a list, accept **Suggestions**, or add them by hand.
3. **Decide the ownership** of each asset: owned, subsidiary, third party or unknown. MANTIS never treats an asset as yours without your decision.
4. **Import assessments** under **Assessments > Import Results**.
5. Choose **Refresh Analysis**. It compares the profile with stored intelligence and sends no request.
6. **Review** the findings under **Vulnerabilities > Findings & Remediation**. Assign an owner and a due date.
7. **Track the fix** until somebody verified it.

![Assets](../screenshots/exposure-management/assets.png)

## Import assessments

Run your own tools and import their results.

| Format | Create it with |
| --- | --- |
| Inventory, CSV or JSON | Your own list. Only the column `value` is needed. Others: `type, name, criticality, exposure, platform, owner, vendor, product, version, cpe, ecosystem, ownership, tags` |
| Nuclei | `nuclei -jsonl` |
| Nmap | `nmap -sV -oX` |
| SARIF 2.1.0 | Many scanners |
| Findings, CSV or JSON | Export of another scanner |
| CycloneDX SBOM | Your build tools. Enter the asset that contains the software |

![Imported assessments](../screenshots/exposure-management/assessments.png)

One file can have 25 MB and 50,000 results. MANTIS does not store requests, responses or raw output, and removes known secret formats from titles. A secret in a normal title can still get through, so check files before the import.

**Assessments > Fetch from Intruder** reads finished scans of your Intruder account.

## Review vulnerability findings

![Findings & Remediation](../screenshots/exposure-management/vulnerability-findings.png)

**CVE Applicability** states for each asset whether a CVE applies:

| State | Meaning |
| --- | --- |
| Confirmed affected | The version fits, and a recent check of another source found it. Or an analyst decided it |
| Version match | The version is in the affected range |
| Potentially affected | A Linux distribution may already contain the fix, or only a scanner reported it |
| Version unknown, Configuration unknown, Product match | Information is missing. **Load versions from NVD** can help |
| Insufficient evidence | Sources disagree, or the inventory is older than 90 days |
| Not applicable | The version is outside the range |
| Remediated | A recent inventory lists a fixed version |

**Your decision** replaces a state and needs a note. **Export VEX** writes a CycloneDX file.

There is no score. The priority follows fixed rules:

| Priority | Rule |
| --- | --- |
| Immediate | Reachable from the internet, on an important asset, and exploited (CISA KEV) or with an EPSS of at least 50% |
| High | Exploited or EPSS of at least 50%, or severe and on the internet or an important asset |
| Normal | Everything else |
| Low | Not applicable, fixed, informational, or on a shared network |

![Details of a finding](../screenshots/exposure-management/finding-detail.png)

## Provider checks

**Leaks & Exposed Data > Provider Checks** asks Snusbase, LeakRadar, HackCheck, GrayhatWarfare or GitGuardian about your own approved assets. You need your own key, see [API providers](../integrations/api-providers.md#infrastructure-and-exposure).

![A provider check before it is sent](../screenshots/exposure-management/provider-check.png)

1. Choose **Check** and the assets. The dialog shows whose key is used and how many requests it needs.
2. The answer is saved as a dated observation, next to the earlier value of the same question.
3. Choose **Confirm** or **Dismiss**. After that you can create a finding or add a reference to a case.

![Observations](../screenshots/exposure-management/provider-observations.png)

MANTIS never asks for leaked records, passwords or secrets. It throws away an answer that contains them.

## Observation, finding, verified fix

These are three different things:

- An **observation** is what a provider or tool reported on a certain day. Nobody has checked it.
- A **reviewed finding** is an observation that a person looked at and confirmed for this asset.
- A **verified fix** means that somebody checked the remediation. A finding waits in **Awaiting verification** until then.

A finding never closes by itself. **Not seen again** only says that the latest import does not report it. If a resolved finding is reported again, it opens again and needs a new review.

### Reading the numbers

- The number of matches in a leak index is not the number of compromised accounts. One account can appear many times, and old data is repeated.
- Numbers of different providers count different things. Do not add them.
- Zero is an answer of one index on one day. It does not prove that the organization is secure.
- "Not assessed", "No data", "Stale" and "Unavailable" mean that there is nothing to conclude.

## Threat relevance

![Threat Intelligence for the profile](../screenshots/exposure-management/threat-intelligence.png)

- **Tier 1: Alerts** are exact matches: a CVE that fits a version you use, your domain in an incident, your host in a search for attack tools, or a malicious package that you use.
- **Tier 2: To Review** are weaker matches, such as the same sector and country.

Each item says why it matters here and what is not known. A sector or country alone never shows that the organization is a target.

## Add to a case

**Add to Case** is available after a person confirmed the record. The case keeps a reference and a short description, without figures of providers, because it can have other readers.

## Access

A profile is visible to its owner and to administrators, or to everybody when shared. Observations are visible only to accounts that may use the same key. All data is in `backend/data/aem.db`. It shows weak points of an organization, so protect it and its backups.

## Related features

- [Organizational exposure workflow](../workflows/investigation.md#assess-an-organization)
- [Vulnerability Intel](vulnerability-intelligence.md), [Breach Monitoring](breach-monitoring.md), [Stealer Intelligence](stealer-intelligence.md)
