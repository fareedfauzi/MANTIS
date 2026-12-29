# Breach Monitoring

Breach Monitoring collects public reports about data breaches and shows the catalog of Have I Been Pwned.

![Breach Monitoring](../screenshots/monitoring/breach-monitoring.jpg)

## How to use

1. Open **Threat Intelligence > Threat Monitoring > Breach Monitoring**.
2. **Live Breach Feed** groups reports about the same incident. Open one to see each original report.
3. **HaveIBeenPwned Catalog** lists known breaches with their exposed data types.
4. **Leak-Lookup** shows in which breach databases a domain of your organization is listed.

## Requirements

The feed and the catalog need no key. Leak-Lookup needs your key, and an administrator must list your own domains in `MANTIS_LEAKLOOKUP_DOMAINS`. Other domains cannot be checked.

## Understanding the results

| Label | Meaning |
| --- | --- |
| Confirmed | The organization or a regulator reported it, or Have I Been Pwned verified the data |
| Reported | News coverage |
| Unverified | A claim, often by the attacker |

Leak-Lookup results contain only the names of the databases. MANTIS drops records, accounts and passwords. A listing does not show that your organization was compromised. Often employees used their work address at another service.

Breach data by [Have I Been Pwned](https://haveibeenpwned.com), CC BY 4.0.
