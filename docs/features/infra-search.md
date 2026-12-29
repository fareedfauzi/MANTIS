# Infra Search

Infra Search starts from one known server and finds others that show the same fingerprints, such as a certificate, a JARM value or a favicon. MANTIS asks search engines for data they already have and contacts no host itself.

![Infra Search, Overview](../screenshots/investigation/infra-search-overview.jpg)

## How to use

1. Open **Investigation > C2 & Infrastructure > Infra Search**.
2. Enter an IP address, domain, network range, AS number or certificate SHA-256, and choose **Investigate**.
3. Read **Overview** and **Infrastructure**. Check **Sources** for providers that did not answer.
4. Open **Search settings** and select the search engines.
5. Choose **Search related hosts**. The button states how many requests it can send.
6. Open **Relationships** and read the evidence of each host.
7. Add single records with **Add to Case**, or choose **Save Investigation** to give it a title and notes.

![Related hosts with their evidence](../screenshots/investigation/infra-search-relationships.jpg)

## Requirements

A lookup of the starting point works with free sources. The search for related hosts needs a key for at least one engine: Shodan, Censys, FOFA, ZoomEye, Netlas, Silent Push, Driftnet, Validin or Etugen. Searches cost credits at most of them.

## Understanding the results

| Label | Meaning |
| --- | --- |
| Same technical value | The record of the host shows a technical value of your starting point |
| Only general values | It shares only something common, such as a port |
| Search result only | The engine returned the host, but its record does not show the value |
| Seed-associated host | A record names both, for example a DNS record |
| Shared service, Possibly shared | A public service or a content network. Many unrelated customers use it |

A shared fingerprint is a lead. It does not prove a common owner, malicious use or a threat actor. Look for a second, independent observation before you connect two servers.

A CVE in the results is usually derived from a product version. Nobody tested the host.

| State in Sources | What to do |
| --- | --- |
| Not configured | Add the key |
| Invalid credentials | Check the key |
| Subscription limit, Access denied | Your plan does not cover the request |
| Quota exhausted, Rate limited | Try again later |
| Configuration required | An administrator completes the named setting |
| Partial response | The note names what is missing |

![Sources and why some did not answer](../screenshots/investigation/infra-search-sources.jpg)

### Export

**Relationships** and **Infrastructure** export JSON and CSV. A host is left out when the terms of a source do not clearly allow it, and the page shows how many. An administrator can allow some sources in `MANTIS_EXPORT_TERMS_CONFIRMED`.

## Infra History

Every **Investigate** is saved in **Infra History**. Only you can open your investigations, also on a Team Server.

1. Open **Infra History** and search by starting point, title or notes.
2. Open an investigation. MANTIS shows the earlier result and asks no provider.
3. Choose **Investigate** to get current data. A finished search keeps its own entry.

MANTIS saves only records whose sources allow it and shows how many are missing. A Team Server starts with openly licensed sources only. See `MANTIS_STORAGE_TERMS_CONFIRMED` in `.env.example`.

## Problems

| Problem | Check |
| --- | --- |
| No related hosts | The starting point may have no technical value to search for, or no engine has a key |
| Many unrelated hosts | Ask for more matching values in **Search settings** |
| "The settings changed" | The result belongs to the old settings. Start the lookup again |
| "Not available for cases" | The terms of a source do not clearly allow it |

## Related features

- [C2 & Tool Exposure](c2-and-tool-exposure.md) for prepared searches for known tools
- [OpenDir Hunt](opendir-hunt.md)
- [Infrastructure workflow](../workflows/investigation.md#investigate-infrastructure)
