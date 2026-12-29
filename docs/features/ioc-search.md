# IOC Search

IOC Search lets you look up IP addresses, domains, URLs, file hashes and keywords across multiple threat intelligence providers. Every provider keeps its own card, and MANTIS does not merge them into one verdict.

![IOC Search with a result](../screenshots/investigation/ioc-search-results.png)

## How to use

1. Open **Investigation > IOC Search** and enter an indicator.
2. Leave the type on Auto-Detect, or choose Hash, Domain, IP, URL, Keyword or Infra.
3. Open **Sources** and select the providers. Your selection is saved in the browser. A lock means that a key is missing, and dimmed sources do not support this type.
4. Choose **Search**. Results appear while other sources are still working. **Cancel Lookup** keeps what has arrived.
5. Select a provider in the list to read its records.
6. Select a value inside a record, such as an address or a certificate, to look it up next.
7. Choose **Add to Case** to keep what matters, or **Save Results** for a JSON file.

![Start of IOC Search](../screenshots/investigation/ioc-search.png)

Keywords search actors, malware names and CVEs in the local collections and in the providers that support them.

## Requirements

Local feeds and sources such as crt.sh, RIPEstat, SANS ISC, ORKL, RansomLook and the Internet Archive need no key. For the others see [API providers](../integrations/api-providers.md).

## Understanding the results

| State | Meaning |
| --- | --- |
| With Results | The source has records |
| No Records | The source answered and does not know the indicator. This does not make it harmless |
| Failed | Timeout, limit or error. What the source knows is open. **Retry Failed Sources** asks only these again |
| API key rejected | The key is wrong or expired |
| Access denied | The key works, but the plan does not cover this lookup |

- Reports often copy each other. The same statement in several sources is not always independent confirmation.
- Look at the dates. An address can have a new owner since it was reported.
- **Save Results** leaves out records whose terms do not allow export, and says how many.
- Kaspersky TIP loads Similar Files and Similar Domains only on a click, because this can take minutes.

![Provider results for a domain](../screenshots/investigation/ioc-search-domain.png)

## IOC Lookup History

The history keeps the newest 50 lookups of each type in this browser. Opening an entry shows the saved result and asks no provider.

![IOC Lookup History](../screenshots/investigation/ioc-lookup-history.png)

1. Open the **IOC Lookup History** tab.
2. Filter by type, date or status, or search for a value.
3. Choose **View Results** to open the saved result, or **Run Again** for current data with the sources selected now.

**Done** means that the lookup finished, also when some sources failed. **Unknown** means that no end was recorded, for example because the page was closed. **Delete History Entry** and **Clear History** do not change cases.

## Related features

- [Infra Search](infra-search.md) for servers that share fingerprints
- [Data Feeds](data-feeds.md) for the local reputation feeds
- [Case Manager](case-manager.md)
- [Provider reference](../ioc-providers.md) for the fields and limits of each provider
