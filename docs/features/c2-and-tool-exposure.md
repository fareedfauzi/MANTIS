# C2 & Tool Exposure

This page checks with search engines where the internet-facing parts of known C2 frameworks, phishing kits and offensive tools were seen. MANTIS sends prepared queries to the engines and does not contact the hosts.

![C2 & Tool Exposure](../screenshots/investigation/c2-tool-exposure.jpg)

## How to use

1. Open **Investigation > C2 & Infrastructure > C2 & Tool Exposure**.
2. Open a tool. The details name the search providers, the queries and the last result.
3. Choose **Run Passive Check**.
4. Review the hosts. New hosts are marked when this check and the one before were complete.
5. Look up a host in IOC Search, or copy the list.

Administrators can add, edit and delete the queries of a tool.

## Requirements

A key for Shodan, FOFA, Censys, ZoomEye or Validin, your own or the one in your account. The shared key of a server is not used here. One check sends 100 requests at most (`MANTIS_EXPOSURE_MAX_REQUESTS`). More pages of a Shodan query cost more credits, and MANTIS asks first.

## Understanding the results

A match means that a search engine once saw the fingerprint of the tool. It does not prove a malicious operation, and the host may be a security test or already gone. Favicon matches need a second sign. Historical hosts stay visible and appear as a local source in IOC Search.

## Reference Queries

Reference Queries is a searchable list of public hunting queries for Shodan, Censys, FOFA, Netlas, urlscan and other engines.

![Reference Queries](../screenshots/investigation/reference-queries.jpg)

1. Open the **Reference Queries** tab.
2. Filter by engine and category, or search for a family.
3. Copy the query, or open it at the search engine. Opening it uses your account there, not MANTIS.
4. Choose **Add query** to save your own. On a Team Server only administrators change the list.

Test a query before you rely on it. Fingerprints of tools change.

## Related features

- [Infra Search](infra-search.md)
- [AOF Intelligence](aof-intelligence.md) for frameworks with AI agents
