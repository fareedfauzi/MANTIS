# Knowledge Base

The Knowledge Base holds profiles of threat actors, malware families and tools from public sources. Every record keeps its origin.

![Threat Actors](../screenshots/knowledge-base/threat-actors.png)

## How to use

1. Open **Threat Intelligence > Knowledge Base > Threat Actors** or **Malware & Tools**.
2. Choose a source, then filter by type, platform or suspected origin.
3. Search for a name or alias and open the dossier.
4. Follow the related entities. **Back** returns to the previous dossier.
5. Take the name to [IOC Search](ioc-search.md) as a keyword, or add the profile to a case.

![Dossier of a threat actor](../screenshots/knowledge-base/threat-actor-dossier.png)

![Malware & Tools](../screenshots/knowledge-base/malware-and-tools.png)

## Knowledge sources

| Page | Sources |
| --- | --- |
| Threat Actors | MISP Galaxy, 360.net, Microsoft, Tidal Cyber, and Kaspersky TIP with a key |
| Malware & Tools | MISP Galaxy, Malpedia |

Enterprise providers add **Look Up** to the dossier. Approved records from [Structured Intelligence](cti-articles.md#structured-intelligence) are shown separately.

## Understanding the results

- Vendors use different names for similar activity. **Same name in other sources** lists records with the same name. MANTIS does not merge them, because they may describe different groups.
- The suspected origin is a statement of the source.
- Regions in a Kaspersky profile describe activity, not origin.
