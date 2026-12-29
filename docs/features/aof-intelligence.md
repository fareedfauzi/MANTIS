# AOF Intelligence

AOF Intelligence (Agentic Offensive Frameworks) shows published data about offensive tools that use AI agents: frameworks, observed infrastructure, incidents, artifacts and detection rules. The data comes from [Offensive AI Intelligence](https://fareedfauzi.github.io/offensive-ai-intel/).

![AOF Intelligence](../screenshots/threat-intelligence/aof-intelligence.jpg)

## How to use

1. Open **Threat Intelligence > AOF Intelligence**.
2. Start with **Overview** and open a card, or go to a tab:

| Tab | Content |
| --- | --- |
| Frameworks | Documented frameworks with all related records |
| Infrastructure | Totals by country, network, framework and port |
| Indicators | Indicators of published incidents, with CSV export |
| Artifacts | User agents, paths, container images and other traces |
| Detections | Published rules. Sigma rules open in the converter |
| Research | Articles and threat actors |

3. In **Infrastructure**, use **Check your own addresses** to compare your addresses with the data. The check is local.
4. **Synchronize** loads the current data. Otherwise MANTIS does this once a day.

No key is needed.

## Understanding the results

A framework match means that a published source saw this tool on an address. It does not show an attack, a compromise or who runs it. Many of these tools are used for authorized tests.

Details about the datasets are in [Offensive AI Intelligence](../offensive-ai-intelligence.md).
