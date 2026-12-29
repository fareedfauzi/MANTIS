# Investigation workflows

Five common tasks, from an indicator to a report. All steps are done by you. MANTIS does not continue an investigation by itself.

- [Investigate an indicator](#investigate-an-indicator)
- [Investigate infrastructure](#investigate-infrastructure)
- [Research an actor or a topic](#research-an-actor-or-a-topic)
- [Assess an organization](#assess-an-organization)
- [Write the report](#write-the-report)

## Investigate an indicator

Example: a user reports an email with a link.

1. Create a case in [Case Manager](../features/case-manager.md) and note the question, for example "Did the link lead to malware?"
2. Look up the domain in [IOC Search](../features/ioc-search.md). Select only sources that may see the indicator.
3. Check when each record was seen. Old records can concern an earlier owner.
4. Look up the addresses, certificates and hashes that the records name.
5. Choose **Add to Case** for each record that answers your question, and write down why.
6. Note which sources failed. Their knowledge is missing from your conclusion.

![IOC Search](../screenshots/investigation/ioc-search-results.png)

**Result:** a case with dated evidence, and a conclusion that names its gaps.

## Investigate infrastructure

Example: you know one C2 server and look for others.

1. Enter the address in [Infra Search](../features/infra-search.md) and choose **Investigate**.
2. Look for rare values: a certificate, a JARM or favicon hash, an unusual page title. A port or a large hosting provider is not enough.
3. Select the engines and choose **Search related hosts**.
4. In **Relationships**, start with "Same technical value". Leave out shared services.
5. Check each candidate for a second sign, such as the same registration period or an overlapping DNS record.
6. See if the host is known in [C2 & Tool Exposure](../features/c2-and-tool-exposure.md) or [OpenDir Hunt](../features/opendir-hunt.md).
7. Add the confirmed hosts to the case and draw the relations with [Diagram](../features/visualization-tools.md#diagram).

![Relationships](../screenshots/investigation/infra-search-relationships.jpg)

**Result:** a list of related hosts, each with the value that connects it.

## Research an actor or a topic

Example: you prepare a profile of a ransomware group.

1. Read the dossier in the [Knowledge Base](../features/knowledge-base.md) and note all aliases.
2. Search the names in [CTI Articles](../features/cti-articles.md) and open the original reports.
3. Use [Structured Intelligence](../features/cti-articles.md#structured-intelligence) to record actors, malware and techniques. Approve only what the quoted text says.
4. Look at claims and notes in [Ransomware Intelligence](../features/ransomware-intelligence.md).
5. Use [Country Threat Landscape](../features/country-threat-landscape.md) for regional context.
6. Separate in your notes what several independent sources report and what only one source says.

**Result:** a profile in which every statement has a source.

## Assess an organization

Example: you are responsible for the external systems of a company. Do this only for an organization that you may assess.

1. Create a profile in [Exposure Management](../features/exposure-management.md) with its domains and networks.
2. Import the inventory and decide which assets belong to the organization.
3. Run your own approved scanners outside MANTIS and import the results.
4. Choose **Refresh Analysis** and start with the findings marked Immediate.
5. If you have keys, run **Provider Checks** for your domains and review each observation.
6. Confirm or dismiss findings, assign an owner and a date.
7. After a fix, import a new scan and verify it before you resolve the finding.

![Exposure Management for the invented company Northwind Finance](../screenshots/exposure-management/dashboard.png)

**Result:** a list of reviewed findings with owners, and a record of what was not assessed.

## Write the report

1. Open the case and complete the summary, the techniques and the notes of the indicators.
2. Remove what you did not use, or mark it as unconfirmed.
3. Link the diagrams that you want in the report.
4. Choose **Generate Report**, select the sections and turn on **Defang network indicators**.
5. Edit the text. State what is observed, what you conclude from it, and how sure you are.
6. Check whether you may share the records. Commercial data and TLP marks limit this.
7. Export as Markdown, or print to PDF.

![Choosing the sections of a case report](../screenshots/investigation/case-report.png)

**Result:** a report that another analyst can check.
