# Case Manager

Case Manager keeps an investigation in one place: indicators, samples, techniques, evidence, notes and a report. Other pages add to a case only when you choose **Add to Case**.

![The evidence of a case in Case Manager](../screenshots/investigation/case-manager.png)

## How to use

1. Open **Investigation > Case Manager** and choose **New Case**.
2. Give it a name and a short description of the question you want to answer.
3. Add records from other pages with **Add to Case**, or add indicators by hand.
4. Work through the tabs:

| Tab | Content |
| --- | --- |
| Overview | Status, summary and related cases |
| Indicators | Indicators with assessment and a note for this case |
| Samples | Files from the Malware Repository and analyses |
| TTPs | MITRE ATT&CK techniques |
| Evidence | Records from other pages, with source and time |
| Attribution | Agentic Threat Attribution, optional and [experimental](agentic-ai.md) |
| Visualizations | Diagrams and charts that you linked |
| Activity | Who changed what |

5. Choose **Generate Report** when the case is ready.

Enterprise records are saved as a reference. MANTIS adds their assessment only after you confirm that your license allows it.

## IOC Registry

The **IOC Registry** tab lists the indicators of all cases. An indicator exists once and can belong to several cases, so you can see that it appeared before.

- Assessment and description belong to the shared indicator and change everywhere.
- The context note belongs to one case.
- A bulk import checks the entries before it saves them.

## Reports

![Choosing the sections of a report](../screenshots/investigation/case-report.png)

1. Choose **Generate Report** and select the sections. **Defang network indicators** is useful for reports that you send by email.
2. Edit the Markdown text. **Preview** shows the result.
3. **Draft Summary with AI** is optional and asks before it sends case text to your provider.
4. Use **Copy**, **Download Markdown**, or **Print or Save as PDF**.

## On a Team Server

All analysts can view and edit cases. Only administrators can delete cases and shared indicators permanently. A visualization stays private until its owner links it to a case.

## Related features

- [Reporting workflow](../workflows/investigation.md#write-the-report)
- [Visualization Tools](visualization-tools.md)
