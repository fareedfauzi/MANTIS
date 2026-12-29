# CTI Articles

CTI Articles is a local library of threat intelligence articles from RSS feeds and vendors, with the indicators, CVEs and techniques they mention.

![CTI Articles](../screenshots/threat-intelligence/cti-articles.jpg)

## How to use

1. Open **Threat Intelligence > CTI Articles**.
2. Choose **Collect Articles** to read the enabled feeds.
3. Search titles, malware, CVEs and indicators, or filter by publisher, category and period. **Has IOCs**, **Has CVEs** and **Has ATT&CK** narrow the list.
4. Open an article. **Indicators** lists what the text reports, apart from links that it only cites.
5. Save the article, or add it to a case.

General news and repeated stories are hidden. **Include other topics** shows them.

**Sources** lists the feeds with their state. If a publisher does not allow automated reading, MANTIS stops asking and shows only the summary of the feed. Deleting a source also deletes its articles.

## Other views

- **Malware.news** shows a public collection of malware research.
- **Kaspersky TIP Reports** appears with a Kaspersky key and lists the reports of your subscription. Files are requested only after you confirm, because they can count toward your quota.
- **Enterprise Reports** appears after you set up an [enterprise provider](../integrations/enterprise-intelligence.md). It lists titles, dates and links. The text stays at the provider.

![Enterprise Reports with invented records](../screenshots/threat-intelligence/enterprise-reports.png)

## Structured Intelligence

Structured Intelligence proposes actors, malware, victims, techniques and relations from an article. Each proposal shows the words of the article it comes from. Nothing is used elsewhere until a person approved it.

![Structured Intelligence with the quoted text](../screenshots/threat-intelligence/structured-intelligence.png)

1. Open an article and go to **Structured Intelligence**.
2. Start the extraction. It needs [MANTIS AI](mantis-ai.md), and article text is sent only for sites listed in `MANTIS_AI_ARTICLE_DOMAINS`.
3. Compare each proposal with the quote. Correct it if needed, then choose **Approve** or **Reject**.
4. Link approved records to the Knowledge Base, or add them to a case.

Approved records appear in the Knowledge Base, Country Threat Landscape and Vulnerability Intel. **Revoke** removes an approval later.

## AI Summary

**AI Summary** shortens a long article. Check it against the original text before you quote it.

## Problems

| Problem | Check |
| --- | --- |
| No articles | Choose **Collect Articles**, then look at **Sources** |
| Only a short text | The publisher does not allow the full article, or the page could not be read. Open the original |
