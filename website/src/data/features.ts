export interface Feature {
  id: string;
  title: string;
  text: string;
  points?: string[];
  shot?: string;
  alt?: string;
  guide: string;
  also?: [string, string];
}

export interface Category {
  slug: string;
  title: string;
  summary: string;
  intro: string;
  note?: string;
  features: Feature[];
}

export const categories: Category[] = [
  {
    slug: 'investigation',
    title: 'Investigation',
    summary: 'Look up indicators across many sources and follow the infrastructure behind them.',
    intro: 'Start with an address, a domain, a URL or a hash. MANTIS asks the sources that you select and keeps the answer of each one apart.',
    features: [
      { id: 'ioc-search', title: 'IOC Search', text: 'Look up IP addresses, domains, URLs, file hashes and keywords in local feeds and external providers.', points: ['Each source shows its own records and dates', 'Failed sources are listed, so you know what is missing', 'Any value in a result can be the next search'], shot: 'investigation/ioc-search-results', alt: 'IOC Search with the list of providers and the records of one of them', guide: 'features/ioc-search.md' },
      { id: 'infra-search', title: 'Infra Search', text: 'Find servers that share a certificate, a favicon or another fingerprint with one you already know.', points: ['Shows for each host which value connects it', 'Marks shared services that connect unrelated customers', 'States the number of requests before it searches'], shot: 'investigation/infra-search-relationships', alt: 'Related hosts in Infra Search with the evidence for each host', guide: 'features/infra-search.md' },
      { id: 'opendir-hunt', title: 'OpenDir Hunt', text: 'Review open web directories that threat intelligence connects with attacks, and compare earlier checks. MANTIS lists names and does not download the files.', shot: 'investigation/opendir-hunt', alt: 'OpenDir Hunt with threat-related directories', guide: 'features/opendir-hunt.md' },
      { id: 'c2-tool-exposure', title: 'C2 & Tool Exposure', text: 'Check with search engines where the panels of known C2 frameworks and offensive tools were seen. The hosts themselves are not contacted.', shot: 'investigation/c2-tool-exposure', alt: 'C2 and Tool Exposure with a list of tools', guide: 'features/c2-and-tool-exposure.md' },
      { id: 'data-feeds', title: 'Data Feeds', text: 'Manage the reputation feeds that MANTIS keeps as local copies.', shot: 'investigation/data-feeds', alt: 'Data Feeds with the state of each feed', guide: 'features/data-feeds.md' },
    ],
  },
  {
    slug: 'threat-intelligence',
    title: 'Threat Intelligence',
    summary: 'Read, search and structure threat reports, ransomware claims and exploited vulnerabilities.',
    intro: 'Collect what others published, keep it searchable, and record the facts with the text they come from.',
    features: [
      { id: 'todays-intelligence', title: "Today's Intelligence", text: 'One page with exploited vulnerabilities, ransomware claims, breaches and new reports. Each priority lists its evidence.', shot: 'threat-intelligence/todays-intelligence', alt: "Today's Intelligence with headline numbers and priorities", guide: 'features/todays-intelligence.md' },
      { id: 'country-threat-landscape', title: 'Country Threat Landscape', text: 'What your collected reports say about a country or an industry. Targets, origin of actors and server locations stay separate.', shot: 'threat-intelligence/country-threat-landscape', alt: 'Dossier of a country with incidents and actors', guide: 'features/country-threat-landscape.md' },
      { id: 'cti-articles', title: 'CTI Articles and Structured Intelligence', text: 'A local library of threat reports. Actors, malware and techniques are proposed together with the quoted sentence, and count only after you approve them.', shot: 'threat-intelligence/structured-intelligence', alt: 'Structured Intelligence with proposals and the quoted text of the article', guide: 'features/cti-articles.md' },
      { id: 'ransomware', title: 'Ransomware Intelligence', text: 'Groups, claimed victims, regions, notes and wallets from public trackers. Victims are shown as claims, not as confirmed incidents.', shot: 'threat-intelligence/ransomware-overview', alt: 'Overview of ransomware claims in a period', guide: 'features/ransomware-intelligence.md' },
      { id: 'vulnerabilities', title: 'Vulnerability Intel', text: 'CVEs with public exploit code or known exploitation, with CVSS, EPSS, CISA KEV and references.', shot: 'threat-intelligence/vulnerability-intelligence', alt: 'List of vulnerabilities with severity and exploit information', guide: 'features/vulnerability-intelligence.md' },
      { id: 'knowledge-base', title: 'Knowledge Base', text: 'Profiles of threat actors, malware and tools from MISP Galaxy, Malpedia and other sources. Each record keeps its origin.', shot: 'knowledge-base/threat-actors', alt: 'Searchable list of threat actors', guide: 'features/knowledge-base.md' },
      { id: 'aof', title: 'AOF Intelligence and Malicious Packages', text: 'Published data about offensive tools with AI agents, and open-source packages that OSV reports as malicious.', shot: 'threat-intelligence/aof-intelligence', alt: 'AOF Intelligence overview', guide: 'features/aof-intelligence.md', also: ['Malicious Packages', 'features/malicious-packages.md'] },
    ],
  },
  {
    slug: 'malware-analysis',
    title: 'Malware Analysis',
    summary: 'Analyze files without running them, and compare samples with your own families.',
    intro: 'MANTIS reads static facts by itself and uses IDA Pro, Ghidra, ILSpyCmd or GoReSym for the code, if you have them.',
    note: 'Analysis is static. MANTIS has no sandbox of its own. AI and external services are optional and off until you select them.',
    features: [
      { id: 'analysis', title: 'Malware Analysis', text: 'Drop a file, choose the engine and get a report with functions, strings, imports and all files of the analysis.', points: ['Windows, Linux, macOS, Go and .NET files', 'Lists before the start what would leave your computer', 'Never shows a step as done when it has no result'], shot: 'malware-analysis/job-overview', alt: 'Overview of a finished analysis with findings and steps', guide: 'features/malware-analysis.md' },
      { id: 'reversing', title: 'Reverse Engineering Utilities', text: 'Read decompiled code and assembly with references and notes, export a workspace, or name the functions of an IDA database.', shot: 'malware-analysis/binary-reversing', alt: 'Binary Reversing with the functions and the decompiled code of a file', guide: 'features/reverse-engineering.md' },
      { id: 'similarity', title: 'Malware Similarity', text: 'Compare a sample with families that you built. The result shows the functions, strings and imports that match, and says when the evidence is thin.', shot: 'malware-analysis/similarity-overview', alt: 'Overview of malware families and comparisons', guide: 'features/malware-similarity.md' },
      { id: 'samples', title: 'Repository and Sample Downloader', text: 'Store samples with family, actor and tags. Check hashes at VirusTotal, MalwareBazaar or MalShare, and download from the first two with your own key.', shot: 'malware-analysis/sample-downloader', alt: 'Sample Downloader with the choice of repositories', guide: 'features/sample-downloader.md', also: ['Malware Repository', 'features/malware-repository.md'] },
    ],
  },
  {
    slug: 'hunting-and-detection',
    title: 'Hunting & Detection',
    summary: 'Find, convert and test Sigma rules, YARA rules and hunting queries.',
    intro: 'Search public rule collections, adapt what fits, and test it before you use it.',
    features: [
      { id: 'sigma', title: 'SIGMA', text: 'Search rules from SigmaHQ and other repositories, check the ATT&CK coverage and convert rules for Splunk, Sentinel, Defender, Elastic and other products.', shot: 'hunting-and-detection/sigma-rules', alt: 'Sigma rules with filters for severity and status', guide: 'features/sigma.md' },
      { id: 'mitre', title: 'ATT&CK coverage', text: 'See how many rules exist for each technique, and open them.', shot: 'hunting-and-detection/sigma-mitre', alt: 'Matrix of ATT&CK techniques with the number of Sigma rules', guide: 'features/sigma.md' },
      { id: 'yara', title: 'YARA', text: 'Search rule collections, scan files, and write and test your own rules. License and sharing level of each rule are shown.', shot: 'hunting-and-detection/yara-rules', alt: 'YARA rules explorer', guide: 'features/yara.md' },
      { id: 'library', title: 'Threat Hunting Library', text: 'Hunting queries from public repositories in one search, with their original source.', shot: 'hunting-and-detection/threat-hunting-library', alt: 'Filters of the Threat Hunting Library', guide: 'features/threat-hunting-library.md' },
      { id: 'stealer', title: 'Stealer Intelligence', text: 'Read infostealer logs that you may hold and find affected accounts of your domains. Passwords are encrypted and masked.', shot: 'hunting-and-detection/stealer-intelligence', alt: 'Stealer Intelligence with invented records', guide: 'features/stealer-intelligence.md' },
    ],
  },
  {
    slug: 'exposure-management',
    title: 'Asset & Exposure Management',
    summary: 'See which vulnerabilities, leaks and threats concern your own assets, and why.',
    intro: 'Compare an inventory and your own scan results with the intelligence in MANTIS. MANTIS does not scan and uses no AI for this.',
    note: 'The screenshots show Northwind Finance, an invented company. A result of zero never proves that an organization is secure.',
    features: [
      { id: 'dashboard', title: 'Dashboard', text: 'Open findings, urgent work and direct matches for one organization.', shot: 'exposure-management/dashboard', alt: 'Exposure Management dashboard of an invented company', guide: 'features/exposure-management.md' },
      { id: 'assets', title: 'Assets and ownership', text: 'Import an inventory, review suggestions and decide what belongs to the organization.', shot: 'exposure-management/assets', alt: 'Inventory with ownership, exposure and criticality', guide: 'features/exposure-management.md' },
      { id: 'findings', title: 'Findings and remediation', text: 'Import results of Nuclei, Nmap, SARIF tools and others. A finding stays open until somebody verified the fix.', shot: 'exposure-management/vulnerability-findings', alt: 'Findings with priority, state and owner', guide: 'features/exposure-management.md' },
      { id: 'observations', title: 'Provider checks', text: 'Ask leak and exposure services about your own approved assets. MANTIS keeps figures and dates, never leaked records or passwords.', shot: 'exposure-management/provider-observations', alt: 'Dated observations of external providers', guide: 'features/exposure-management.md' },
    ],
  },
  {
    slug: 'case-management',
    title: 'Case Management',
    summary: 'Keep indicators, samples, evidence and diagrams together, and write the report.',
    intro: 'A case holds what you decided to keep. Nothing is added to it without your click.',
    features: [
      { id: 'cases', title: 'Case Manager', text: 'Indicators, samples, ATT&CK techniques, evidence and activity of one investigation. The IOC Registry shows where an indicator appeared before.', shot: 'investigation/case-manager', alt: 'Evidence of a case in Case Manager', guide: 'features/case-manager.md' },
      { id: 'report', title: 'Reports', text: 'Select the sections, defang the indicators, edit the text and export it as Markdown or PDF.', shot: 'investigation/case-report', alt: 'Choosing the sections of a case report', guide: 'features/case-manager.md' },
      { id: 'evidence', title: 'Evidence Collection', text: 'Collect files from folders that you approved, with hashes, origin and history.', shot: 'investigation/evidence-collection', alt: 'Evidence Collection with files and their hashes', guide: 'features/opendir-hunt.md' },
    ],
  },
  {
    slug: 'monitoring',
    title: 'Monitoring',
    summary: 'Follow Telegram channels, X accounts and public breach reports.',
    intro: 'Watch the channels you selected and see what mentions your keywords. You use your own accounts and keys.',
    features: [
      { id: 'breaches', title: 'Breach Monitoring', text: 'Public breach reports, grouped by incident and marked as confirmed, reported or unverified, and the catalog of Have I Been Pwned.', shot: 'monitoring/breach-monitoring', alt: 'Breach reports grouped by incident', guide: 'features/breach-monitoring.md' },
      { id: 'telegram', title: 'Telegram', text: 'Read channels that you follow and filter messages that mention your targets.', shot: 'monitoring/telegram-monitoring', alt: 'Controls of the Telegram live feed', guide: 'features/telegram-monitoring.md' },
      { id: 'x', title: 'X Monitoring', text: 'Follow researchers and pick out indicators and CVEs from their posts.', shot: 'monitoring/x-monitoring', alt: 'Controls and collection status of X Monitoring', guide: 'features/x-monitoring.md' },
      { id: 'toolkit', title: 'Telegram Toolkit and Discord Intelligence', text: 'Preserve messages of a bot or server that malware used, with a token that you recovered and may investigate.', shot: 'specialized-tools/telegram-toolkit', alt: 'Telegram Toolkit', guide: 'features/telegram-toolkit.md', also: ['Discord Intelligence', 'features/discord-intelligence.md'] },
    ],
  },
  {
    slug: 'visualization',
    title: 'Visualization',
    summary: 'Draw diagrams, maps and charts for your report in the browser.',
    intro: 'Seven editors for reports and presentations. They work locally and send nothing to other services.',
    features: [
      { id: 'diagram', title: 'Diagram', text: 'Infrastructure, attack paths and relations between indicators.', shot: 'visualization/diagram', alt: 'Diagram editor with connected nodes', guide: 'features/visualization-tools.md' },
      { id: 'flow', title: 'Flow Chart', text: 'Steps and decisions of an intrusion or a response.', shot: 'visualization/flow-chart', alt: 'Flow chart editor', guide: 'features/visualization-tools.md' },
      { id: 'map', title: 'Map Chart', text: 'Color countries by a value from a table or CSV file.', shot: 'visualization/map-chart', alt: 'World map with colored countries', guide: 'features/visualization-tools.md' },
      { id: 'chart', title: 'Chart Creator', text: 'Charts from a small table. Mindmap, Mermaid Viewer and Markdown Viewer complete the set.', shot: 'visualization/chart-creator', alt: 'Chart Creator with a table and a chart', guide: 'features/visualization-tools.md' },
    ],
  },
  {
    slug: 'ai',
    title: 'AI & Agentic',
    summary: 'Optional help with summaries, drafts and evidence review. You choose the provider or a local model.',
    intro: 'MANTIS works completely without AI. If you use it, you see what is sent, and you decide what is kept.',
    note: 'Agentic AI is experimental. It was tested with invented evidence and a made-up model, not yet with a real one.',
    features: [
      { id: 'mantis-ai', title: 'MANTIS AI', text: 'Summarizes results, suggests next searches, drafts reports and helps with rules. It works with cloud providers and with local models.', points: ['You bring your own key and pay for its use', 'Records of commercial providers are held back', 'Answers can be wrong, so check them'], shot: 'settings/mantis-ai', alt: 'Settings of MANTIS AI', guide: 'features/mantis-ai.md' },
      { id: 'agentic', title: 'Agentic AI with Hermes (experimental)', text: 'Hands evidence that you ticked to a Hermes Agent on your side. You read the exact text before it is sent. Findings without valid evidence are marked and cannot be added to a case.', shot: 'malware-analysis/agentic-result', alt: 'Result of an agentic analysis with invented evidence', guide: 'features/agentic-ai.md' },
    ],
  },
];
