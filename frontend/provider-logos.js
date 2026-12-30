/**
 * The logo of each provider, for every page. The files are in assets/provider-logos, their origin is in SOURCES.md there.
 * A provider without an authentic logo is not listed, and the page shows its icon instead.
 */
(function () {
    'use strict';

    const BASE = 'assets/provider-logos/';
    // File -> every ID and name that the pages use for this provider, in lower case.
    const FILES = {
        'abuseipdb.png': ['abuseipdb'],
        'abusech.png': ['abuse.ch', 'abuse.ch threatfox', 'threatfox', 'urlhaus', 'malwarebazaar', 'yaraify'],
        'censys.png': ['censys', 'censys search'],
        'commoncrawl.png': ['commoncrawl', 'common crawl'],
        'crowdstrike.png': ['crowdstrike', 'crowdstrike_intel', 'crowdstrike falcon intelligence'],
        'crtsh.png': ['crtsh', 'crt.sh'],
        'dnsdumpster.png': ['dnsdumpster'],
        'driftnet.png': ['driftnet'],
        'etugen.png': ['etugen'],
        'fofa.png': ['fofa', 'fofa pro'],
        'gitguardian.png': ['gitguardian'],
        'github.svg': ['github', 'github token', 'github_repos', 'github intel sources'],
        'googleti.png': ['gti', 'google threat intelligence'],
        'grayhatwarfare.png': ['grayhatwarfare'],
        'greynoise.png': ['greynoise'],
        'hackcheck.png': ['hackcheck'],
        'hybridanalysis.png': ['hybrid-analysis', 'hybrid analysis'],
        'internetarchive.svg': ['archive', 'internet archive'],
        'intruder.png': ['intruder'],
        'kaspersky.png': ['tip', 'kaspersky', 'kaspersky tip'],
        'leakix.png': ['leakix'],
        'leaklookup.png': ['leak-lookup'],
        'leakradar.png': ['leakradar'],
        'malshare.png': ['malshare'],
        'malwarenews.png': ['malware_news', 'malware.news'],
        'misp.png': ['misp', 'misp_galaxy', 'misp galaxy', 'misp intelligence', 'misp instance'],
        'mwdb.png': ['mwdb'],
        'netapi.png': ['netapi'],
        'netlas.png': ['netlas', 'netlas.io'],
        'nvd.png': ['nvd'],
        'openphish.png': ['openphish'],
        'orkl.png': ['orkl', 'orkl cti'],
        'otx.png': ['alienvault', 'otx', 'alienvault otx'],
        'phishstats.png': ['phishstats'],
        'pulsedive.png': ['pulsedive'],
        'ransomlook.png': ['ransomlook'],
        'ransomwarelive.png': ['rwlive', 'ransomware.live', 'ransomware.live pro'],
        'recordedfuture.png': ['recorded_future', 'recorded_future_intel', 'recorded future'],
        'ripestat.png': ['ripe', 'ripestat'],
        'sansisc.png': ['sans', 'sans isc'],
        'securitytrails.png': ['securitytrails'],
        'shodan.png': ['shodan'],
        'silentpush.png': ['silentpush', 'silent push'],
        'snusbase.png': ['snusbase'],
        'telegram.svg': ['telegram'],
        'threatbook.png': ['threatbook', 'threatbook community'],
        'threatcluster.png': ['threatcluster'],
        'triage.png': ['triage', 'hatching triage'],
        'tweetfeed.png': ['tweetfeed'],
        'urlscan.png': ['urlscan', 'urlscan.io'],
        'validin.png': ['validin'],
        'virustotal.svg': ['virustotal', 'vt'],
        'vulncheck.png': ['vulncheck', 'vulncheck kev'],
        'x.svg': ['twitter', 'x_monitor', 'x / twitter'],
        'zoomeye.png': ['zoomeye'],
        // Providers of AI models
        'anthropic.svg': ['anthropic'],
        'antigravity.png': ['antigravity'],
        'azure.png': ['azure_openai'],
        'claude.svg': ['claude_code'],
        'deepseek.svg': ['deepseek'],
        'gemini.svg': ['gemini'],
        'githubcopilot.svg': ['copilot_cli'],
        'groq.png': ['groq'],
        'litellm.png': ['litellm'],
        'lmstudio.png': ['lmstudio'],
        'mistral.svg': ['mistral'],
        'ollama.svg': ['ollama'],
        'openai.png': ['openai', 'codex_cli', 'chatgpt_oauth'],
        'opencode.png': ['opencode'],
        'openrouter.svg': ['openrouter'],
        'together.png': ['together'],
        'xai.png': ['xai']
    };
    const BY_NAME = new Map(Object.entries(FILES).flatMap(([file, names]) => names.map(name => [name, file])));

    /** Address of the logo of a provider by its ID or name, or an empty text. */
    window.MantisLogoSrc = name => {
        const file = BY_NAME.get(String(name || '').trim().toLowerCase());
        return file ? BASE + file : '';
    };
})();
