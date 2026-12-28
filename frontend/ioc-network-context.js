/**
 * GreyNoise Community and SANS ISC results of an IOC lookup. Both describe observations of internet traffic.
 * Neither says by itself that an address or domain is malicious.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, list, plain, has, sentence } = window.IocVirusTotal.ui;

    const NONE = 'Not reported';
    const day = value => /^\d{4}-\d{2}-\d{2}/.test(value || '') ? String(value).slice(0, 10) : '';
    const stamp = value => { const t = typeof value === 'number' ? value : Date.parse(value || ''); return Number.isFinite(t) ? window.IocThreatFox.utc(new Date(t).toISOString()) : ''; };
    const yesNo = value => value === true ? 'Yes' : value === false ? 'No' : NONE;
    const number = value => typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString() : NONE;
    const link = (url, host) => { const safe = M.safeUrl(url || ''); try { return safe && new URL(safe).hostname.endsWith(host) ? safe : ''; } catch { return ''; } };
    const actions = (source, url, label) => `<div class="vtr-rel-head aip-period"><button type="button" class="sigma-btn-secondary hd-small" data-net-case="${source}">${icon('add')} Add to Case</button>
        ${url ? `<a class="sigma-btn-secondary hd-small" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open in ${label}</a>` : ''}</div>`;
    const card = (title, symbol, html) => ({ title, icon: symbol, html: `<div class="vtr vt-details-grid">${html}</div>` });

    // ---- GreyNoise ----
    const CLASS = { malicious: 'high', suspicious: 'medium', benign: 'valid' };
    const nameOf = d => has(d.name) && !/^unknown$/i.test(d.name) ? d.name : '';
    const classOf = d => has(d.classification) ? { html: M.badge(CLASS[String(d.classification).toLowerCase()] || 'neutral', sentence(d.classification), 'Classification by GreyNoise') } : NONE;

    /** Earlier versions saved answers without a record too. They have no match in either dataset. */
    function greynoise(d, { at }) {
        if (d.noise !== true && d.riot !== true && !has(d.classification)) return [];
        const url = link(d.link, 'greynoise.io'), name = nameOf(d);
        return [card('GreyNoise Overview', 'description', `${rows([['Provider classification', classOf(d)], ['Scanner activity', d.noise === true ? 'Observed' : d.noise === false ? 'Not observed' : NONE], ['Known business service', yesNo(d.riot)], ['Last observed', day(d.last_seen) || NONE]])}
                <p class="vtr-note">The classification is GreyNoise's own and not a MANTIS verdict.</p>${actions('greynoise', url, 'GreyNoise')}`),
            ...(d.noise === true ? [card('Internet Scanner Intelligence', 'radar', `${rows([['Observed scanning', 'Yes, in the last 90 days'], ['Classification', classOf(d)], [d.riot === true ? 'Name reported by GreyNoise' : 'Reported actor', name || 'Not identified'], ['Last observed', day(d.last_seen) || NONE]])}
                <p class="vtr-note">GreyNoise sensors saw this address scan the internet in the 90 days before the lookup. Research projects and search engines scan too, so scanning alone is not malicious.</p>`)] : []),
            ...(d.riot === true ? [card('Business Services Intelligence', 'domain', `${rows([[d.noise === true ? 'Name reported by GreyNoise' : 'Organization or service', name || NONE], ['Dataset', 'Business services (RIOT)']])}
                <p class="vtr-note">The address belongs to a service that businesses commonly use. ${d.noise === true ? 'It is in both datasets, and GreyNoise sends only one name for them. ' : ''}This does not guarantee that its traffic is safe.</p>`)] : []),
            card('Additional Metadata', 'data_object', `${rows([['Collected by MANTIS', stamp(d.collected_at || at)], ['Response status', d.http_status ? `HTTP ${d.http_status}` : ''], ['Provider message', d.message || ''], ['API', d.api_version || ''], ['Access', d.access || '']])}`)];
    }

    // ---- SANS ISC ----
    const WEB = { count: 'Web requests', avgauthors: 'Average reporting sensors a day', avgurls: 'Average URLs a day', avguser_agents: 'Average user agents a day', firstseen: 'First observed', lastseen: 'Last observed' };
    const SSH = { attempts: 'Login attempts', usernames: 'User names tried', passwords: 'Passwords tried', start: 'First observed', end: 'Last observed' };
    const RANK = { lastrank: 'Last rank', domains: 'Domains', firstseen: 'First listed', lastseen: 'Last listed', hostname: 'Host name' };
    const facts = (object, names) => Object.entries(plain(object)).filter(([, v]) => has(v) && typeof v !== 'object').map(([k, v]) => [names[k] || sentence(k), typeof v === 'number' ? v.toLocaleString() : String(v)]);
    /** Answers saved before the provider was reworked have fewer fields; "attacks" was the number of targets there too. */
    const sansOf = d => ({ ...d, feeds: list(d.threat_feeds).filter(f => f && f.name), observed: typeof d.packets === 'number' || typeof d.attacks === 'number' && d.attacks > 0 });

    function sansIp(d, at) {
        const s = sansOf(d), extra = [['SSH honeypot', facts(s.ssh, SSH)], ['Web honeypot', facts(s.weblogs, WEB)], ['Former web ranking', facts(s.ranking, RANK)]].filter(([, r]) => r.length);
        if (!s.observed && !s.feeds.length && !extra.length && !has(s.asn) && !has(s.network) && !has(s.comment)) return [];
        const url = `https://isc.sans.edu/ipinfo/${encodeURIComponent(s.ip || '')}`;
        return [card('SANS ISC Overview', 'description', `${rows([['Reported packets', s.observed ? number(s.packets) : 'No reports'], ['Distinct targets', s.observed ? number(s.attacks) : ''], ['First observed', day(s.first_seen)], ['Last observed', day(s.last_seen)], ['Updated by SANS ISC', s.updated || ''], ['Collected by MANTIS', stamp(s.collected_at || at)]])}
                <p class="vtr-note">${s.observed ? 'DShield sensors and firewalls reported these packets. Reports are not filtered, can include false positives, and the dates can be old.' : 'DShield has no firewall reports for this address. What follows is context only and does not show that the address is safe.'}</p>${actions('sans', url, 'SANS ISC')}`),
            card('Network Context', 'lan', rows([['ASN', has(s.asn) ? `AS${String(s.asn).replace(/^AS/i, '')}` : NONE, true], ['Network organization', s.asname || NONE], ['Country', s.country || NONE], ['Network range', s.network || NONE, true], ['Addresses in the ASN', typeof s.as_size === 'number' ? s.as_size.toLocaleString() : ''], ['Abuse contact', s.abuse_contact ? 'Listed in the technical data' : '']])),
            ...(s.feeds.length ? [card('Threat Feed Associations', 'list_alt', `${table(['Feed', 'First observed', 'Last observed'], s.feeds.map(f => `<tr><td>${esc(f.name)}</td><td>${esc(day(f.first_seen) || NONE)}</td><td>${esc(day(f.last_seen) || NONE)}</td></tr>`).join(''))}
                <p class="vtr-note">SANS ISC repeats lists of other publishers. Some name research scanners or public services, and MANTIS may already have the same list under Reputation Feeds, so an entry is not independent confirmation.</p>`)] : []),
            ...(has(s.comment) || extra.length ? [card('Additional Details', 'data_object', `${has(s.comment) ? rows([['Comment from SANS ISC', s.comment]]) : ''}${extra.map(([title, r]) => more(title, rows(r))).join('')}`)] : [])];
    }
    function sansDomain(d, at) {
        if (!day(d.first_observed)) return [];
        const collected = d.collected_at || at, age = Math.floor((new Date(collected || Date.now()) - Date.parse(day(d.first_observed))) / 864e5);
        return [card('Domain First Observed', 'history', `${rows([['Domain', d.domain, true], ['First observed', day(d.first_observed)], ['Observation age', age >= 0 ? `${age.toLocaleString()} day${age === 1 ? '' : 's'}` : ''], ['Collected by MANTIS', stamp(collected)], ['Source', 'SANS Internet Storm Center']])}
                <p class="vtr-note">This is when SANS ISC first saw the domain, not when it was registered. A recently observed domain is not automatically malicious.</p>${actions('sans', '', '')}`),
            card('Additional Details', 'data_object', `${rows([['Record updated by SANS ISC', d.updated || ''], ['Address at that time', d.resolved_ip || '', true], ['Resolution at that time', d.resolution || '']])}`)];
    }
    const sans = (d, { at }) => d.kind === 'domain' ? sansDomain(d, at) : sansIp(d, at);

    // ---- Case Manager ----
    function snapshotOf(source, d) {
        if (source === 'greynoise') return { title: 'GreyNoise Community record', url: link(d.link, 'greynoise.io'), facts: [['Classification', d.classification], ['Scanner activity', d.noise === true ? 'Observed' : d.noise === false ? 'Not observed' : ''], ['Known business service', yesNo(d.riot)], ['Name', nameOf(d)], ['Last observed', d.last_seen]] };
        if (d.kind === 'domain') return { title: 'SANS ISC first observation', url: '', facts: [['Domain', d.domain], ['First observed by SANS ISC', d.first_observed]] };
        const s = sansOf(d);
        return { title: 'SANS ISC address summary', url: `https://isc.sans.edu/ipinfo/${encodeURIComponent(s.ip || '')}`, facts: [['Reported packets', s.packets], ['Distinct targets', s.observed ? s.attacks : ''], ['First observed', s.first_seen], ['Last observed', s.last_seen], ['ASN', s.asn], ['Network organization', s.asname], ['Country', s.country], ['Network range', s.network], ['Threat feeds', s.feeds.map(f => `${f.name} (${f.first_seen || '?'} to ${f.last_seen || '?'})`).join(', ')]] };
    }
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-net-case]');
        if (!button) return;
        const source = button.dataset.netCase, run = window.IocSearch.runFor(button.closest('.result-block')), data = run.results[source], T = window.CaseTools;
        const { title, url, facts: pairs } = snapshotOf(source, data), at = data.collected_at || run.sources.get(source)?.at;
        T.addToCase({ open: 'indicators', items: [T.iocItem(run.indicator, 'A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.'),
            T.evidenceItem({ kind: 'intelligence', title: `${title}: ${run.indicator}`, source: source === 'sans' ? 'SANS ISC' : 'GreyNoise', record_id: `${source}:${run.indicator}`, url, published_at: '', collected_at: at ? new Date(at).toISOString() : undefined,
                snapshot: Object.fromEntries(pairs.filter(([, v]) => has(v)).map(([k, v]) => [k, String(v).slice(0, 1000)])) })] });
    });

    window.IocNetworkContext = { greynoise, sans };
})();
