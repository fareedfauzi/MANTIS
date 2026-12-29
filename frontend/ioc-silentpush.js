/**
 * Silent Push results of an address, domain or infrastructure search. The shared table parts are in ioc-observations.js.
 * Everything shown is already loaded. Lookups saved by older versions hold more kinds of records, which are shown as well.
 */
(() => {
    const O = window.IocObservations, M = window.MantisUtils, esc = M.escapeHtml, { rows, more, table, copyBtn, list, plain, has, count } = window.IocVirusTotal.ui;
    const text = v => O.flat(v).slice(0, 500), yes = v => v === true || v === 1;
    const number = v => typeof v === 'number' ? v : typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v.trim()) ? Number(v) : null;
    /** Older lookups saved days as 20260131. */
    const time = v => { const m = /^((?:19|20)\d\d)(\d\d)(\d\d)$/.exec(text(v)); return m ? `${m[1]}-${m[2]}-${m[3]}` : O.time(v); };
    const cell = v => esc(v) || O.muted('Not stated');
    const labelled = value => Object.entries(plain(value)).map(([k, v]) => [k.replace(/^sp_/, '').replace(/_/g, ' ').replace(/^./, c => c.toUpperCase()), typeof v === 'boolean' ? (v ? 'Yes' : 'No') : text(v)]);

    /** The enrichment of an older lookup. Its risk score was read only for addresses, the saved answer of Silent Push also holds the one of a domain. */
    function older(norm, data) {
        const e = { ...plain(norm.summary), ...plain(norm.enrichment) }, answer = plain(plain(plain(data.data).enrich).response), info = { ...plain(answer.domaininfo), ...plain(norm.domain_info).domaininfo, ...plain(norm.domain_info) }, place = plain(e.location), flags = plain(e.ip_flags);
        const score = number(e.risk_score) ?? number(answer.sp_risk_score);
        return { ...e, asn: O.asn(text(e.asn)), risk_score: score, risk_decider: text(plain(e.risk_explanation).sp_risk_score_decider) || text(plain(answer.sp_risk_score_explain).sp_risk_score_decider), scores: number(e.reputation_score) === null ? [] : [{ name: 'Reputation', value: number(e.reputation_score) }],
            country_name: text(e.country_name) || text(place.country_name), registrar: text(e.registrar) || text(info.registrar), registered: text(info.whois_created_date), first_seen: text(e.first_seen) || text(info.first_seen), last_seen: text(e.last_seen) || text(info.last_seen),
            nameservers: list(e.nameservers).map(n => ({ host: text(n) })).filter(n => n.host), tags: [...list(e.proxy_tags), ...list(e.listings)].map(text).filter(Boolean),
            flags: Object.fromEntries([['Proxy', 'is_proxy'], ['VPN', 'is_vpn'], ['Sinkhole', 'is_sinkhole']].filter(([, k]) => typeof flags[k] === 'boolean').map(([n, k]) => [n, flags[k]])) };
    }

    function overview(data, norm, e, issues) {
        const search = !Object.keys(e).length, score = number(e.risk_score), hits = list(norm.domain_search).length + list(norm.scan_data).length;
        return `${rows([[search ? 'Search' : 'Indicator', norm.indicator || data.indicator, true], ...(search ? [['Loaded records', String(hits)]] : [
            ['Risk score by Silent Push', score === null ? 'Not stated' : { html: `<b>${esc(String(score))}</b> of 100` }], ['Decided by', text(e.risk_decider).replace(/_/g, ' ')],
            ['First seen', time(e.first_seen)], ['Last seen', time(e.last_seen)], ['Data of', time(e.data_date)]]), ['Collected by MANTIS', O.collected(data)]])}
            ${search ? '' : O.note(`The score is the assessment of Silent Push, where 100 is the highest risk. It does not show that the indicator is malicious.${score === 0 ? ' Silent Push also gives 0 to known benign, parked, expired and sinkholed indicators.' : ''}`)}
            ${issues.length ? O.note(`${count(issues.length, 'part')} of this lookup could not be loaded. See Provider Access & Errors.`) : ''}${data.unread ? O.note(`${count(data.unread, 'record')} could not be read and ${data.unread === 1 ? 'is' : 'are'} not shown.`) : ''}`;
    }
    function risk(e) {
        const scores = list(e.scores).filter(s => number(s?.value) !== null);
        return !scores.length ? '' : table(['Part of the assessment', 'Value', 'Explanation'], scores.map(s => {
            const why = labelled(s.explanation);
            return `<tr><td class="shx-wide">${esc(text(s.name))}</td><td>${esc(String(s.value))}</td><td class="shx-wide">${why.length ? more('Details', rows(why)) : O.muted('None sent')}</td></tr>`;
        }).join('')) + O.note('These values come from Silent Push and are not checked by MANTIS. Except for ranks and probabilities, a higher value means more risk.');
    }
    const days = v => number(v) === null ? '' : count(number(v), 'day');
    const network = e => rows([['ASN', e.asn ? { html: O.pivot(e.asn, 'infra') } : '', true], ['Organization', text(e.asname)], ['ASN rank', number(e.asn_rank)], ['ASN allocated', time(e.asn_allocated)], ['ASN age', days(e.asn_age_days)],
        ['Subnet', text(e.subnet), true], ['Subnet allocated', time(e.subnet_allocated)], ['Subnet age', days(e.subnet_age_days)], ['Reverse DNS', e.ptr ? { html: O.pivot(text(e.ptr), 'domain') } : '', true], ['Domains on the address', number(e.density)],
        ['Location by IP address', text(e.country_name) || text(e.country_code) || text(e.continent) ? { html: [M.country(text(e.country_name), text(e.country_code)), esc(text(e.continent))].filter(Boolean).join(', ') } : ''], ['IP diversity', number(e.ip_diversity)], ['ASN diversity', number(e.asn_diversity)]]);
    function registration(e) {
        const servers = list(e.nameservers).filter(s => s?.host);
        return `${rows([['Registrar', text(e.registrar)], ['Registered', time(e.registered)], ['Age of the registration', days(e.registration_age_days)], ['Zone', text(e.zone), true], ['Popularity rank', number(e.popularity_rank)]])}
            ${O.folded(['Name server', 'Reputation', 'Domains', 'Listed domains'], servers, s => `<tr><td class="shx-wide vtr-mono">${O.pivot(text(s.host), 'domain')}</td>${['reputation', 'domains', 'listed'].map(k => `<td>${cell(has(s[k]) ? String(s[k]) : '')}</td>`).join('')}</tr>`, 'name servers')}`;
    }
    function flags(e) {
        const stated = Object.entries(plain(e.flags)), tags = O.uniq(list(e.tags).map(text));
        const set = stated.filter(([, v]) => yes(v)).map(([k]) => k), not = stated.filter(([, v]) => !yes(v)).map(([k]) => k);
        return !stated.length && !tags.length && !e.benign_actor ? '' : rows([['Stated by Silent Push', set.length ? { html: set.map(k => M.badge('neutral', k)).join(' ') } : stated.length ? 'None of the checked flags' : ''], ['Checked and not set', not.join(', ')], ['Tags', tags.join(', ')], ['Known operator', text(e.benign_actor)]]);
    }
    const title = (name, body) => body ? `<h5 class="shx-head">${name}</h5>${body}` : '';
    const isIp = v => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (/^[\da-f:.]+$/i.test(v) && v.split(':').length > 2);
    const linked = v => O.pivot(text(v), isIp(text(v)) ? 'ip' : /^[\w*.-]+\.[a-z][\w-]+\.?$/i.test(text(v)) ? 'domain' : 'infra');
    function history(norm, e) {
        const dns = [...list(norm.padns), ...list(norm.padns_forward), ...list(norm.padns_reverse)], scan = plain(e.scan), where = r => `<td class="obx-host vtr-mono">${linked(r.host || r.ip) || cell('')}${r.host && r.ip ? `<small>${O.pivot(r.ip, 'ip')}</small>` : ''}</td>`, seen = r => `<td class="shx-time">${cell(time(r.observed_at))}</td>`;
        const tableOf = (heads, items, row, many) => O.folded(heads, list(items).filter(i => i && typeof i === 'object'), row, many);
        const pages = [...list(scan.html), ...list(scan.headers)], marks = [...list(scan.favicon).map(r => ({ ...r, kind: 'Favicon MD5', value: r.md5 || r.mmh3 })), ...list(scan.jarm).map(r => ({ ...r, kind: 'JARM', value: r.jarm }))].filter(r => r.value);
        return title('Passive DNS', tableOf(['Name', 'Type', 'Value', 'First seen', 'Last seen'], dns, r => `<tr><td class="obx-host vtr-mono">${linked(r.query)}</td><td>${esc(text(r.record))}</td><td class="shx-wide vtr-mono">${linked(r.value)}</td><td class="shx-time">${cell(time(r.first_seen))}</td><td class="shx-time">${cell(time(r.last_seen))}</td></tr>`, 'records'))
            + title('Domains', tableOf(['Domain', 'Network', 'Registrar', 'First seen', 'Last seen'], norm.domain_search, r => `<tr><td class="shx-wide vtr-mono">${O.pivot(text(r.domain), 'domain')}</td><td>${cell([O.asn(text(r.asn)), text(r.asname)].filter(Boolean).join(' '))}</td><td>${cell(text(r.registrar))}</td><td class="shx-time">${cell(time(r.first_seen))}</td><td class="shx-time">${cell(time(r.last_seen))}</td></tr>`, 'domains'))
            + title('Scan records', tableOf(['Host', 'Page', 'Certificate', 'Observed'], norm.scan_data, r => `<tr><td class="obx-host vtr-mono">${linked(r.domain || r.ip || r.url)}${r.ip && r.domain ? `<small>${O.pivot(text(r.ip), 'ip')}</small>` : ''}${r.port ? `<small>Port ${esc(text(r.port))}</small>` : ''}</td>
                <td class="shx-wide">${cell(text(r.title))}${more('Details', rows([['Address', text(r.url), true], ['HTTP status', text(r.response)], ['Server', text(r.server)], ['Source', text(r.datasource)], ['Favicon MurmurHash3', text(r.favicon_murmur3), true], ['Favicon MD5', text(r.favicon_md5), true], ['Page SHA-256', text(r.body_sha256), true], ['JARM', text(r.jarm), true]]) || O.muted('None'))}</td>
                <td>${cell(text(r.ssl_subject))}${r.ssl_issuer ? `<small>Issuer: ${esc(text(r.ssl_issuer))}</small>` : ''}</td><td class="shx-time">${cell(time(r.scan_date))}</td></tr>`, 'records'))
            + title('Pages', tableOf(['Host', 'Title', 'Server', 'Status', 'Observed'], pages, r => `<tr>${where(r)}<td class="shx-wide">${cell(text(r.title))}</td><td>${cell(text(r.server))}</td><td>${cell(text(r.status))}</td>${seen(r)}</tr>`, 'pages'))
            + title('Certificates', tableOf(['Subject', 'Issuer', 'Valid', 'Host', 'Observed'], scan.certificates, r => `<tr><td class="shx-wide">${cell(text(r.subject))}${more('Details', rows([['SHA-1', r.sha1 ? { html: `${esc(text(r.sha1))} ${copyBtn(text(r.sha1), 'SHA-1')}` } : '', true], ['Names', { html: O.some(list(r.names).map(n => esc(text(n))), 50) || 'Not stated' }]]))}</td><td>${cell(text(r.issuer))}</td><td class="shx-time">${esc(time(r.valid_from)) || 'Not stated'}<br>to ${esc(time(r.valid_to)) || 'not stated'}</td>${where(r)}${seen(r)}</tr>`, 'certificates'))
            + title('Fingerprints', tableOf(['Host', 'Type', 'Value', 'Observed'], marks, r => `<tr>${where(r)}<td>${r.kind}</td><td class="shx-wide vtr-mono">${esc(text(r.value))} ${copyBtn(text(r.value), r.kind)}</td>${seen(r)}</tr>`, 'fingerprints'));
    }

    // ---- Errors ----
    const PART = { padns_forward: 'Passive DNS', padns_reverse: 'Passive DNS', domain_search: 'Domain search', scan_data: 'Scan data', domaininfo: 'Registration data', enrich: 'Enrichment', osint_history: 'Source lists', dns_history: 'DNS history' };
    /** The errors of older lookups are the text of the provider. They get a sentence, and the text moves to the details. */
    function problem(item, label) {
        const message = text(item.message) || text(item.error), part = text(item.endpoint) || text(item.section) || text(item.path), name = PART[part] || part.replace(/[_-]/g, ' ').replace(/^./, c => c.toUpperCase());
        const own = item.error_code || message.startsWith(`${label} `), low = message.toLowerCase();
        const sentence = own ? message : /permission|forbidden|entitlement|40[13]/.test(low) ? `${label} denied access. The account may not perform this action.` : /quota|rate.?limit|429/.test(low) ? `${label} refused the request because of a rate limit or quota.` : /time.?out/.test(low) ? `${label} did not answer in time.` : `${label} could not answer this part of the lookup.`;
        return { name, sentence, detail: text(item.detail) || (own ? '' : message), code: text(item.error_code), status: text(item.http_status), wait: number(item.retry_after) };
    }
    const errors = (items, label) => !items.length ? '' : table(['Part', 'What happened'], items.map(item => {
        const p = problem(plain(item), label), facts = rows([['Answer of the provider', p.detail, true], ['HTTP status', p.status, true], ['Error type', p.code.replace(/_/g, ' ')], ['Wait before a new request', p.wait ? count(p.wait, 'second') : '']]);
        return `<tr><td>${cell(p.name || 'Lookup')}</td><td class="shx-wide">${esc(p.sentence)}${facts ? more('Technical details', facts) : ''}</td></tr>`;
    }).join('')) + O.note('A part that failed is unknown. It does not mean that there are no records. MANTIS does not repeat a failed request.');

    function sections(data) {
        const source = plain(data), norm = plain(source.normalized), issues = list(source.provider_errors);
        const wrap = parts => parts.filter(([, , body]) => body.trim()).map(([name, icon, body]) => ({ title: name, icon, html: `<div class="vtr shx obx" data-ai-withheld>${body}</div>` }));
        if (source.error) return wrap([['Provider Access & Errors', 'warning', errors([source], 'Silent Push')]]);
        const legacy = 'summary' in norm || 'padns_forward' in norm, e = legacy ? older(norm, source) : plain(norm.enrichment), past = history(norm, e);
        const parts = [['Risk Explanation & Reputation', 'shield', risk(e)], ['Network & Organization', 'hub', network(e)], ['Domain Registration & WHOIS', 'description', registration(e)], ['Infrastructure Tags & Flags', 'label', flags(e)], ['Historical Passive DNS & Scan Metadata', 'history', past && past + O.note('Historical observations. They do not show the current state.')]];
        if (!issues.length && number(e.risk_score) === null && !parts.some(([, , body]) => body.trim())) return [];
        return wrap([['Overview', 'public', overview(source, norm, e, issues)], ...parts, ['Provider Access & Errors', 'warning', errors(issues, 'Silent Push')]]);
    }
    window.IocSilentPush = { sections, errors };
})();
