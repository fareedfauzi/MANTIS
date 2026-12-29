/**
 * Pulsedive results of an indicator lookup. Properties are dated observations: repeated and conflicting values stay separate.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, copyBtn, external, list, plain, has, count, sentence, readable } = window.IocVirusTotal.ui;
    const { utc } = window.IocThreatFox;

    const stamp = value => { const text = utc(value); return text && !/UTC$/.test(text) && /^\d\d \w{3} \d{4}/.test(text) ? `${text} UTC` : text; };  // Pulsedive documents its stamp_ fields as UTC
    const RISK = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', 'very low': 'low', none: 'neutral', unknown: 'neutral', retired: 'neutral' };
    const risk = value => value ? { html: M.badge(RISK[String(value).toLowerCase()] || 'neutral', sentence(value)) } : '';
    const na = '<span class="vtr-na">Not reported</span>';
    const flag = value => ['1', 'true', 'retired'].includes(String(value).toLowerCase());

    // ---- Properties ----
    const CATEGORIES = [['geo', 'Geolocation and Network'], ['whois', 'WHOIS and Registration'], ['dns', 'DNS Observations'], ['http', 'HTTP Observations'], ['ssl', 'SSL/TLS Certificates']];
    const LABELS = { countrycode: 'Country code', asn: 'ASN', org: 'Organization', isp: 'ISP', zip: 'Postal code', a: 'A', aaaa: 'AAAA', mx: 'MX', ns: 'NS', txt: 'TXT', soa: 'SOA', cname: 'CNAME', ptr: 'PTR', code: 'Status code', 'content-type': 'Content type', gdpr: 'GDPR' };
    const labelOf = name => LABELS[String(name).toLowerCase()] || sentence(name);
    const textOf = value => value === null || value === undefined ? '' : typeof value === 'object' ? JSON.stringify(value) : String(value);
    const flagOf = value => value === null || value === undefined || value === '' ? null : ['1', 'true'].includes(String(value).toLowerCase());

    /** One record per observed value: { category, name, value, seen, latest }. `latest` is null when Pulsedive sent no flag. */
    function recordsFrom(source, out = []) {
        for (const [category, content] of Object.entries(plain(source))) {
            if (['rate_limit', 'error', 'message', 'data', 'success'].includes(category) || content === null || content === undefined) continue;
            const add = (name, value, seen = '', latest = null, pid = null) => {
                if (Array.isArray(value)) return value.forEach(v => add(name, v, seen, latest, pid));
                if (has(value) && !(typeof value === 'object' && !Object.keys(value).length)) out.push({ category, name: String(name).replace(/^\+\+/, ''), value: textOf(value), seen: seen || '', latest, pid });
            };
            if (Array.isArray(content)) content.forEach(item => item && typeof item === 'object' && has(item.name) ? add(item.name, item.value, item.stamp_seen, flagOf(item.latest), item.pid ?? null) : add(category, item));
            else if (typeof content === 'object') Object.entries(content).forEach(([name, value]) => add(name, value));
            else add(category, content);
        }
        return out;
    }
    /** All property records of a lookup, also from responses saved before the normalization kept them apart. */
    function propertiesOf(data) {
        const details = plain(data.details), dated = recordsFrom(plain(details.properties).properties), old = recordsFrom(plain(details.history).properties);
        // Without a flag the default answer holds recent data, and the history answer holds earlier scans.
        dated.forEach(r => { r.current = r.latest !== false; });
        old.forEach(r => { r.current = r.latest === true; });
        const all = [...dated, ...old], seen = new Set();
        const unique = all.filter(r => { const key = r.pid !== null ? `pid:${r.pid}:${r.value}` : JSON.stringify([r.category, r.name, r.value, r.seen]); return !seen.has(key) && seen.add(key); });
        if (unique.length) return unique;
        return recordsFrom(plain(data.indicator).properties).map(r => ({ ...r, current: true }));
    }
    const bySeen = (a, b) => String(b.seen).localeCompare(String(a.seen));
    function valueCell(value) {
        return value.length > 220 ? `<details class="pdr-long"><summary><code>${esc(value.slice(0, 160))}...</code></summary><code>${esc(value)}</code></details>` : `<span class="tfx-value"><code>${esc(value)}</code>${value.length > 24 ? copyBtn(value, 'value') : ''}</span>`;
    }
    function propertyTable(records, history) {
        const groups = new Map();
        records.forEach(r => groups.set(r.name, [...(groups.get(r.name) || []), r]));
        const dated = records.some(r => r.seen), out = [];
        for (const [name, items] of groups) [...items].sort(bySeen).forEach((r, i) => out.push(`<tr><td>${i ? `<span class="vtr-na">${esc(labelOf(name))}</span>` : esc(labelOf(name))}${!i && items.length > 1 ? ` <small>${items.length} values</small>` : ''}</td><td>${/^country/i.test(name) ? M.country(r.value) : valueCell(r.value)}</td>${dated ? `<td>${esc(stamp(r.seen)) || na}${!history && r.latest === null ? ' <small title="Pulsedive did not mark this value as latest or historical">not marked</small>' : ''}</td>` : ''}</tr>`));
        const heads = ['Property', 'Value', ...(dated ? ['Observed'] : [])];
        return table(heads, out.slice(0, 40).join('')) + (out.length > 40 ? more('More values', table(heads, out.slice(40).join('')), String(out.length - 40)) : '');
    }
    const CONTACT = /mail|phone|fax|street|address|person|contact|zip|postal|\bname\b(?!.*server)|admin|tech(?!nology)/i;
    const WHOIS = [['Registration Summary', /^(domain|registrar|status|dnssec|registry|registered$|privacy|gdpr|netname|nethandle|nettype|cidr|netrange|inetnum|route|name ?server|nserver|parent)/i], ['Registration Dates', /date|created|updated|changed|expir|registered|last.?mod/i], ['Organization Information', /org|country|state|city|descr|customer/i]];
    function whois(records, history) {
        const rest = [], groups = WHOIS.map(([title]) => [title, []]), contacts = [];
        records.forEach(r => { const at = WHOIS.findIndex(([, re]) => re.test(r.name)), personal = CONTACT.test(r.name) && !/^(org-?name|orgname|domain ?name|netname|name ?server|registrar)/i.test(r.name); (personal ? contacts : at >= 0 ? groups[at][1] : rest).push(r); });
        return groups.filter(([, items]) => items.length).map(([title, items]) => `<h4>${title}</h4>${propertyTable(items, history)}`).join('') + (rest.length ? more('Additional properties', propertyTable(rest, history), String(rest.length)) : '') + (contacts.length ? more('Contact details', propertyTable(contacts, history), String(contacts.length)) : '');
    }
    function propertiesBody(data, history) {
        const wanted = propertiesOf(data).filter(r => r.current !== history), known = new Set(CATEGORIES.map(([key]) => key)), others = [...new Set(wanted.map(r => r.category))].filter(c => !known.has(c));
        const block = (title, records, open, body) => records.length ? more(title, body || propertyTable(records, history), count(records.length, 'value'), open) : '';
        const main = CATEGORIES.map(([key, title]) => { const records = wanted.filter(r => r.category === key); return block(title, records, key === 'geo', key === 'whois' && records.length ? whois(records, history) : ''); }).join('');
        const other = others.length ? more('Other Properties', others.map(c => `<h4>${esc(sentence(c))}</h4>${propertyTable(wanted.filter(r => r.category === c), history)}`).join(''), count(wanted.filter(r => !known.has(r.category)).length, 'value')) : '';
        if (main || other) return `${main}${other}<p class="vtr-note">${history ? 'Earlier observations. A value here may no longer apply.' : 'Values Pulsedive marks as the latest it knows. They can be old, so check the observation time.'} Locations describe the network, not an operator.</p>`;
        return `<p class="vtr-note">${history ? 'Pulsedive returned no earlier observations.' : 'Pulsedive returned no current properties.'}</p>`;
    }
    const failure = part => { const p = plain(part); return p.error ? String(p.error) : ''; };
    function properties(data, history = false, busy = false) {
        const details = plain(data.details), iid = plain(data.indicator).iid || plain(plain(data.normalized).indicator).iid, loaded = !!details.history && !failure(details.history), stored = propertiesOf(data).some(r => !r.current);
        const body = history && busy ? `<p class="vtr-note" role="status">${icon('progress_activity', 'ms-spin')} Loading the history</p>` : history && !loaded && !stored ? `<p class="vtr-note${failure(details.history) ? ' is-warn' : ''}">${failure(details.history) ? `The history could not be loaded: ${esc(failure(details.history))}.` : iid ? 'The history is not part of this saved lookup. Loading it sends one request to Pulsedive.' : 'Pulsedive gave no record number, so the history cannot be loaded.'}</p>${iid ? `<button type="button" class="sigma-btn-secondary hd-small" data-pdx="history">${failure(details.history) ? `${icon('refresh')} Try Again` : `${icon('history')} Load Historical Properties`}</button>` : ''}` : propertiesBody(data, history);
        return `<div class="vtr" data-pdx-properties="${history ? 'historical' : 'latest'}"><div class="mantis-tabs pdr-switch" role="group" aria-label="Property view"><button type="button" data-pdx="latest" aria-pressed="${!history}">Latest Properties</button><button type="button" data-pdx="historical" aria-pressed="${history}">Historical Properties</button></div>
            ${!history && failure(details.properties) ? `<p class="vtr-note is-warn">The dated properties could not be collected: ${esc(failure(details.properties))}. The values below may be incomplete or lack an observation time.</p>` : ''}${body}</div>`;
    }

    // ---- Associations ----
    const threatUrl = tid => has(tid) ? `https://pulsedive.com/threat/?tid=${encodeURIComponent(tid)}` : '', feedUrl = fid => has(fid) ? `https://pulsedive.com/feed/?fid=${encodeURIComponent(fid)}` : '';
    const capped = (items, heads, row) => table(heads, items.slice(0, 10).map(row).join('')) + (items.length > 10 ? more('More', table(heads, items.slice(10).map(row).join('')), String(items.length - 10)) : '');
    const detail = (item, known) => { const rest = Object.entries(item).filter(([k, v]) => !known.includes(k) && has(v) && typeof v !== 'object'); return rest.length ? `<details class="pdr-long"><summary>Details</summary>${rows(rest.map(([k, v]) => [sentence(k), String(v)]))}</details>` : ''; };
    function threatsHtml(threats) {
        const text = t => t.description || plain(t.wikisummary).text || t.wikisummary || '';
        const row = t => `<tr><td><strong>${esc(t.name || t.threat || 'Unnamed')}</strong>${typeof text(t) === 'string' && text(t) ? `<small class="tfx-desc">${esc(text(t).slice(0, 300))}</small>` : ''}${detail(t, ['tid', 'name', 'threat', 'category', 'risk', 'stamp_linked', 'description', 'wikisummary'])}</td><td>${esc(sentence(t.category || '')) || na}</td><td>${risk(t.risk)?.html || na}</td><td>${esc(stamp(t.stamp_linked)) || na}</td>
            <td><div class="sgm-row-actions">${external(threatUrl(t.tid), 'Pulsedive')}</div></td></tr>`;
        return `<p class="vtr-note">Pulsedive linked the indicator to these threats at the given time. The risk is that of the threat, not of the indicator, and a link alone does not show that the indicator is malicious.</p>${capped(threats, ['Threat', 'Category', 'Threat risk', 'Linked', 'Record'], row)}`;
    }
    function feedsHtml(feeds) {
        const columns = [['Category', f => esc(sentence(f.category || ''))], ['Description', f => esc(f.description || '')], ['Linked', f => esc(stamp(f.stamp_linked))], ['Access', f => esc(sentence(f.pricing || ''))]].filter(([, get]) => feeds.some(get));
        const row = f => `<tr><td><strong>${esc(f.name || f.feed || 'Unnamed')}</strong>${f.organization ? `<small class="tfx-desc">${esc(f.organization)}</small>` : ''}${detail(f, ['fid', 'name', 'feed', 'organization', 'category', 'description', 'pricing', 'stamp_linked', 'website'])}</td>${columns.map(([, get]) => `<td>${get(f) || na}</td>`).join('')}
            <td><div class="sgm-row-actions">${external(feedUrl(f.fid), 'Pulsedive')}${external(f.website, 'Publisher')}</div></td></tr>`;
        return `<p class="vtr-note">The feeds through which Pulsedive learned about the indicator. They describe where the data came from and are not independent confirmation.</p>${capped(feeds, ['Feed', ...columns.map(([h]) => h), 'Record'], row)}`;
    }
    function linksHtml(data) {
        const part = plain(plain(data.details).relationships), saved = list(plain(part.normalized).links), iid = plain(data.indicator).iid;
        const row = l => `<tr><td><span class="tfx-value"><code>${esc(l.indicator || '')}</code>${copyBtn(l.indicator || '', 'indicator')}</span></td><td>${esc(l.type || '')}</td><td>${risk(l.risk)?.html || na}</td><td>${esc(stamp(l.linked_at)) || na}</td></tr>`;
        if (saved.length) return [...new Set(saved.map(l => l.group))].map(g => { const items = saved.filter(l => l.group === g); return more(sentence(g || 'Linked'), capped(items, ['Indicator', 'Type', 'Risk', 'Linked'], row), String(items.length)); }).join('');
        if (Object.keys(part).length && !failure(part)) return '<p class="vtr-note">Pulsedive returned no linked indicators.</p>';
        return iid ? `<p class="vtr-note${failure(part) ? ' is-warn' : ''}">${failure(part) ? `The linked indicators could not be loaded: ${esc(failure(part))}.` : 'Linked indicators are a separate request to Pulsedive and count toward your quota.'}</p><button type="button" class="sigma-btn-secondary hd-small" data-pdx="links">${icon('hub')} Load Linked Indicators</button>` : '';
    }

    // ---- Threats found by a keyword ----
    // Fields from https://docs.pulsedive.com/api/threat/get-by-name and /get-linked-indicators.
    const LEVELS = ['critical', 'high', 'medium', 'low', 'none', 'unknown', 'retired'];
    const threatLink = name => `<a href="#" class="pivot-keyword-link" data-kw="${esc(name)}" data-kwtype="malware_family">${esc(name)}</a>`;
    const total = value => Number(plain(value).total ?? value) || 0;
    /** Linked indicators by risk, and the values Pulsedive counted most often. The answer with the split is preferred. */
    function linkedSummary(split, short) {
        const levels = LEVELS.filter(level => Number(plain(split.risk)[level]) > 0);
        const risks = levels.length ? `<h4>Linked indicators by risk</h4><p>${levels.map(level => M.badge(RISK[level], `${sentence(level)} ${Number(split.risk[level]).toLocaleString()}`)).join(' ')}</p>` : '';
        const groups = { ...plain(short.attributes), ...plain(split.attributes) }, names = { hosttype: 'Host types', port: 'Ports', protocol: 'Protocols', technology: 'Technologies' };
        const facts = Object.entries(names).map(([key, label]) => [label, Object.entries(plain(groups[key])).map(([name, v]) => [name, total(plain(v).indicators)]).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([name, n]) => n ? `${name} (${n.toLocaleString()})` : name).join(', ')]);
        return risks || facts.some(([, v]) => v) ? `${rows([['Linked indicators', total(split.risk) ? total(split.risk).toLocaleString() : ''], ...facts])}${risks}<p class="vtr-note">Counts of indicators that Pulsedive linked to this threat. A technology or port in this list is also common on harmless hosts.</p>` : '';
    }
    function technique(item) {
        if (typeof item !== 'object') return `<li>${esc(item)}</li>`;
        const id = item.id || item.technique_id || item.external_id || '', name = item.name || item.technique || item.title || '';
        return `<li>${id || name ? esc([id, name].filter(Boolean).join(' ')) : readable(item)}</li>`;
    }
    function keywordSections(data, at) {
        const O = window.IocObservations, answer = plain(data.threat), threat = plain(answer.normalized), found = !!threat.name, links = plain(plain(plain(data.threat_links_summary).normalized).summary), short = plain(threat.summary), out = [];
        const matches = list(plain(plain(data.explore_threats).normalized).results).filter(t => t.name && String(t.tid) !== String(threat.tid)), indicators = list(plain(plain(data.explore_indicators).normalized).results).filter(i => i.indicator);
        const threatRow = t => `<tr><td><strong>${threatLink(t.name)}</strong>${list(t.aliases).length ? `<small class="tfx-desc">Also ${esc(O.some(t.aliases, 5))}</small>` : ''}</td><td>${esc(sentence(t.category || '')) || na}</td><td>${risk(t.risk)?.html || na}</td><td>${esc(stamp(t.updated || t.stamp_updated)) || na}</td><td><div class="sgm-row-actions">${external(threatUrl(t.tid), 'Pulsedive')}</div></td></tr>`;
        const indicatorRow = i => `<tr><td><span class="tfx-value vtr-mono">${O.linked(i.indicator)}${copyBtn(i.indicator, 'indicator')}</span></td><td>${esc({ ip: 'IP', ipv6: 'IPv6', url: 'URL' }[i.type] || sentence(i.type || ''))}</td><td>${risk(i.risk)?.html || na}</td><td>${O.uniq(list(i.threats).map(t => t?.name || t?.threat || (typeof t === 'string' ? t : ''))).map(threatLink).join(', ') || na}</td><td>${esc(stamp(i.last_seen)) || na}</td></tr>`;
        const newsRow = n => `<tr><td><strong>${esc(n.title || 'Untitled')}</strong>${Number(n.primary) === 1 ? '<small class="tfx-desc">Reference of the threat</small>' : ''}</td><td>${esc(n.channel || '') || na}</td><td>${esc(stamp(n.stamp)) || na}</td><td><div class="sgm-row-actions">${external(n.link, 'Article')}</div></td></tr>`;
        const add = (title, symbol, html) => { if (html) out.push({ title, icon: symbol, html: `<div class="vtr vt-details-grid">${html}</div>` }); };
        const attributes = Object.entries(plain(threat.attributes)).map(([k, v]) => [sentence(k), [].concat(v).filter(x => typeof x !== 'object').join(', ')]);
        if (found) add('Threat Overview', 'coronavirus', `<div class="vtr-head"><div><strong class="vtr-name">${esc(threat.name)}</strong><span>${esc(sentence(threat.category || 'Threat'))}</span></div></div>
            ${typeof threat.description === 'string' && threat.description ? `<p>${esc(threat.description)}</p>` : ''}
            ${rows([['Risk of the threat', risk(threat.risk)], ['Status', has(threat.retired) ? flag(threat.retired) ? 'Retired' : 'Active' : ''], ['Also known as', list(threat.aliases).join(', ')], ['Last seen', stamp(threat.last_seen)], ['Added to Pulsedive', stamp(threat.first_seen)], ['Last updated', stamp(threat.updated)], ...attributes, ['Notes', typeof threat.notes === 'string' ? threat.notes : ''], ['Collected by MANTIS', at ? utc(new Date(at).toISOString()) : '']])}
            <div class="vtr-actions">${external(threatUrl(threat.tid), 'Open in Pulsedive')}${external(threat.wiki_reference, 'Wikipedia')}</div>`);
        if (found) add('Linked Indicators', 'hub', linkedSummary(links, short));
        if (list(threat.ttps).length) add('Techniques', 'account_tree', `<ul class="vtr-bullets">${threat.ttps.map(technique).join('')}</ul>`);
        if (matches.length) add(found ? 'Other Matching Threats' : 'Matching Threats', 'manage_search', capped(matches, ['Threat', 'Category', 'Threat risk', 'Updated', 'Record'], threatRow));
        const related = list(threat.related).filter(t => t?.name);
        if (related.length) add('Related Threats', 'groups', capped(related, ['Threat', 'Category', 'Threat risk', 'Updated', 'Record'], threatRow));
        if (indicators.length) add('Matching Indicators', 'list_alt', `${capped(indicators, ['Indicator', 'Type', 'Risk', 'Threats', 'Last seen'], indicatorRow)}${indicators.length >= 50 ? '<p class="vtr-note">MANTIS asks for the first 50 matches. Pulsedive can have more.</p>' : ''}`);
        const news = list(threat.news).filter(n => n && (n.title || n.link)).sort((a, b) => String(b.stamp || '').localeCompare(String(a.stamp || '')));
        if (news.length) add('News and References', 'article', capped(news, ['Article', 'Publisher', 'Published', 'Link'], newsRow));
        const feeds = list(links.feeds).length ? list(links.feeds) : list(threat.feeds);
        if (feeds.length) add('Source Feeds', 'rss_feed', capped(feeds, ['Feed', 'Category', 'Indicators', 'Record'], f => `<tr><td><strong>${esc(f.name || 'Unnamed')}</strong>${f.organization ? `<small class="tfx-desc">${esc(f.organization)}</small>` : ''}</td><td>${esc(sentence(f.category || '')) || na}</td><td>${total(f.indicators) ? total(f.indicators).toLocaleString() : na}</td><td><div class="sgm-row-actions">${external(feedUrl(f.fid), 'Pulsedive')}</div></td></tr>`));
        const comments = list(threat.comments).filter(c => c?.comment);
        if (comments.length) add('Community Comments', 'forum', `${capped(comments, ['Comment', 'Author', 'Date'], c => `<tr><td>${c.title ? `<strong>${esc(c.title)}</strong><br>` : ''}${esc(c.comment)}</td><td>${esc(c.username || '') || na}</td><td>${esc(stamp(c.stamp_updated || c.stamp_added)) || na}</td></tr>`)}<p class="vtr-note">Comments are written by Pulsedive users and are not verified.</p>`);
        const failed = [['threat record', data.threat], ['matching threats', data.explore_threats], ['matching indicators', data.explore_indicators], ['linked indicators', data.threat_links_summary]].filter(([, p]) => failure(p));
        if (out.length && failed.length) out[0].html += `<p class="vtr-note is-warn">Not loaded: ${esc(failed.map(([name, p]) => `${name} (${failure(p)})`).join(', '))}.</p>`;
        return out;
    }

    function sections(data, { at }) {
        if (['threat', 'explore_threats', 'explore_indicators'].some(key => data[key])) return keywordSections(data, data.collected_at || at);
        at = data.collected_at || at; // a cached answer keeps the time of its request
        const norm = plain(data.normalized), n = plain(norm.indicator), raw = plain(data.indicator), get = (key, alt) => has(raw[key]) ? raw[key] : n[alt];
        if (!norm.found && !n.indicator) return [];
        const threats = list(norm.threats), feeds = list(norm.feeds), factors = list(norm.risk_factors).filter(f => f && typeof f === 'object'), iid = get('iid', 'iid'), rank = get('umbrella_rank', 'umbrella_rank');
        const reported = get('risk', 'risk'), recommended = get('risk_recommended', 'recommended_risk'), manual = flag(get('manualrisk', 'manual_risk')), retired = get('retired', 'retired');
        const cards = [], part = (title, symbol, html) => cards.push({ title, icon: symbol, html: `<div class="vtr vt-details-grid">${html}</div>` });
        part('Intelligence Overview', 'description', `<div class="vtr-head"><div><strong class="vtr-name">${esc(get('indicator', 'indicator') || '')}</strong><span>${esc({ ip: 'IP address', ipv6: 'IPv6 address', domain: 'Domain', url: 'URL' }[get('type', 'type')] || sentence(get('type', 'type') || ''))}</span></div></div>
            ${rows([['Provider-reported risk', risk(reported) || 'Not reported'], ['Recommended risk', risk(recommended)], ['Risk set manually', manual ? 'Yes, it overrides the automated score' : ''], ['Risk factors', factors.length ? String(factors.length) : ''], ['Historical threat associations', String(threats.length)], ['Source feeds', String(feeds.length)],
                ['Status', has(retired) ? flag(retired) ? 'Retired' : 'Active' : has(n.active) && has(n.retired) ? n.active ? 'Active' : 'Retired' : ''], ['Last seen', stamp(raw.stamp_seen) || 'Not reported'], ['Collected by MANTIS', at ? utc(new Date(at).toISOString()) : '']])}
            ${has(rank) ? `<p class="vtr-note">${esc(raw.umbrella_domain || 'The domain')} has rank ${Number(rank).toLocaleString()} in the Cisco Umbrella popularity list. Popular shared services collect many reports without being malicious.</p>` : ''}
            <p class="vtr-note">The risk is Pulsedive's own assessment. Associations, feeds and submissions are context. Missing data does not show that the indicator is safe.</p>
            ${list(data.not_saved).length ? `<p class="vtr-note">Not kept in the history: ${esc(data.not_saved.join(', '))}. Search again to see them.</p>` : ''}
            ${has(iid) ? `<div class="vtr-actions"><a class="sigma-btn-secondary hd-small" href="https://pulsedive.com/indicator/?iid=${encodeURIComponent(iid)}" target="_blank" rel="noopener noreferrer">${icon('open_in_new')} Open in Pulsedive</a></div>` : ''}`);
        const attributes = Object.entries(plain(norm.attributes)).map(([k, v]) => [sentence(k), [].concat(v).map(textOf).filter(Boolean).join(', ')]);
        part('Indicator Details', 'list_alt', rows([['Pulsedive ID', iid, true], ['Added to Pulsedive', stamp(get('stamp_added', 'first_seen'))], ['Last updated', stamp(get('stamp_updated', 'updated'))], ['Last scanned by Pulsedive', stamp(get('stamp_probed', 'last_provider_enrichment'))], ['Retired', stamp(get('stamp_retired', 'retired_at'))],
            ['User submissions', has(get('submissions', 'submissions')) ? { html: `${esc(Number(get('submissions', 'submissions')).toLocaleString())} <small>not a confidence score</small>` } : ''], ['Umbrella rank', has(rank) ? Number(rank).toLocaleString() : ''], ...attributes]));
        if (factors.length) part('Risk Factors', 'warning', table(['Factor', 'Risk'], [...factors].sort((a, b) => Object.keys(RISK).indexOf(a.risk) - Object.keys(RISK).indexOf(b.risk)).map(f => `<tr><td>${esc(sentence(f.description || 'Not described'))}</td><td>${risk(f.risk)?.html || na}</td></tr>`).join('')));
        if (threats.length) part('Historical Threat Associations', 'coronavirus', threatsHtml(threats));
        if (feeds.length) part('Source Feeds', 'rss_feed', feedsHtml(feeds));
        part('Properties', 'data_object', properties(data));
        const redirects = plain(raw.redirects), jumps = ['from', 'to'].flatMap(way => list(redirects[way]).filter(r => r?.indicator).map(r => [way, r.indicator]));
        const comments = list(norm.comments).filter(c => c?.comment);
        const extra = `${linksHtml(data)}${jumps.length ? more('Redirects', table(['Direction', 'Indicator'], jumps.map(([way, v]) => `<tr><td>${way === 'to' ? 'Redirects to' : 'Redirected from'}</td><td class="vtr-mono">${esc(v)}</td></tr>`).join('')), String(jumps.length)) : ''}${comments.length ? more('Community comments', comments.map(c => `<div class="vtr-comment"><div><span>${esc(c.username || 'Author not stated')}</span><span>${esc(stamp(c.stamp_added))}</span></div><p>${esc(M.plainText(c.comment))}</p></div>`).join(''), String(comments.length)) : ''}`;
        if (extra) part('Linked Indicators and Comments', 'hub', `<div class="vtr" data-pdx-links>${extra}</div>`);
        return cards;
    }

    const pending = new WeakMap();
    /** One request at a time for each kind of record. A second caller waits for the same answer. */
    function load(run, kind) {
        const data = run.results.pulsedive, key = kind === 'indicator-history' ? 'history' : 'relationships', now = pending.get(data) || {};
        pending.set(data, now);
        return now[key] ||= (async () => {
            let answer;
            try {
                const response = await fetch('/api/pulsedive-lazy', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind, iid: String(plain(data.indicator).iid || plain(plain(data.normalized).indicator).iid), indicator: run.indicator, pulsedive_key: document.getElementById('pulsedive-key')?.value.trim() || localStorage.getItem('ioc_pulsedive_key') || '' }) });
                answer = await response.json().catch(() => ({}));
                if (!response.ok && !answer.error) answer = { error: `HTTP ${response.status}` };
            } catch { answer = { error: 'MANTIS could not be reached' }; }
            (data.details ||= {})[key] = answer;
            delete now[key];
            if (!answer.error && run.historyId) window.saveHistory(run.type, run.indicator, run.results).catch(e => console.error('History save error:', e));
        })();
    }
    /** Choosing the history loads it once. A failed or a saved lookup asks first. */
    const wantsHistory = (data, run) => !run.restoredAt && !plain(data.details).history && !propertiesOf(data).some(r => !r.current) && (plain(data.indicator).iid || plain(plain(data.normalized).indicator).iid);
    document.addEventListener('click', async event => {
        const button = event.target.closest?.('[data-pdx]');
        if (!button) return;
        const block = button.closest('.result-block'), run = window.IocSearch.runFor(block), act = button.dataset.pdx, data = run.results.pulsedive;
        if (act === 'links') {
            const box = button.closest('[data-pdx-links]');
            button.disabled = true; button.innerHTML = `${icon('progress_activity', 'ms-spin')} Loading`;
            await load(run, 'indicator-links');
            box.innerHTML = linksHtml(data);
            return;
        }
        const history = act !== 'latest', request = act === 'history' || (history && (pending.get(data)?.history || wantsHistory(data, run)));
        const show = busy => {
            const box = block.querySelector('[data-pdx-properties]'), focused = box.contains(document.activeElement);
            box.outerHTML = properties(data, history, busy);
            if (focused) block.querySelector(`[data-pdx="${history ? 'historical' : 'latest'}"]`).focus({ preventScroll: true });
        };
        show(!!request);
        if (!request) return;
        await load(run, 'indicator-history');
        // Somebody who went back to the latest properties stays there.
        if (block.querySelector('[data-pdx-properties]')?.dataset.pdxProperties === 'historical') show(false);
    });

    // ---- Saved lookups ----
    const PRIVATE = /\b(email|e-mail|phone|fax|street|address|postal|zip)\b|^(registrant|admin|administrative|tech|technical|billing)[ _-]?(contact|name|person)?$/i;
    const pick = (value, names) => Object.fromEntries(names.filter(name => has(plain(value)[name])).map(name => [name, plain(value)[name]]));
    /** What the page needs to show a lookup again. The original answer, contact persons in WHOIS and the names of comment authors stay out of the browser storage. */
    function forHistory(data) {
        const left = new Set(), failed = part => pick(part, ['error', 'message', 'http_status']);
        const comments = items => list(items).map(c => { if (!has(c?.username)) return c; left.add('names of comment authors'); const { username, uid, ...rest } = c; return rest; });
        const properties = part => {
            const kept = {};
            for (const r of recordsFrom(plain(part).properties)) {
                if (r.category === 'whois' && PRIVATE.test(r.name)) { left.add('contact details in WHOIS'); continue; }
                (kept[r.category] ||= []).push({ name: r.name, value: r.value, stamp_seen: r.seen, latest: r.latest, pid: r.pid });
            }
            return kept;
        };
        const NORMAL = {
            threat: n => ({ ...n, comments: comments(n.comments) }), threat_links_summary: n => pick(n, ['summary']),
            explore_threats: n => ({ results: list(n.results).map(t => pick(t, ['tid', 'name', 'aliases', 'category', 'risk', 'updated', 'stamp_updated'])) }),
            explore_indicators: n => ({ results: list(n.results).map(i => pick(i, ['iid', 'indicator', 'type', 'risk', 'threats', 'last_seen'])) })
        };
        const out = pick(data, ['collected_at', 'error', 'message', 'http_status', 'lookup_status', 'data']);
        for (const [name, reduce] of Object.entries(NORMAL)) if (data[name]) out[name] = { ...failed(data[name]), normalized: reduce(plain(plain(data[name]).normalized)) };
        const normalized = plain(data.normalized), raw = plain(data.indicator), details = plain(data.details);
        if (Object.keys(normalized).length) out.normalized = { ...pick(normalized, ['found', 'message', 'indicator', 'risk_factors', 'threats', 'feeds', 'attributes']), comments: comments(normalized.comments) };
        if (Object.keys(raw).length) {
            out.indicator = pick(raw, ['iid', 'indicator', 'type', 'risk', 'risk_recommended', 'manualrisk', 'retired', 'stamp_added', 'stamp_updated', 'stamp_seen', 'stamp_probed', 'stamp_retired', 'submissions', 'umbrella_rank', 'umbrella_domain']);
            const jumps = Object.fromEntries(['from', 'to'].map(way => [way, list(plain(raw.redirects)[way]).filter(r => r?.indicator).map(r => ({ indicator: r.indicator }))]).filter(([, items]) => items.length));
            if (Object.keys(jumps).length) out.indicator.redirects = jumps;
            if (!plain(details.properties).properties) out.indicator.properties = properties(raw);
        }
        if (data.details) out.details = Object.fromEntries(Object.entries(details).map(([name, part]) => [name, name === 'relationships' ? { ...failed(part), normalized: pick(plain(part).normalized, ['links']) } : { ...failed(part), ...(plain(part).properties ? { properties: properties(part) } : {}) }]));
        const already = list(data.not_saved);
        if (left.size || already.length) out.not_saved = [...new Set([...already, ...left])];
        return out;
    }

    window.IocPulsedive = { sections, propertiesOf, recordsFrom, forHistory };
})();
