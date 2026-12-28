/**
 * Typed intelligence of Infra Search (`result.intelligence`, see docs/planning/infra-search-revamp/RESULT-CONTRACT.md): the findings and panels of the Overview and the evidence categories of the tab Infrastructure.
 * Values of several providers stand in one row only when they describe the same thing. Each provider keeps its own statement, scale and time, and nothing is added up to a verdict.
 * Everything here is already loaded and sends no request.
 */
(() => {
    'use strict';

    /** ui: the cells and labels of infra-results.js, so that both draw the same tables. */
    window.InfraIntel = ui => {
        const { esc, list, uniq, plural, provider, shown, valueCell, when, muted, note, table, rows, some, head, mark, badge, icon, compare, newest, grid, safeUrl } = ui;
        const sourcesOf = found => uniq(found.flatMap(i => list(i.sources)));
        const of = (items, ...categories) => items.filter(i => categories.includes(i.category));
        const kindOf = i => i.details?.kind || '';
        const place = i => `${shown('ip', i.host || '')}${i.port ? `${i.host ? ':' : 'Port '}${i.port}` : ''}`;
        const placeCell = i => i.host || i.port ? `<code>${esc(place(i))}</code>` : muted('Not stated');
        const times = i => !i.first_seen && !i.last_seen ? muted('Not stated') : `${i.last_seen ? when(i.last_seen) : muted('Last time not stated')}${i.first_seen ? `<small>First ${when(i.first_seen)}</small>` : ''}`;
        const by = found => `${some(sourcesOf(found).map(provider))}`;
        const group = (items, key) => { const map = new Map(); items.forEach(i => { const k = key(i).toLowerCase(); map.set(k, [...(map.get(k) || []), i]); }); return [...map.values()].map(found => ({ found, providers: sourcesOf(found), last_seen: found.map(i => i.last_seen).filter(Boolean).sort().at(-1) || null, first_seen: found.map(i => i.first_seen).filter(Boolean).sort()[0] || null })); };
        const first = (found, read) => { for (const i of found) { const value = read(i); if (value !== undefined && value !== null && value !== '') return value; } return ''; };
        const link = i => { const url = safeUrl(i.reference), label = `Open this record at ${provider(i.provider)} in a new tab`; return url ? `<a class="sgm-icon-btn infra-open" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="${esc(label)}" aria-label="${esc(label)}">${icon('open_in_new')}</a>` : ''; };
        const statements = (found, facts) => `<div class="infra-detail"${mark(sourcesOf(found))}>${found.map(i => `<div><h5 class="shx-head">${esc(provider(i.provider))}</h5>${rows([...facts(i), ['Where', place(i)], ['First seen', i.first_seen ? { html: when(i.first_seen) } : ''], ['Last seen', i.last_seen ? { html: when(i.last_seen) } : 'Not stated']])}</div>`).join('')}</div>`;
        const text = g => g.found.flatMap(i => [i.value, i.host, i.port, provider(i.provider), ...Object.values(i.details || {}).flat().filter(v => typeof v !== 'object')]).join(' ');
        const source = { key: 'source', label: 'Sources', of: g => g.providers.map(provider) };
        const seen = ['Sort by last seen', newest];

        // ---- Severity words of a provider keep their own meaning. MANTIS colours only what the provider itself calls bad. ----
        const BAD = /^(malicious|high|critical)$/i, WARN = /^(suspicious|medium|unknown noise)$/i;
        const verdictBadge = value => value ? badge(BAD.test(value) ? 'high' : WARN.test(value) ? 'medium' : 'neutral', value.charAt(0).toUpperCase() + value.slice(1)) : '';
        const detections = d => { const total = Object.values(d || {}).reduce((sum, n) => sum + (Number(n) || 0), 0), hits = Number(d?.malicious) || 0, maybe = Number(d?.suspicious) || 0; return { hits, maybe, total }; };
        const scoreText = i => typeof i.details?.score === 'number' ? `${i.details.score}${i.details.scale ? ` (${i.details.scale.charAt(0).toLowerCase()}${i.details.scale.slice(1)})` : ''}` : '';
        function assessmentCell(i) {
            const d = i.details || {}, parts = [];
            if (d.detections) { const n = detections(d.detections); parts.push(`${badge(n.hits ? 'high' : n.maybe ? 'medium' : 'neutral', `${n.hits} of ${n.total} engines`)}<small>${n.maybe ? `${n.maybe} more call it suspicious. ` : ''}Count of engines that report it as malicious</small>`); }
            if (d.verdict) parts.push(verdictBadge(d.verdict));
            if (typeof d.score === 'number') parts.push(`<strong>${esc(d.score)}</strong><small>${esc(d.scale || 'Scale not stated')}${d.decided_by ? `, decided by ${esc(d.decided_by)}` : ''}</small>`);
            if (list(d.labels).length) parts.push(`<span class="infra-tags">${d.labels.slice(0, 12).map(l => badge('neutral', l)).join('')}${d.labels.length > 12 ? muted(`+${d.labels.length - 12}`) : ''}</span>`);
            if (d.named) parts.push(`<small>Name: ${esc(d.named)}</small>`);
            if (list(d.brands).length) parts.push(`<small>Brands: ${esc(d.brands.join(', '))}</small>`);
            if (!list(d.labels).length && list(d.not_set).length) parts.push(`<small title="${esc(d.not_set.join(', '))}">None of ${plural(d.not_set.length, 'flag')} is set</small>`);
            return parts.join('') || muted('Nothing stated');
        }

        // ---- Sections of the tab Infrastructure: [id, title, items, HTML] ----
        const facts = d => Object.entries(d).filter(([, v]) => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length));
        /** Two letters become the name of the country, so that NL and Netherlands are one place and no conflict. */
        const regions = (() => { try { return new Intl.DisplayNames(['en'], { type: 'region' }); } catch { return null; } })();
        const region = value => { try { return /^[A-Za-z]{2}$/.test(value) && regions?.of(value.toUpperCase()) || value; } catch { return value; } };
        const spelled = value => String(value).toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
        /** One attribute as several sources state it. Every different value stays visible with its sources, none of them wins. */
        function stated(label, pairs, { code = false, conflict = true, limit = 4 } = {}) {
            const map = new Map();
            pairs.forEach(([value, sources]) => { if (value) { const k = spelled(value), known = map.get(k) || { value, sources: [] }; known.sources.push(...sources); map.set(k, known); } });
            const found = [...map.values()].map(v => ({ ...v, sources: uniq(v.sources) })).sort((a, b) => b.sources.length - a.sources.length);
            if (!found.length) return '';
            return `<div class="infra-stated"><dt>${esc(label)}${conflict && found.length > 1 ? ` ${badge('medium', 'Sources differ', 'The sources state different values. MANTIS does not decide between them.')}` : ''}</dt><dd>${found.slice(0, limit).map(v => `<div${mark(v.sources)}>${code ? `<code>${esc(v.value)}</code>` : esc(v.value)}<small>${some(v.sources.map(provider))}</small></div>`).join('')}${found.length > limit ? muted(`${found.length - limit} more in the records below`) : ''}</dd></div>`;
        }
        const seedOnly = i => !i.host || i.host === ui.seed().toLowerCase();
        function network(items) {
            const nets = of(items, 'network'), regs = of(items, 'registration'), own = nets.filter(seedOnly), others = nets.length - own.length, pairs = (found, read) => found.flatMap(i => [read(i.details)].flat().filter(Boolean).map(v => [v, i.sources]));
            const box = (title, about, rows_) => rows_.some(Boolean) ? `<section class="infra-context"><h5>${title}</h5><dl>${rows_.join('')}</dl><p class="vtr-note">${about}</p></section>` : '';
            const summary = [
                box('Reported location', 'Where the sources place the address. Databases can be wrong or out of date.', [stated('Country', pairs(own, d => d.country && region(d.country))), stated('City', pairs(own, d => d.city)), stated('Reverse DNS', pairs(own, d => list(d.names).map(n => shown('domain', n))), { code: true, conflict: false })]),
                box('Network operator', 'Who announces the network. Other customers can use the same network.', [stated('Operator', pairs(own, d => d.operator)), stated('ASN', pairs(own, d => d.asn), { code: true }), stated('Prefix', pairs(own, d => d.prefix), { code: true, conflict: false })]),
                box('Registration', 'What the registry holds. This does not name the user of the host.', [stated('Organization', pairs(regs, d => d.organization), { conflict: false }), stated('Network name', pairs([...regs, ...own], d => d.network_name || d.registrant), { conflict: false }), stated('Registrar', pairs(regs, d => d.registrar), { conflict: false }), stated('Country of registration', pairs(regs, d => d.country && region(d.country)), { conflict: false })]),
            ].join('');
            const records = [nets.length ? grid('network', nets, { many: 'records', heads: ['Source', 'ASN and operator', 'Network', 'Location', 'Last seen'],
                row: i => `<tr${mark(i.sources)}><td><strong>${esc(provider(i.provider))}</strong>${i.host ? `<small><code>${esc(place(i))}</code></small>` : ''}</td><td>${esc(i.details.operator || '') || muted('Operator not stated')}${i.details.asn ? `<small>${esc(i.details.asn)}</small>` : ''}</td>
                    <td>${i.details.prefix ? `<code>${esc(i.details.prefix)}</code>` : muted('Not stated')}${[i.details.network_name, i.details.registrant].filter(Boolean).map(v => `<small>${esc(v)}</small>`).join('')}${i.details.routed === false ? '<small>Not routed at present</small>' : ''}</td>
                    <td>${esc([i.details.city, i.details.country && region(i.details.country)].filter(Boolean).join(', ')) || muted('Not stated')}${list(i.details.names).length ? `<small>Reverse DNS: ${some(i.details.names.map(n => shown('domain', n)), 2)}</small>` : ''}</td><td>${times(i)}</td></tr>`,
                text: i => [provider(i.provider), i.host, ...Object.values(i.details).flat()].join(' '), sort: { source: ['Sort by source', (a, b) => compare(provider(a.provider), provider(b.provider))], seen } }) : '',
            regs.length ? `<h5 class="shx-head">Registration</h5>${table(['Source', 'Registered object', 'Registrar or organization', 'Dates', 'Name servers'], regs.map(i => `<tr${mark(i.sources)}><td><strong>${esc(provider(i.provider))}</strong></td><td><code>${esc(shown('domain', i.value))}</code>${i.details.status ? `<small>${esc(i.details.status)}</small>` : ''}</td>
                <td>${esc(i.details.registrar || i.details.organization || '') || muted('Not stated')}${i.details.registrar && i.details.organization ? `<small>${esc(i.details.organization)}</small>` : ''}${i.details.country ? `<small>${esc(region(i.details.country))}</small>` : ''}</td>
                <td>${facts({ Created: i.details.created, Updated: i.details.updated, Expires: i.details.expires }).map(([k, v]) => `<small>${k} ${when(v)}</small>`).join('') || muted('Not stated')}</td><td>${list(i.details.nameservers).length ? some(i.details.nameservers.map(n => shown('domain', n)), 3) : muted('Not stated')}</td></tr>`).join(''))}` : ''].join('');
            if (!records) return '';
            return `${summary ? `<div class="infra-contexts">${summary}</div>` : ''}<details class="vtr-more"${summary ? '' : ' open'}><summary>Supporting records <span>${nets.length + regs.length}${others ? `, ${others} about other hosts` : ''}</span></summary><div>${records}</div></details>`;
        }
        const productsOf = g => uniq(g.found.map(i => [i.details.product, i.details.version].filter(Boolean).join(' ')).filter(Boolean));
        const services = items => { const found = of(items, 'service'), hosts = uniq(found.map(i => i.host)).length > 1;
            return group(found, i => `${i.host || ''}|${i.port}|${i.transport || 'tcp'}`).map(g => ({ ...g, many: hosts, port: g.found[0].port, transport: first(g.found, i => i.transport), host: g.found[0].host, protocol: uniq(g.found.map(i => i.details.protocol).filter(Boolean).map(p => p.toUpperCase())) })); };
        /** Services of the seed itself. Other hosts stay under Infrastructure. A domain has the services of all its addresses. */
        const seedServices = items => { const found = services(items), own = found.filter(g => g.host === ui.seed().toLowerCase()); return own.length ? own : found; };
        const portOf = g => `${g.port}${g.transport ? `/${g.transport}` : ''}`;
        const serviceRow = (g, toggle = '') => `<tr${mark(g.providers)}><td class="infra-port">${toggle}<strong>${esc(portOf(g))}</strong>${g.many && g.host ? `<small><code>${esc(shown('ip', g.host))}</code></small>` : ''}</td><td>${esc(productsOf(g).slice(0, 3).join(', ')) || muted('Product not identified')}${productsOf(g).length > 1 ? '<small>The sources name different products</small>' : ''}</td><td>${esc(g.protocol.join(', ')) || muted('Not stated')}</td><td>${by(g.found)}</td><td>${when(g.last_seen) || muted('Not stated')}</td></tr>`;
        const SERVICE_HEADS = ['Port', 'Product', 'Protocol', 'Sources', 'Last seen'];
        const technologies = items => group(of(items, 'technology'), i => `${i.value}|${i.details.version || ''}`);
        const vulnerabilities = items => group(of(items, 'vulnerability'), i => i.value);
        const cvss = g => first(g.found, i => i.details.cvss), exploited = g => g.found.some(i => i.details.known_exploited === true);
        const serviceSection = items => { const own = g => !g.host || g.host === ui.seed().toLowerCase(), found = services(items), tech = technologies(items); return [
            found.length ? grid('services', found, { many: 'services', heads: SERVICE_HEADS, row: serviceRow, text, filters: [{ key: 'host', label: 'Hosts', of: g => own(g) ? 'The seed' : 'Other hosts' }, source, { key: 'protocol', label: 'Protocols', of: g => g.protocol }], sort: { port: ['The seed first, by port', (a, b) => own(b) - own(a) || a.port - b.port], seen },
                detail: g => statements(g.found, i => [['Product', [i.details.product, i.details.version].filter(Boolean).join(' ')], ['Protocol', i.details.protocol], ['TLS', i.details.tls], ['CPE', list(i.details.cpe).join(', ')], ['Labels', list(i.details.labels).join(', ')]]) }) : '',
            tech.length ? `<h5 class="shx-head">Technologies</h5>${grid('technology', tech, { many: 'technologies', heads: ['Name', 'Version', 'Type', 'Seen on', 'Sources'], text, filters: [source], sort: { name: ['Sort by name', (a, b) => compare(a.found[0].value, b.found[0].value)] },
                row: g => `<tr${mark(g.providers)}><td><strong>${esc(g.found[0].value)}</strong></td><td>${esc(first(g.found, i => i.details.version)) || muted('Not stated')}</td><td>${esc(first(g.found, i => i.details.kind)) || muted('Not stated')}</td><td>${some(uniq(g.found.flatMap(i => list(i.details.ports).length ? i.details.ports.map(p => `Port ${p}`) : [place(i)])).filter(Boolean), 3) || muted('Not stated')}</td><td>${by(g.found)}</td></tr>` })}` : ''].join(''); };
        const portsOf = g => uniq(g.found.flatMap(i => list(i.details.ports).length ? i.details.ports.map(p => `Port ${p}`) : i.port ? [`Port ${i.port}`] : i.details.product ? [i.details.product] : []));
        const vulnerabilitySection = items => { const found = vulnerabilities(items); return found.length ? `${note('The sources derive these from product and version. Nobody tested the host, and a fixed version can look the same.')}${grid('vulnerability', found, { many: 'entries', heads: ['CVE', 'Rating', 'Applies to this host', 'Known use in attacks', 'Seen on', 'Sources', ''], text,
            filters: [source, { key: 'severity', label: 'Ratings', of: g => { const n = Number(cvss(g)); return cvss(g) === '' ? 'Not rated' : n >= 9 ? 'Critical, 9 to 10' : n >= 7 ? 'High, 7 to 8.9' : n >= 4 ? 'Medium, 4 to 6.9' : 'Low, below 4'; } }, { key: 'used', label: 'Attack reports', of: g => exploited(g) ? 'Known exploited' : 'Not stated' }],
            sort: { rating: ['Sort by CVSS score', (a, b) => (Number(cvss(b)) || 0) - (Number(cvss(a)) || 0)], used: ['Known exploited first', (a, b) => exploited(b) - exploited(a)], name: ['Sort by CVE', (a, b) => compare(b.found[0].value, a.found[0].value)] },
            row: (g, toggle) => `<tr${mark(g.providers)}><td class="infra-cve">${toggle}${valueCell('cve', g.found[0].value)}</td><td>${cvss(g) !== '' ? `CVSS ${esc(cvss(g))}` : esc(first(g.found, i => i.details.severity)) || muted('Not stated')}</td><td>Not confirmed</td><td>${exploited(g) ? badge('medium', 'Known exploited', 'The source marks the CVE as exploited somewhere. This says nothing about this host.') : muted('Not stated')}</td>
                <td>${some(portsOf(g), 3) || muted('Not stated')}</td><td>${by(g.found)}</td><td>${/^CVE-\d{4}-\d+$/i.test(g.found[0].value) ? `<button type="button" class="sgm-icon-btn" data-infra-cve="${esc(g.found[0].value)}" title="Open in Vulnerability Intelligence" aria-label="Open ${esc(g.found[0].value)} in Vulnerability Intelligence">${icon('bug_report')}</button>` : ''}</td></tr>`,
            detail: g => `<div class="infra-detail"${mark(g.providers)}>${rows([['Description', first(g.found, i => i.details.summary)], ['Known use in attacks', exploited(g) ? 'The source marks the CVE as exploited somewhere. This says nothing about this host.' : ''], ['Seen on', portsOf(g).join(', ')], ['Reported by', g.providers.map(provider).join(', ')], ['Last seen', g.last_seen ? { html: when(g.last_seen) } : 'Not stated']])}</div>` })}` : ''; };
        const pagesOf = items => group(of(items, 'web'), i => `${i.host || ''}|${i.port || ''}|${i.details.title || ''}|${i.details.server || ''}|${i.details.status || ''}`);
        function web(items) {
            const pages = pagesOf(items);
            return pages.length ? grid('web', pages, { many: 'pages', heads: ['Page title', 'Address', 'Server', 'Sources', 'Last seen', ''], text, filters: [source], sort: { seen, title: ['Sort by title', (a, b) => compare(a.found[0].details.title, b.found[0].details.title)] },
                row: (g, toggle) => { const i = g.found[0]; return `<tr${mark(g.providers)}><td class="infra-kind">${toggle}${i.details.title ? `<strong>${esc(i.details.title)}</strong>` : muted('No title')}${i.details.status ? `<small>HTTP ${esc(i.details.status)}${i.details.path && i.details.path !== '/' ? `, path ${esc(i.details.path)}` : ''}</small>` : ''}</td><td>${placeCell(i)}</td><td>${esc(i.details.server || '') || muted('Not stated')}</td><td>${by(g.found)}</td><td>${when(g.last_seen) || muted('Not stated')}</td><td>${g.found.map(link).find(Boolean) || ''}</td></tr>`; },
                detail: g => statements(g.found, i => [['Page hash', i.details.body_hash || ''], ['Address of the server', shown('ip', i.details.address || '')], ['Certificate issuer', i.details.certificate_issuer || '']]) }) : '';
        }
        const certificatesOf = items => group(of(items, 'certificate'), i => i.details.sha256 || `${i.value}|${i.details.issuer || ''}|${(i.details.valid_from || '').slice(0, 10)}`);
        function certificates(items) {
            const found = certificatesOf(items), now = Date.now();
            const validity = g => { const to = first(g.found, i => i.details.valid_to), from = first(g.found, i => i.details.valid_from); return `${from ? `<small>From ${when(from)}</small>` : ''}${to ? `<small>To ${when(to)}</small>` : ''}${to && Date.parse(to) < now ? badge('medium', 'Expired', 'By the dates of the certificate, compared with today.') : ''}` || muted('Not stated'); };
            return found.length ? grid('certificates', found, { many: 'certificates', heads: ['Subject', 'Issuer', 'Validity', 'Names', 'Sources'], text, filters: [source], sort: { seen, subject: ['Sort by subject', (a, b) => compare(a.found[0].value, b.found[0].value)] },
                row: (g, toggle) => { const all = uniq(g.found.flatMap(i => list(i.details.names))); return `<tr${mark(g.providers)}><td class="infra-kind">${toggle}<strong>${esc(shown('', g.found[0].value))}</strong></td><td>${esc(first(g.found, i => i.details.issuer)) || muted('Not stated')}</td><td>${validity(g)}</td><td>${all.length ? some(all.map(n => shown('domain', n)), 2) : muted('Not stated')}</td><td>${by(g.found)}</td></tr>`; },
                detail: g => statements(g.found, i => [['SHA-256', i.details.sha256 || '', true], ['Serial number', i.details.serial || '', true], ['Names', list(i.details.names).map(n => shown('domain', n)).join(', ')], ['Record', i.reference ? { html: link(i) } : '']]) }) : '';
        }

        // ---- Open directories: four classes that are never mixed ----
        const OPEN = { provider_reported: ['Provider-reported open directory', 'medium', 'A provider states it for this host.'], listing_indication: ['Directory listing indication', 'neutral', 'A page has the title of a file listing. Any page can have this title.'], unverified_association: ['Unverified association', 'neutral', 'The same source also gives the host these labels. Nothing connects them with the directory.'] };
        const openGroups = items => Object.keys(OPEN).map(kind => [kind, of(items, 'open_directory').filter(i => kindOf(i) === kind)]).filter(([, found]) => found.length);
        const localOf = data => { const local = data.local_open_directories || {}; return { items: list(local.items), total: Number(local.total) || 0, restricted: Number(local.restricted) || 0, status: local.status || '' }; };
        const exposureText = d => [typeof d.total === 'number' ? `${plural(d.total, 'exposed file')} recorded` : '', list(d.file_categories).length ? `Categories: ${d.file_categories.slice(0, 8).map(c => `${c.name} (${c.count})`).join(', ')}` : ''].filter(Boolean).join('. ');
        const OPEN_NOTE = 'An open directory alone does not show a malicious purpose. MANTIS did not open any address or file.';
        function openDirectory(items, data) {
            const groups = openGroups(items), local = localOf(data);
            if (!groups.length && !local.total) return '';
            const threat = local.items.filter(r => r.relevance === 'threat'), labels = groups.filter(([kind]) => kind === 'unverified_association').flatMap(([, found]) => found);
            return `${note(OPEN_NOTE)}${groups.some(([kind]) => kind !== 'unverified_association') ? table(['Finding', 'What the source states', 'Where', 'Source', 'Last seen', ''], groups.filter(([kind]) => kind !== 'unverified_association').flatMap(([kind, found]) => found.map(i => `<tr${mark(i.sources)}><td>${badge(OPEN[kind][1], OPEN[kind][0], OPEN[kind][2])}</td><td>${esc(i.value)}${exposureText(i.details || {}) ? `<small>${esc(exposureText(i.details))}. Names and contents are not shown.</small>` : ''}</td>
                <td>${placeCell(i)}</td><td>${esc(provider(i.provider))}</td><td>${times(i)}</td><td>${link(i)}</td></tr>`)).join('')) : ''}
                ${labels.length ? `<p class="infra-line-note"${mark(sourcesOf(labels))}>${badge('neutral', OPEN.unverified_association[0], OPEN.unverified_association[2])}<span>The same sources also give the host ${plural(uniq(labels.map(i => i.value)).length, 'threat label')}. Nothing connects them with the directory.</span>${jump('threat', 'Threat Intelligence')}</p>` : ''}
                ${local.total ? `<div data-ai-withheld><h5 class="shx-head">Your records in OpenDir Hunt</h5>${threat.length ? note(`${plural(threat.length, 'record has', 'records have')} a documented threat association.`) : ''}${local.items.length ? table(['Address', 'Assessment', 'State', 'Files', 'Last observed', ''], local.items.map(r => `<tr><td><code>${esc(r.address)}</code></td><td>${badge(r.relevance === 'threat' ? 'medium' : 'neutral', r.relevance === 'threat' ? 'Documented threat association' : r.relevance_label || 'Not assessed', r.statement || '')}</td>
                    <td>${esc(r.verification || '')}</td><td>${typeof r.files === 'number' ? r.files.toLocaleString() : muted('Unknown')}</td><td>${when(r.last_observed || r.recorded_at) || muted('Not observed')}${!r.last_observed && r.recorded_at ? '<small>Time of the saved report</small>' : ''}</td><td><button type="button" class="sigma-btn-secondary hd-small" data-infra-opendir="${esc(r.id)}">Open Record</button></td></tr>`).join('')) : ''}
                    ${local.restricted ? note(`${plural(local.restricted, 'record is', 'records are')} not shown, because the terms of the source do not clearly allow it.`) : ''}${local.total > local.items.length + local.restricted ? note(`The newest ${local.items.length + local.restricted} of ${local.total} records are listed.`) : ''}</div>` : ''}`;
        }

        // ---- Threat intelligence and assessments ----
        const THREAT_KIND = i => i.category === 'malware' ? 'Malware family' : i.category === 'technique' ? 'ATT&CK technique' : kindOf(i) || 'Threat label';
        const threats = items => group(of(items, 'malware', 'threat', 'technique'), i => `${THREAT_KIND(i)}|${i.value}`);
        function threat(items) {
            const found = threats(items);
            return found.length ? `${note('These are associations that a source reports. They are not verified and do not show who uses the host now.')}${grid('threat', found, { many: 'statements', heads: ['Statement', 'Type', 'Sources', 'Last seen', ''], text, filters: [{ key: 'type', label: 'Types', of: g => THREAT_KIND(g.found[0]) }, source], sort: { type: ['Sort by type', (a, b) => compare(THREAT_KIND(b.found[0]), THREAT_KIND(a.found[0]))], seen },
                row: g => { const i = g.found[0], d = i.details || {}; return `<tr${mark(g.providers)}><td><strong>${esc(i.value)}</strong>${d.name ? ` ${esc(d.name)}` : ''}${d.description && d.description !== i.value ? `<small>${esc(d.description)}</small>` : ''}${d.named_source ? `<small>Published by ${esc(d.named_source)}</small>` : ''}</td><td>${esc(THREAT_KIND(i))}${d.severity ? `<small>Severity: ${esc(d.severity)}</small>` : ''}</td><td>${by(g.found)}</td><td>${g.first_seen ? `<small>First ${when(g.first_seen)}</small>` : ''}${when(g.last_seen) || muted('Not stated')}</td><td>${g.found.map(link).find(Boolean) || ''}</td></tr>`; } })}` : '';
        }
        function assessments(items) {
            const found = of(items, 'assessment');
            return found.length ? `${note('Each source uses its own scale. The values cannot be compared or added.')}${table(['Source', 'Assessment', 'Result', 'Last seen', ''], found.map(i => `<tr${mark(i.sources)}><td><strong>${esc(provider(i.provider))}</strong></td><td>${esc(i.value)}${i.host && i.host !== ui.seed().toLowerCase() ? `<small><code>${esc(place(i))}</code></small>` : ''}</td><td>${assessmentCell(i)}</td><td>${when(i.last_seen) || muted('Not stated')}</td><td>${link(i)}</td></tr>`).join(''))}` : '';
        }
        function history(items) {
            const dns = of(items, 'history'), refs = of(items, 'reference');
            return [dns.length ? grid('history', dns, { many: 'records', heads: ['DNS record', 'Source', 'First seen', 'Last seen'], text: i => `${i.value} ${provider(i.provider)}`, sort: { seen, name: ['Sort by record', (a, b) => compare(a.value, b.value)] }, row: i => `<tr${mark(i.sources)}><td><code>${esc(shown('', i.value.replace(/([\w-]+)\.([\w-]+)(?=\s|$)/g, '$1[.]$2')))}</code></td><td>${esc(provider(i.provider))}</td><td>${when(i.first_seen) || muted('Not stated')}</td><td>${when(i.last_seen) || muted('Not stated')}</td></tr>` }) : '',
                refs.length ? `<h5 class="shx-head">Named in public sources</h5>${table(['Publisher', 'Labels', 'Reported by', 'Last seen', ''], refs.map(i => `<tr${mark(i.sources)}><td><strong>${esc(i.value)}</strong></td><td>${some(list(i.details.labels), 5) || muted('None')}</td><td>${esc(provider(i.provider))}</td><td>${times(i)}</td><td>${link(i)}</td></tr>`).join(''))}` : ''].join('');
        }
        const SECTIONS = { network: ['Network & Ownership', 'lan', network, i => of(i, 'network', 'registration').length], services: ['Services & Technologies', 'dns', serviceSection, i => services(i).length + technologies(i).length, 'Seen by scans of the sources, not checked by MANTIS.'],
            vulnerabilities: ['Reported Vulnerabilities', 'bug_report', vulnerabilitySection, i => vulnerabilities(i).length], web: ['Web Intelligence', 'language', web, i => pagesOf(i).length], directories: ['Exposure Evidence', 'folder_open', openDirectory, (i, data) => of(i, 'open_directory').filter(o => kindOf(o) !== 'unverified_association').length + localOf(data).total],
            tls: ['Certificates', 'verified_user', certificates, i => certificatesOf(i).length], fingerprints: null, threat: ['Threat Intelligence', 'security', threat, i => threats(i).length], assessments: ['Provider Assessments', 'balance', assessments, i => of(i, 'assessment').length], history: ['Observation History', 'history', history, i => of(i, 'history', 'reference').length] };
        /** Only categories with evidence. `own` holds the ones that infra-results.js draws itself. */
        const sections = (items, data, own) => Object.entries(SECTIONS).map(([id, section]) => { const found = section ? { id, title: section[0], symbol: section[1], body: section[2](items, data), count: section[3](items, data), about: section[4] || '' } : { id, ...own[id] }; return found.body ? found : null; }).filter(Boolean);

        // ---- Overview ----
        const jump = (part, label) => `<button type="button" class="infra-link" data-infra-tab="observations" data-infra-part="${part}">${esc(label)}${icon('chevron_right')}</button>`;
        const card = (symbol, title, body, foot = '', attrs = '') => `<section class="infra-card"${attrs}><div class="infra-card-head"><h4>${icon(symbol)} ${esc(title)}</h4>${foot}</div>${body}</section>`;
        const adverse = i => Boolean(i.details.detections && (detections(i.details.detections).hits || detections(i.details.detections).maybe)) || BAD.test(i.details.verdict || '') || WARN.test(i.details.verdict || '');
        const realOpen = items => openGroups(items).filter(([kind]) => kind !== 'unverified_association').flatMap(([, found]) => found);
        /** Numbers of the metrics row. */
        const counts = (items, data) => ({ services: seedServices(items).length, technologies: technologies(items).length, vulnerabilities: vulnerabilities(items).length, exploited: vulnerabilities(items).filter(exploited).length, threats: threats(items).length, threatSources: sourcesOf(of(items, 'malware', 'threat', 'technique')).length,
            exposure: realOpen(items).length, exposureSources: sourcesOf(realOpen(items)).length, local: localOf(data).total, assessments: of(items, 'assessment').length });
        /** One line for each thing that matters: what, why it matters or how far it goes, who says it and when. Statements about the same thing share a line. */
        function findings(items, data) {
            const out = [], add = (rank, symbol, sources, seenAt, html, why, part) => out.push({ rank, symbol, sources, seenAt, html, why, part });
            const names = found => uniq(found.map(i => i.value)), said = sources => sources.map(provider).join(', '), latest = found => found.map(i => i.last_seen).filter(Boolean).sort().at(-1) || '';
            const malware = of(items, 'malware'), families = names(malware), about = i => families.some(name => i.value.toLowerCase().includes(name.toLowerCase()));
            const labels = of(items, 'threat').filter(i => !about(i)), same = of(items, 'threat').filter(about), open = realOpen(items), local = localOf(data);
            if (malware.length) add(1, 'coronavirus', sourcesOf([...malware, ...same]), latest([...malware, ...same]), `Associated with <strong>${esc(families.slice(0, 4).join(', '))}</strong>${families.length > 4 ? ` and ${families.length - 4} more` : ''}`, 'Reported associations. They are not verified and do not show who uses the host now.', 'threat');
            const vt = of(items, 'assessment').find(i => i.details.detections && adverse(i)), verdicts = of(items, 'assessment').filter(i => i.details.verdict && !/^(unknown|neutral|none)$/i.test(i.details.verdict)), rated = [...(vt ? [vt] : []), ...verdicts];
            if (rated.length) { const n = vt && detections(vt.details.detections);
                add(2, 'shield', sourcesOf(rated), latest(rated), [...(vt ? [`<strong>${n.hits} of ${n.total}</strong> engines report it as malicious${n.maybe ? `, ${n.maybe} as suspicious` : ''}`] : []), ...verdicts.slice(0, 3).map(i => `${esc(provider(i.provider))} rates it <strong>${esc(i.details.verdict)}</strong>${i.details.named ? `, ${esc(i.details.named)}` : ''}`)].join('. '), 'Every source uses its own scale. MANTIS adds no verdict of its own.', 'assessments'); }
            if (labels.length) add(4, 'label', sourcesOf(labels), latest(labels), `Labeled <strong>${esc(names(labels).slice(0, 4).join(', '))}</strong>${names(labels).length > 4 ? ` and ${plural(names(labels).length - 4, 'more label')}` : ''}`, 'Labels of the sources, without a check by MANTIS.', 'threat');
            if (open.length) add(5, 'folder_open', sourcesOf(open), latest(open), open.some(i => kindOf(i) === 'provider_reported') ? 'Reported as an <strong>open directory</strong>' : 'A page has the title of a <strong>file listing</strong>', 'This alone shows no malicious purpose. MANTIS did not open it.', 'directories');
            if (local.total) add(5, 'folder_open', [''], '', `OpenDir Hunt has <strong>${plural(local.total, 'record')}</strong> of this host`, 'Your own records.', 'directories');
            const cves = vulnerabilities(items), used = cves.filter(exploited);
            if (cves.length) add(6, 'bug_report', uniq(cves.flatMap(g => g.providers)), latest(cves), `<strong>${plural(cves.length, 'CVE')}</strong> listed by product version${used.length ? `, ${used.length} known to be exploited somewhere` : ''}`, 'Not confirmed. Nobody tested the host.', 'vulnerabilities');
            const found = seedServices(items);
            if (found.length) add(7, 'lan', uniq(found.flatMap(g => g.providers)), latest(found), `<strong>${plural(found.length, 'service')}</strong> seen by scans: ${esc(found.slice(0, 5).map(g => `${portOf(g)}${productsOf(g)[0] ? ` ${productsOf(g)[0]}` : ''}`).join(', '))}${found.length > 5 ? ` and ${found.length - 5} more` : ''}`, 'Seen from outside at the time of the scan.', 'services');
            return out.sort((a, b) => a.rank - b.rank).map(f => `<li${mark(f.sources)}>${icon(f.symbol)}<div>${f.html}<small>${esc(f.why)}</small></div><div class="infra-said">${f.sources.some(Boolean) ? esc(said(f.sources.slice(0, 3))) + (f.sources.length > 3 ? ` +${f.sources.length - 3}` : '') : 'MANTIS'}<small>${f.seenAt ? when(f.seenAt) : 'Time not stated'}</small></div>${jump(f.part, 'Details')}</li>`);
        }
        const exposureCard = (items, data) => { const groups = openGroups(items).filter(([kind]) => kind !== 'unverified_association'), local = localOf(data), exposed = of(items, 'exposure').map(i => ({ i, text: exposureText(i.details || {}) })).filter(e => e.text); return groups.length || local.total ? card('folder_open', 'Exposure', `<ul class="infra-lines">${groups.map(([kind, found]) => `<li${mark(sourcesOf(found))}><span>${esc(OPEN[kind][0])}<small>${by(found)}</small></span></li>`).join('')}
            ${exposed.slice(0, 2).map(({ i, text: t }) => `<li${mark(i.sources)}><span>${esc(t)}<small>${esc(provider(i.provider))}. Names and contents are not shown.</small></span></li>`).join('')}
            ${local.total ? `<li data-ai-withheld><span>${plural(local.total, 'record')} in OpenDir Hunt${local.items.some(r => r.relevance === 'threat') ? '<small>With a documented threat association</small>' : ''}</span></li>` : ''}</ul>`, jump('directories', 'Evidence')) : ''; };
        /** Etugen gets a panel of its own only when it says more than one kind of thing. Otherwise its statements stand with those of the other sources. */
        function etugenCard(items) {
            const mine = items.filter(i => i.provider === 'etugen'), host = mine.find(i => i.value === 'Risk score by Etugen'), labels = kind => uniq(mine.filter(i => i.category === 'threat' && kindOf(i) === kind).map(i => i.value)), techniques = uniq(of(mine, 'technique').map(i => i.value));
            const told = [['Classification', labels('Classification').join(', ')], ['Risk score', host ? scoreText(host) : ''], ['Tags', labels('Tag').join(', ')], ['ATT&CK techniques', techniques.length > 6 ? `${techniques.slice(0, 6).join(', ')} and ${techniques.length - 6} more` : techniques.join(', ')]].filter(([, v]) => v);
            if (told.length < 2) return '';
            const seenAt = mine.filter(i => ['assessment', 'threat', 'malware'].includes(i.category)), last = seenAt.map(i => i.last_seen).filter(Boolean).sort().at(-1), firstAt = seenAt.map(i => i.first_seen).filter(Boolean).sort()[0], record = [host, ...mine].find(i => i?.reference);
            return card('radar', 'Etugen Intelligence', rows([...told, ['Observed', firstAt || last ? { html: `${firstAt ? when(firstAt) : muted('Start not stated')} to ${last ? when(last) : muted('not stated')}` } : ''], ['Record', record ? { html: link(record) } : '']]), jump('threat', 'Statements'), mark(['etugen']));
        }
        const serviceCard = items => { const found = seedServices(items), tech = technologies(items), named = uniq(tech.map(g => [g.found[0].value, first(g.found, i => i.details.version)].filter(Boolean).join(' '))).filter(name => !found.some(g => productsOf(g).some(p => p.toLowerCase() === name.toLowerCase())));
            return found.length || tech.length ? card('lan', 'Services and Technologies', `${found.length ? table(['Port', 'Product', 'Protocol', 'Sources', 'Last seen'], found.slice(0, 6).map(g => `<tr${mark(g.providers)}><td class="infra-port"><strong>${esc(portOf(g))}</strong></td><td>${esc(productsOf(g)[0] || '') || muted('Not identified')}</td><td>${esc(g.protocol[0] || '') || muted('Not stated')}</td><td>${by(g.found)}</td><td>${when(g.last_seen) || muted('Not stated')}</td></tr>`).join('')) : ''}${named.length ? `<p class="vtr-note"${mark(uniq(tech.flatMap(g => g.providers)))}>Also identified: ${esc(named.slice(0, 8).join(', '))}${named.length > 8 ? ` and ${named.length - 8} more` : ''}</p>` : ''}`, jump('services', found.length > 6 ? `All ${found.length} services` : 'Evidence')) : ''; };
        /** One line of an assessment, in the words and on the scale of the source. */
        function assessmentLine(i) {
            const d = i.details || {}, parts = [], small = text => `<span class="vtr-muted">${esc(text)}</span>`;
            if (d.detections) { const n = detections(d.detections); parts.push(badge(n.hits ? 'high' : n.maybe ? 'medium' : 'neutral', `${n.hits} of ${n.total} engines`)); }
            if (d.verdict) parts.push(verdictBadge(d.verdict));
            if (typeof d.score === 'number') parts.push(`<strong>${esc(d.score)}</strong> ${small(d.scale || 'Scale not stated')}`);
            if (list(d.labels).length) parts.push(esc(d.labels.slice(0, 4).join(', ')) + (d.labels.length > 4 ? ` ${small(`+${d.labels.length - 4}`)}` : ''));
            if (d.named) parts.push(small(d.named));
            if (!parts.length && list(d.not_set).length) parts.push(small(`None of ${plural(d.not_set.length, 'flag')} is set`));
            return parts.join(' ') || muted('Nothing stated');
        }
        const threatCard = items => { const told = new Set(), found = of(items, 'assessment').filter(i => { const k = `${i.provider}|${i.value}|${assessmentLine(i)}`; return !told.has(k) && told.add(k); }).sort((a, b) => adverse(b) - adverse(a)); return found.length ? card('security', 'Threat Assessments', table(['Source', 'Assessment', 'Result', 'Last seen'], found.slice(0, 7).map(i => `<tr${mark(i.sources)}><td><strong>${esc(provider(i.provider))}</strong></td><td>${esc(i.value.replace(/ (by|in) .*$/, ''))}</td><td>${assessmentLine(i)}</td><td>${when(i.last_seen) || muted('Not stated')}</td></tr>`).join('')), jump('assessments', found.length > 7 ? 'All assessments' : 'Evidence')) : ''; };
        const country = items => { const own = of(items, 'network').filter(i => i.details.country && seedOnly(i)); return group(own, i => region(i.details.country)).map(g => ({ name: region(g.found[0].details.country), sources: g.providers })).sort((a, b) => b.sources.length - a.sources.length); };
        return { sections, findings, counts, exposureCard, etugenCard, serviceCard, threatCard, country, card, jump, spelled };
    };
})();
