/**
 * ThreatBook Community results of an IP lookup (IP Report: summary, basic, asn, ports, cas).
 * A classification such as CDN or Gateway describes the network and is not a threat finding.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml;
    const { rows, more, table, copyBtn, list, plain, has, sentence, readable } = window.IocVirusTotal.ui;
    const { utc } = window.IocThreatFox;

    // ThreatBook label guide: https://docs.threatbook.io/guide/threat-labels. Labels it does not rate stay neutral.
    const MALICIOUS = /^(c2|sinkhole c2|botnet|hijacked|phishing|fake website|malware|exploit|scanner|zombie|spam|coinminer|miningpool|(\w+ )*brute force)$/i;
    const SUSPICIOUS = /^(compromised|suspicious( \w+)?|reverse proxy|c2 panel|fake software downloader)$/i;
    const NETWORK = /^(((residential|http|socks\d?|web|open|public) )?proxy( \w+)?|vpn( \w+)?|tor( \w+)*|(full)?bogon|gateway|idc|dynamic ip|ddns|mobile|cdn|dns|backbone|icp|iot device|cloudwaf|ai gateway service|remote management tool|education|trusted|whitelist)$/i;
    const kindOf = label => { const t = String(label).replace(/[_-]+/g, ' ').trim(); return MALICIOUS.test(t) ? 'malicious' : SUSPICIOUS.test(t) ? 'suspicious' : NETWORK.test(t) ? 'network' : 'other'; };
    const TONES = { malicious: 'critical', suspicious: 'medium', network: 'neutral', other: 'neutral' };
    const badges = labels => labels.length ? { html: `<span class="vtr-tags">${labels.map(l => M.badge(TONES[kindOf(l)], l)).join('')}</span>` } : '';
    const day = value => { const m = /^(\d{4}-\d\d-\d\d)$/.exec(String(value || '')); return m ? utc(`${m[1]} 00:00:00`).replace(/, 00:00$/, '') : utc(value); };
    const na = '<span class="vtr-na">Not reported</span>';

    /** The report in one shape. The original response completes what earlier versions did not keep. */
    function reportOf(data) {
        const raw = plain(plain(data).data), n = plain(plain(data).normalized), summary = { ...plain(n.summary), ...plain(raw.summary) }, basic = plain(raw.basic), location = plain(basic.location), network = plain(n.network), asn = plain(raw.asn), normAsn = plain(n.asn);
        const judgments = [...new Set([summary.judgements, summary.judgments, plain(n.summary).judgments].flatMap(list).filter(j => typeof j === 'string' && j.trim()))];
        return { answered: Object.keys(raw).length > 0 || Object.keys(n).length > 0, judged: [summary.judgements, summary.judgments].some(Array.isArray), judgments, whitelist: typeof summary.whitelist === 'boolean' ? summary.whitelist : null, first: summary.first_seen || '', last: summary.last_seen || '',
            carrier: basic.carrier || network.carrier || '', country: location.country || network.country || '', code: location.country_code || network.country_code || '', province: location.province || network.province || '', city: location.city || network.city || '', lat: location.lat || network.latitude || '', lng: location.lng || network.longitude || '',
            asn: asn.number ?? normAsn.number ?? null, asnName: asn.info || normAsn.name || '', rank: asn.rank ?? normAsn.rank ?? null,
            services: list(raw.ports).length ? list(raw.ports).filter(p => p && typeof p === 'object') : list(n.services),
            certificates: list(raw.cas).length ? list(raw.cas).filter(c => c && typeof c === 'object').map(c => ({ protocol: c.protocol, port: c.port, ...plain(c.digital_certificate) })) : list(n.certificates).map(c => ({ ...c, ...plain(c.fingerprints), verify: c.signature_algorithm, begin: c.valid_from, end: c.valid_to })),
            relationships: list(n.relationships) };
    }

    function services(items) {
        const columns = [['Service', p => esc(p.module || p.protocol || '')], ['Product', p => esc(p.product || '')], ['Version', p => esc(p.version || '')], ['Details', p => p.detail ? `<details class="pdr-long"><summary>Show</summary>${typeof p.detail === 'object' ? readable(p.detail) : `<code>${esc(p.detail)}</code>`}</details>` : '']].filter(([, get]) => items.some(get));
        const row = p => `<tr><td class="vtr-mono">${esc(p.port ?? '') || na}</td>${columns.map(([, get]) => `<td>${get(p) || na}</td>`).join('')}</tr>`, heads = ['Port', ...columns.map(([h]) => h)];
        return `${table(heads, items.slice(0, 15).map(row).join(''))}${items.length > 15 ? more('More services', table(heads, items.slice(15).map(row).join('')), String(items.length - 15)) : ''}
            <p class="vtr-note">Reported by ThreatBook without an observation time. The services may have changed, and MANTIS did not check them.</p>`;
    }
    const STATUS = { 0: 'Normal', 1: 'Expired', 2: 'Invalid', 3: 'Self-signed' };
    function certificate(c, _, all) {
        const name = /CN\s*=\s*([^,/;]+)/i.exec(c.subject || '')?.[1]?.trim() || c.subject || 'Certificate without subject', status = c.status_desc || STATUS[c.status] || '', begin = c.begin || c.start, end = c.end;
        const known = ['protocol', 'port', 'subject', 'issuer', 'fingerprint', 'sha256', 'sha1', 'md5', 'purpose', 'verify', 'status', 'status_desc', 'revoked', 'revoke_time', 'revoked_time', 'begin', 'start', 'end', 'serial_number', 'valid_from', 'valid_to', 'signature_algorithm', 'fingerprints'];
        const code = (v, label) => v ? { html: `<span class="tfx-value"><code>${esc(v)}</code>${copyBtn(v, label)}</span>` } : '';
        return `<details class="vtr-more tfx-fold"${all.length === 1 ? ' open' : ''}><summary><strong class="vtr-mono">${esc(name)}</strong> <span>${esc([[c.protocol, c.port].filter(has).join(' '), status, end ? `ends ${day(end)}` : '', c.revoked === true ? 'revoked' : ''].filter(Boolean).join(', '))}</span></summary><div>
            ${rows([['Subject', c.subject, true], ['Issuer', c.issuer, true], ['Valid from', day(begin)], ['Valid to', day(end)], ['Status given by ThreatBook', status], ['Revoked', c.revoked === true ? 'Yes' : c.revoked === false ? 'No' : ''], ['Revocation time', day(c.revoke_time || c.revoked_time)], ['Serial number', code(c.serial_number, 'serial number')], ['Fingerprint', code(c.fingerprint || c.sha1, 'fingerprint')], ['SHA-256', code(c.sha256, 'SHA-256')], ['Signature algorithm', c.verify]])}
            ${c.purpose ? more('Purpose', `<p class="vtr-note">${esc(String(c.purpose).split('|').join(', '))}</p>`) : ''}${Object.keys(c).some(k => !known.includes(k) && has(c[k])) ? more('More fields', rows(Object.entries(c).filter(([k, v]) => !known.includes(k) && has(v)).map(([k, v]) => [sentence(k), typeof v === 'object' ? { html: readable(v) } : String(v)]))) : ''}</div></details>`;
    }

    function sections(data, { indicator, at }) {
        at = data.collected_at || at; // a cached answer keeps the time of its request
        const r = reportOf(data), certs = r.certificates;
        const content = r.judgments.length || r.whitelist !== null || r.first || r.last || r.carrier || r.country || r.asn !== null || r.services.length || certs.length;
        if (!r.answered || !content) return [];
        const by = kind => r.judgments.filter(j => kindOf(j) === kind), threats = [...by('malicious'), ...by('suspicious')], cards = [];
        const part = (title, symbol, html) => cards.push({ title, icon: symbol, html: `<div class="vtr vt-details-grid">${html}</div>` });
        part('Intelligence Overview', 'description', `${rows([['Threat classification', threats.length ? badges(threats) : 'None reported'], ['Network classification', badges(by('network'))], ['Other classification', badges(by('other'))], ['Whitelist', r.whitelist === null ? 'Not reported' : r.whitelist ? 'On the ThreatBook whitelist' : 'Not on the whitelist'],
                ['Observed services', r.services.length ? String(r.services.length) : ''], ['Certificates', certs.length ? String(certs.length) : ''], ['Intelligence first found', day(r.first)], ['Intelligence last found', day(r.last)], ['Collected by MANTIS', at ? utc(new Date(at).toISOString()) : '']])}
            <p class="vtr-note">${threats.length ? 'The classification is ThreatBook\'s own. The Community report gives no score, confidence or severity.' : r.judgments.length ? 'ThreatBook describes the network only and reports no threat. This is not a statement that the address is safe.' : r.judged ? 'ThreatBook gave no judgment. This is neither a threat finding nor a statement that the address is safe.' : 'The response contains no judgment field, so ThreatBook\'s view of this address is unknown.'}${r.whitelist ? ' A whitelist entry does not guarantee that the address is safe.' : ''}</p>`);
        const place = [r.city, r.province].filter((v, i, all) => v && all.indexOf(v) === i).join(', '), facts = [['Carrier or organization', r.carrier], ['ASN', r.asn !== null ? `AS${r.asn}` : '', true], ['ASN name', r.asnName], ['ASN rank', has(r.rank) ? { html: `${esc(r.rank)} <small title="The Community documentation does not explain this value">not explained by ThreatBook</small>` } : ''], ['Country', [r.country, r.country && r.code ? `(${r.code})` : r.code].filter(Boolean).join(' ')], ['Region and city', place], ['Coordinates', r.lat && r.lng ? `${r.lat}, ${r.lng}` : '']];
        if (facts.some(([, v]) => v)) part('Network Information', 'public', `${rows(facts)}<p class="vtr-note">The location describes the network registration. It is not the location or nationality of an attacker.</p>`);
        if (r.services.length) part('Observed Services', 'dns', services(r.services));
        if (certs.length) part('SSL/TLS Certificates', 'lock', `${certs.slice(0, 5).map(certificate).join('')}${certs.length > 5 ? more('More certificates', certs.slice(5).map(certificate).join(''), String(certs.length - 5)) : ''}<p class="vtr-note">An expired or self-signed certificate alone is not evidence of malicious activity.</p>`);
        // Location, network, service and certificate facts repeat the sections above. Only names taken from certificates add something.
        const names = r.relationships.filter(x => x?.relation === 'references' && x.target);
        if (names.length) part('Derived Relationships', 'hub', `<p class="vtr-note">MANTIS read these names from the certificate subjects above. ThreatBook did not report them as relationships.</p>${table(['Address', 'Relation', 'Name', 'Taken from'], names.slice(0, 50).map(x => `<tr><td class="vtr-mono">${esc(indicator)}</td><td>Certificate names</td><td><span class="tfx-value"><code>${esc(x.target)}</code>${copyBtn(x.target, 'name')}</span></td><td class="vtr-mono">${esc(x.source)}</td></tr>`).join(''))}`);
        return cards;
    }

    window.IocThreatBook = { sections, reportOf, kindOf };
})();
