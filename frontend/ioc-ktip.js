/**
 * Kaspersky TIP results of an IOC lookup or keyword search, and the access check in Settings.
 * Zones, detections and matches are statements by Kaspersky. Text from reports and forums is shown as text and never loaded.
 */
(() => {
    const M = window.MantisUtils, esc = M.escapeHtml, icon = M.icon;
    const { rows, more, table, copyBtn, external, list, plain, has, count } = window.IocVirusTotal.ui;
    const SIZE = 10, NONE = 'Not reported';
    const objects = value => list(value).filter(v => v && typeof v === 'object');
    /** 0 and false are answers. null means that Kaspersky has no value. A field that is missing was not sent. */
    const word = value => value === null || value === '' ? NONE : value === true ? 'Yes' : value === false ? 'No' : typeof value === 'number' ? value.toLocaleString() : String(value);
    /** Dates such as 1970-01-01 stand for "no date" in many systems. Kaspersky does not document them, so the original stays visible. */
    const time = value => !has(value) ? word(value ?? null) : /^(0001-01-01|1601-01-01|1970-01-01)/.test(value) ? `No valid date (${String(value).slice(0, 10)})` : window.IocThreatFox.utc(value);
    const bytes = value => has(value) && Number.isFinite(Number(value)) ? `${M.formatBytes(Number(value))} (${Number(value).toLocaleString()} bytes)` : word(value ?? null);
    const label = key => String(key).replace(/_/g, ' ').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/^./, c => c.toUpperCase());

    // Zones and their meaning: https://tip.kaspersky.com/Help/Doc_data/en-US/AboutZones.htm
    const ZONES = { red: ['critical', 'Red', 'Dangerous'], orange: ['high', 'Orange', 'Not trusted'], yellow: ['medium', 'Yellow', 'Adware and other'], grey: ['neutral', 'Grey', 'Not categorized'], gray: ['neutral', 'Grey', 'Not categorized'], green: ['valid', 'Green', 'No threats detected'] };
    const zone = (value, long = false) => { const z = ZONES[String(value ?? '').toLowerCase()]; return z ? M.badge(z[0], long ? `${z[1]}: ${z[2]}` : z[1], `${z[2]}, according to Kaspersky`) : esc(word(value ?? null)); };
    const pivot = (value, type) => `<span class="tfx-value"><a href="#" class="pivot-link" data-type="${type}" data-indicator="${esc(value)}"><code${type === 'hash' ? ` class="is-hash" title="${esc(value)}"` : ''}>${esc(value)}</code></a>${copyBtn(value, type === 'hash' ? 'hash' : type)}</span>`;
    const readable = (value, depth = 0) => {
        if (!value || typeof value !== 'object') return esc(word(value ?? null));
        if (Array.isArray(value)) return !value.length ? 'None' : value.every(v => !v || typeof v !== 'object') ? esc(value.map(v => word(v ?? null)).join(', ')) : `<ul class="vtr-names">${value.slice(0, 50).map(v => `<li>${readable(v, depth + 1)}</li>`).join('')}</ul>${value.length > 50 ? `<p class="vtr-note">The first 50 of ${value.length} are shown.</p>` : ''}`;
        return depth > 5 ? 'More data is in the saved response.' : rows(Object.entries(value).map(([k, v]) => [label(k), { html: readable(v, depth + 1) }])) || 'None';
    };
    const technique = text => { const id = /T\d{4}(?:\.\d{3})?/.exec(text || '')?.[0]; return id ? external(`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`, text) : esc(word(text ?? null)); };
    const CELL = {
        text: v => esc(word(v ?? null)), country: v => has(v) ? M.country(v) : NONE, code: v => has(v) ? `<code>${esc(v)}</code>` : NONE, num: v => esc(word(v ?? null)), time: v => { const at = time(v); return esc(at).replace(/^(.+?,) (.+)$/, '<span class="vtr-when">$1</span> <span class="vtr-when">$2</span>'); }, size: v => esc(bytes(v)), zone: v => zone(v),
        hash: v => /^[a-f0-9]{32}([a-f0-9]{8}|[a-f0-9]{32})?$/i.test(v || '') ? pivot(v, 'hash') : esc(word(v ?? null)), domain: v => has(v) ? pivot(v, 'domain') : NONE, ip: v => has(v) ? pivot(v, 'ip') : NONE,
        url: (v, row) => has(v) ? `<span class="tfx-value"><code>${esc(v)}</code>${copyBtn(v, 'address')}</span>${row.IsUrlTruncated ? '<small class="tfx-desc">Kaspersky removed private data from this address.</small>' : ''}` : NONE,
        list: v => Array.isArray(v) ? v.length ? esc(v.join(', ')) : 'None' : esc(word(v ?? null)), any: v => readable(v ?? null), mitre: technique, percent: v => has(v) ? `${esc(v)}%` : NONE,
        cve: v => /^CVE-\d{4}-\d{4,}$/i.test(v || '') ? external(`https://nvd.nist.gov/vuln/detail/${v}`, v) : esc(word(v ?? null)), severity: v => esc(v ? [v.level, has(v.score) ? `CVSS ${v.score}` : ''].filter(Boolean).join(', ') || NONE : NONE),
        categories: v => objects(v).length ? unique(objects(v).map(c => `${esc(category(c.Name))} ${zone(c.Zone)}`)).join('<br>') : 'None',
        actor: v => esc(word(v ?? null)), link: v => M.safeUrl(v) ? external(v, 'Open description') : esc(word(v ?? null)), feeds: v => esc(list(v).map(feed).join(', ') || 'None')
    };
    const category = name => M.badge ? String(name || NONE).replace(/^CATEGORY_/, '').replace(/_/g, ' ').toLowerCase().replace(/\bc and c\b/, 'C&C').replace(/^./, c => c.toUpperCase()) : name;
    const feed = name => String(name).replace(/_/g, ' ');

    // One definition for each documented list: title, explanation, columns [heading, field, type]. A field without a column goes to "Other fields".
    const Z = ['Zone', 'Zone', 'zone'], DET = ['Detected object', 'DetectionName'], FIRST = ['First seen', 'FirstSeen', 'time'], LAST = ['Last seen', 'LastSeen', 'time'];
    const started = [Z, ['MD5', 'Md5', 'hash'], ['Name', 'Name'], ['Location', 'Location'], ['Path', 'Path', 'code'], DET, ['Times', 'HitsCount', 'num'], ['Last start', 'LastStartDate', 'time']];
    const downloaded = [Z, ['MD5', 'Md5', 'hash'], ['Name', 'Name'], ['Location', 'Location'], ['Path', 'Path', 'code'], DET, ['Times', 'HitsCount', 'num'], ['Last download', 'LastDownloadDate', 'time']];
    const urls = heading => [Z, ['Web address', 'Url', 'url'], ['Domain', 'Domain', 'domain'], ['IP addresses', 'IpsCount', 'num'], [heading, 'LastDownloadDate', 'time']];
    const files = (hits, field, url) => [Z, ['MD5', 'Md5', 'hash'], DET, [hits, field, 'num'], FIRST, LAST, ...(url ? [['Web address', 'Url', 'url']] : [])];
    const certificate = [['Owner', 'Vendor'], ['Publisher', 'Publisher'], ['Serial number', 'SerialNumber', 'code'], ['Issued', 'Issued', 'time'], ['Expires', 'Expires', 'time'], ['Signed', 'TimeStamp', 'time'], ['Trusted', 'IsTrusted'], ['Revoked', 'IsRevoked'], ['Discredited', 'IsDiscredited'], ['In the file', 'IsDirectlySigned']];
    const refers = [Z, ['Web address', 'Url', 'url'], LAST], masks = [Z, ['Mask', 'NormalizedMask', 'code'], ['Type', 'MaskType'], ['Data feeds', 'FeedNames', 'feeds']];
    const unpacked = (who) => [['Level', 'Level', 'num'], Z, ['MD5', `${who}MD5`, 'hash'], ['Type', `${who}FileType`], ['Size', `${who}FileSize`, 'size'], ['Detected object', `${who}DetectionName`], [who === 'Child' ? 'Parent' : 'Child', who === 'Child' ? 'ParentMD5' : 'ChildMD5', 'hash']];
    const LISTS = {
        DetectionsInfo: ['Detected objects', 'Names that Kaspersky products use for this file.', [Z, DET, ['Method', 'DetectionMethod'], ['Last detected', 'LastDetectDate', 'time'], ['Description', 'DescriptionUrl', 'link']]],
        Actors: ['Matched threat actors', '', [['Actor', 'Name', 'actor'], ['Similarity', 'Similarity', 'percent'], ['Kaspersky ID', 'Id', 'code']]],
        Software: ['Matched software', '', [['Software', 'Name'], ['Similarity', 'Similarity', 'percent'], ['Kaspersky ID', 'Id', 'code']]],
        RelatedAptReports: ['Kaspersky reports that include this object', '', [['Report', 'Title'], ['Type', 'Type'], ['Updated', 'UpdateDate', 'time'], ['Report ID', 'Id', 'code']]],
        FileAccessedUrls: ['Web addresses that the file accessed', '', urls('Last access')], FileDownloadedFromUrls: ['Web addresses the file was downloaded from', '', urls('Last download')],
        FileStartedObjects: ['Objects that started this file', '', started], FileStartedBy: ['Objects started by this file', '', started],
        FileDownloadedBy: ['Objects that downloaded this file', '', downloaded], FileDownloadedObjects: ['Objects downloaded by this file', '', downloaded],
        FileUnpackedFrom: ['Containers of this file', 'Level 0 is the direct container.', unpacked('Parent')], FileUnpackedObjects: ['Files unpacked from this file', 'Level 0 is a direct child.', unpacked('Child')],
        TTPs: ['MITRE ATT&CK techniques', 'Seen in Kaspersky Sandbox. The severity describes the action, not the file.', [['Technique', 'mitre', 'mitre'], ['Severity', 'severity'], ['Observed behavior', 'details']]],
        ExploitedVulnerabilities: ['Exploited vulnerabilities', '', [['CVE', 'id', 'cve'], ['Severity', 'severity', 'severity'], ['EPSS', 'epss', 'num'], ['Description', 'description']]],
        FileCertificates: ['Certificates of the file', '', certificate], FileParentCertificates: ['Certificates of containers', '', [...certificate, ['Container MD5', 'ParentMd5', 'hash']]],
        FileNames: ['File names', 'Seen on computers with Kaspersky software.', [['Name', 'FileName', 'code'], ['Times', 'FileNamesHitsCount', 'num']]], FilePaths: ['File paths', 'Seen on computers with Kaspersky software.', [['Location', 'Location'], ['Path', 'Path', 'code'], ['Times', 'FilePathHitsCount', 'num']]],
        FilesDownloadedFromIp: ['Files downloaded from this address', '', files('Downloads', 'DownloadHitsCount', true)], FilesDownloaded: ['Files downloaded from here', '', files('Downloads', 'DownloadHitsCount', true)], FilesAccessed: ['Files that accessed this object', '', files('Times', 'AccessHitsCount')],
        HostedUrls: ['Hosted web addresses', '', [Z, ['Web address', 'Url', 'url'], ['Times', 'UrlHitsCount', 'num'], FIRST, LAST]],
        IpDnsResolutions: ['Domains that resolved to this address', '', [Z, ['Domain', 'Domain', 'domain'], ['Times', 'HitsCount', 'num'], FIRST, LAST, ['Most in one day', 'DailyPeak', 'num'], ['Peak date', 'PeakDate', 'time'], ['Categories', 'Categories', 'categories']]],
        DomainDnsResolutions: ['Addresses this domain resolved to', '', [Z, ['IP address', 'Ip', 'ip'], ['Threat score', 'ThreatScore', 'num'], ['Country', 'CountryCode', 'country'], ['Status', 'Status'], ['Times', 'HitsCount', 'num'], FIRST, LAST, ['Most in one day', 'DailyPeak', 'num'], ['Peak date', 'PeakDate', 'time']]],
        Subdomains: ['Subdomains', '', [Z, ['Subdomain', 'Subdomain', 'domain'], ['Web addresses', 'UrlsCount', 'num'], ['Files', 'FilesCount', 'num'], FIRST]],
        UrlReferrals: ['Web addresses that refer to this object', '', refers], UrlReferredTo: ['Web addresses this object refers to', '', refers],
        FeedMasks: ['Masks in Kaspersky Data Feeds', '', masks],
        SimilarFiles: ['Similar files', 'Kaspersky found these by similarity. A similar file is not the same file.', [Z, ['MD5', 'Md5', 'hash'], ['Confidence', 'Confidence', 'num'], ['Status', 'Status'], DET, ['Type', 'Type'], ['Size', 'Size', 'size'], ['Times, rounded', 'Hits', 'num'], FIRST, LAST]],
        HostSimilarDomains: ['Similar domains', 'The names are similar. This does not show that the domains are related.', [Z, ['Domain', 'Domain', 'domain'], ['Registered', 'Registration', 'time'], ['Expires', 'Expiration', 'time'], ['Status', 'Status'], ['Open ports', 'PortStatus', 'any']]],
        reporting: ['Reports that match the search', 'Found by full-text search. A match does not show that the report is about this object.', [['Report', 'title'], ['Group', 'report_group'], ['Published', 'published', 'time'], ['Updated', 'updated', 'time'], ['Actors', 'tags_actors', 'list'], ['Industries', 'tags_industry', 'list'], ['Regions', 'tags_geo', 'list'], ['Summary', 'description', 'long'], ['Matching text', 'matched_text', 'fold'], ['Report ID', 'id', 'code']]],
        osint_articles: ['Articles in open sources', 'Sources can lead to dangerous pages, so they are not links.', [['Published', 'publication_date', 'time'], ['Source', 'source', 'url'], ['Known hash types', 'hash_type', 'list']]],
        dark_web: ['Dark web posts', 'Sources can lead to dangerous pages, so they are not links.', [['Published', 'publication_date', 'time'], ['Title', 'title'], ['Category', 'category'], ['Text', 'content', 'long'], ['Source', 'source', 'url']]],
        surface_web: ['Social media posts', 'Sources can lead to dangerous pages, so they are not links.', [['Published', 'publication_date', 'time'], ['Title', 'title'], ['Text', 'content', 'long'], ['Source', 'source', 'url']]],
        vulnerabilities: ['Vulnerabilities', '', [['CVE', 'id', 'cve'], ['Severity', 'severity'], ['CVSS', 'cvss_score', 'num'], ['CVSS version', 'cvss_version'], ['EPSS', 'epss', 'num'], ['Exploitation', 'exploitation'], ['Published', 'published', 'time'], ['Updated', 'updated', 'time'], ['Description', 'description', 'long']]],
        infrastructure: ['Campaign infrastructure', 'Addresses that Kaspersky links to campaigns.', [['IP address', 'ip', 'ip'], ['Threats', 'threats', 'any'], ['Tags', 'tags', 'any'], ['Type', 'type'], ['ASN', 'asn'], ['Network', 'asn_name'], ['Country', 'country_code', 'country'], ['First seen', 'first_seen', 'time'], ['Last seen', 'last_seen', 'time']]]
    };
    CELL.long = v => !has(v) ? NONE : String(v).length <= 140 ? esc(v) : `${esc(String(v).slice(0, 120))}... <details class="pdr-long"><summary>Full text</summary><p class="otr-text">${esc(String(v).slice(0, 20000))}</p></details>`;
    CELL.fold = v => list(v).length ? `<details class="pdr-long"><summary>Show</summary>${objects(v).map(m => `<p class="otr-text">${esc([m.source, list(m.fragment).join(' ... ')].filter(has).join(': '))}</p>`).join('')}</details>` : 'None';
    const HIDDEN = new Set(['IsUrlTruncated', 'pdfs', 'executive_summary_language', 'executive_summary_text']);
    const SEARCH = ['reporting', 'osint_articles', 'dark_web', 'surface_web', 'vulnerabilities'];

    // ---- Data of one lookup ----
    const answer = data => { const l = plain(data.lookup); return Object.keys(l).length ? l : plain(data.zonelookup); };
    /** Section names differ in case between the request and the answer, so the case is ignored. */
    const section = (data, name) => { const l = answer(data), key = Object.keys(l).find(k => k.toLowerCase() === name.toLowerCase()); return key ? l[key] : undefined; };
    const context = data => plain(data.search_context || (SEARCH.some(k => k in data) || 'osint_summary' in data ? data : null));
    const GENERAL = ['FileGeneralInfo', 'IpGeneralInfo', 'DomainGeneralInfo', 'UrlGeneralInfo'];
    const general = data => plain(GENERAL.map(n => section(data, n)).find(Boolean));
    function rowsOf(data, name) {
        if (SEARCH.includes(name)) return objects(plain(context(data)[name]).items);
        if (name === 'RelatedAptReports') return objects(general(data).RelatedAptReports);
        if (name === 'SimilarFiles' || name === 'HostSimilarDomains') return objects(plain(data.similar).rows || section(data, name));
        if (name === 'infrastructure') return objects(plain(data.infrastructure).matches);
        return objects(section(data, name));
    }
    const limitOf = data => Number(data.limit) || (data.lookup ? 20 : 0);  // earlier versions asked for 20

    // ---- Lists ----
    const views = new WeakMap();
    const viewOf = (data, name) => { if (!views.has(data)) views.set(data, {}); const v = views.get(data); return v[name] ||= { q: '', page: 1 }; };
    function listBody(data, name) {
        const [, , columns] = LISTS[name], all = rowsOf(data, name), view = viewOf(data, name), q = view.q.trim().toLowerCase();
        const found = q ? all.filter(r => JSON.stringify(r).toLowerCase().includes(q)) : all, pages = Math.max(1, Math.ceil(found.length / SIZE)), page = view.page = Math.min(Math.max(1, view.page), pages), from = (page - 1) * SIZE;
        const used = columns.filter(([, field]) => all.some(r => field in r)), fields = new Set([...columns.map(c => c[1]), ...HIDDEN]);
        const rest = r => Object.fromEntries(Object.entries(r).filter(([k, v]) => !fields.has(k) && has(v))), other = all.some(r => Object.keys(rest(r)).length);
        const line = r => `<tr>${used.map(([, field, type]) => `<td>${field in r ? CELL[type || 'text'](r[field], r) : 'Not returned'}</td>`).join('')}${other ? `<td>${Object.keys(rest(r)).length ? readable(rest(r)) : ''}</td>` : ''}</tr>`;
        return `${found.length ? table([...used.map(c => c[0]), ...(other ? ['Other fields'] : [])], found.slice(from, from + SIZE).map(line).join('')) : '<p class="vtr-note" role="status">No record matches the search.</p>'}
            ${pages > 1 ? `<div class="sigma-pagination-bar otr-pager" style="display:flex"><span class="sigma-pagination-info">Showing ${from + 1}-${Math.min(from + SIZE, found.length)} of ${count(found.length, 'record')}</span><div class="sigma-pagination-controls">
                <button type="button" class="sigma-page-btn" data-ktx="page" data-page="${page - 1}"${page <= 1 ? ' disabled' : ''}>${icon('chevron_left')} Prev</button><span class="vtr-note">Page ${page} of ${pages}</span><button type="button" class="sigma-page-btn" data-ktx="page" data-page="${page + 1}"${page >= pages ? ' disabled' : ''}>Next ${icon('chevron_right')}</button></div></div>` : ''}`;
    }
    function listHtml(data, name, open = false) {
        const all = rowsOf(data, name), [title, note] = LISTS[name];
        if (!all.length) return '';
        const total = SEARCH.includes(name) ? Number(plain(context(data)[name]).total_count) || 0 : 0, cut = !SEARCH.includes(name) && limitOf(data) && all.length >= limitOf(data) && !['DetectionsInfo', 'FileParentCertificates', 'RelatedAptReports'].includes(name);
        return more(title, `<div class="vtr" data-ktx-list="${name}">${note ? `<p class="vtr-note">${esc(note)}</p>` : ''}
            ${all.length > SIZE ? `<div class="vtr-rel-head"><input type="search" class="sigma-filter-select" data-ktx-search placeholder="Search" aria-label="Search: ${esc(title)}" value="${esc(viewOf(data, name).q)}"></div>` : ''}
            <div class="vtr" data-ktx-body>${listBody(data, name)}</div>${total > all.length || cut ? `<p class="vtr-note">${total > all.length ? `Kaspersky found ${total.toLocaleString()} records and sent the first ${all.length}.` : `MANTIS asks for up to ${limitOf(data)} records of each section. Kaspersky can have more.`}</p>` : ''}</div>`, total > all.length ? `${all.length} of ${total.toLocaleString()}` : `${all.length}${cut ? ' or more' : ''}`, open);
    }
    const lists = (data, names, open = 1) => names.map(n => listHtml(data, n, rowsOf(data, n).length > 0 && (open-- > 0 || rowsOf(data, n).length <= 10))).join('');
    /** Kaspersky can repeat a value. Each is shown once, at most 20. */
    const unique = parts => { const all = [...new Set(parts)]; return all.length > 20 ? [...all.slice(0, 20), `<span class="vtr-note">and ${all.length - 20} more</span>`] : all; };
    const tags = (title, values, format = String) => list(values).length ? `<div class="vtr"><h4 class="sbx-heading">${esc(title)}</h4><div class="vtr-tags">${list(values).map(v => `<span class="vtr-tag">${esc(format(v))}</span>`).join('')}</div></div>` : '';

    // ---- Facts ----
    const FACTS = {
        ThreatScore: ['Threat score, 0 to 100', v => word(v)], HitsCount: ['Popularity, number of hits'], HasApt: ['Related to an APT attack'], FirstSeen: ['First seen', time], LastSeen: ['Last seen', time], Type: ['File type'], Size: ['File size', bytes], Packer: ['Packer'],
        Signer: ['Signed by'], SignerStatus: ['Trust in the signature'], SignerZone: ['Zone of the signer', v => ({ html: zone(v) })], Status: ['Address status'], CountryCode: ['Country'], Ip: ['IP address'], Domain: ['Domain'], Url: ['Web address'], Host: ['Host'], Ipv4Count: ['IPv4 addresses'], UrlsCount: ['Known web addresses'], FilesCount: ['Known files'],
        SpamAttacks: ['Spam attacks'], SpamRatio: ['Share of spam in the content'], LastAttackDate: ['Latest attack', time], SpamAttackTypes: ['Attack types', v => list(v).join(', ') || 'None'],
        PhishingAttacks: ['Phishing attacks'], Regions: ['Regions, up to ten', v => has(v) ? String(v).split(',').map(s => s.trim()).filter(Boolean).join(', ') : NONE], Phishkit: ['Phishing kit'], StolenDataTypes: ['Stolen data', v => list(v).join(', ') || 'None'], AttackedIndustry: ['Attacked industry'], AttackedOrganization: ['Attacked organization'],
        DomainName: ['Domain'], Created: ['Registered', time], Updated: ['Updated', time], Changed: ['Changed', time], Expires: ['Expires', time], RegistrationOrganization: ['Registered by'], NameServers: ['Name servers', v => list(v).join(', ') || 'None'], DomainStatus: ['Domain status', v => list(v).join(', ') || 'None'],
        RangeStart: ['First address'], RangeEnd: ['Last address'], Name: ['Network name'], Description: ['Description', v => [].concat(v ?? []).join(', ') || NONE], Info: ['Registrar'], IanaId: ['IANA ID'], Email: ['Email']
    };
    const facts = (object, skip = [], order = []) => rows([...new Set([...order, ...Object.keys(plain(object))])].filter(k => k in plain(object) && !skip.includes(k)).map(k => {
        const v = object[k], [name, format] = FACTS[k] || [label(k)];
        return [name, format ? format(v) : v && typeof v === 'object' ? { html: readable(v) } : word(v)];
    }));
    /** Spam and phishing information arrives with zeros when nothing was reported. */
    const active = info => Object.entries(plain(info)).some(([, v]) => Array.isArray(v) ? v.length : has(v) && v !== 0 && v !== false);
    function abuse(data) {
        const part = (title, names) => { const info = names.map(n => section(data, n)).find(Boolean); return !info ? '' : active(info) ? `<h4 class="sbx-heading">${title}</h4>${facts(info)}` : rows([[title, 'Kaspersky reports no attacks']]); };
        return part('Phishing', ['IpPhishingInfo', 'HostPhishingInfo', 'UrlPhishingInfo']) + part('Spam', ['IpSpamInfo', 'HostSpamInfo', 'UrlSpamInfo']);
    }
    function whois(data) {
        const ip = section(data, 'IpWhoIs'), w = plain(ip || section(data, 'DomainWhoIsInfo') || section(data, 'UrlDomainWhoIs'));
        if (!Object.keys(w).length) return '';
        const contacts = objects(w.Contacts), registrar = plain(w.Registrar), net = plain(w.Net), asn = objects(w.Asn);
        const about = c => rows(Object.entries(c).filter(([k, v]) => has(v) && !(Array.isArray(v) && !v.length) && !['ContactType', 'ContactRole'].includes(k)).map(([k, v]) => [label(k), Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? { html: readable(v) } : word(v)]));
        return `${rows([['Network', asn.length ? { html: unique(asn.map(a => `${pivot(`AS${a.Number}`, 'infra')} ${esc(word(a.Description ?? null))}`)).join('<br>') } : '']])}${facts(net, [], ['Name', 'RangeStart', 'RangeEnd', 'Created', 'Changed'])}
            ${facts(w, ['Contacts', 'Registrar', 'Net', 'Asn', 'Type'], ['DomainName', 'Created', 'Updated', 'Expires', 'RegistrationOrganization', 'DomainStatus', 'NameServers'])}
            ${Object.keys(registrar).length ? `<h4 class="sbx-heading">Registrar</h4>${facts(registrar)}` : ''}
            ${contacts.length ? more('Contacts', contacts.map(c => `<h4 class="sbx-heading">${esc([c.ContactRole, c.ContactType].filter(has).join(', ') || 'Contact')}</h4>${about(c) || '<p class="vtr-note">No details were reported.</p>'}`).join(''), String(contacts.length)) : ''}`;
    }

    // ---- Cards ----
    const note = text => `<p class="vtr-note is-warn" role="status">${esc(text)}</p>`;
    function overview(data, at) {
        const g = general(data), z = section(data, 'Zone'), related = plain(section(data, 'RelatedObjects')), cats = objects(g.CategoriesWithZone), partial = !Object.keys(plain(data.lookup)).length;
        const hashes = [['MD5', g.Md5], ['SHA-1', g.Sha1], ['SHA-256', g.Sha256]].filter(([, v]) => has(v));
        return `${data.lookup_error ? note(`${data.lookup_error} ${partial ? 'Only the general information is shown.' : ''}`) : ''}${data.search_error ? note(`Reports and open sources could not be searched. ${data.search_error}`) : ''}
            ${rows([['Zone reported by Kaspersky', { html: zone(z, true) }], ['Malicious related objects', related.HasRedZone === undefined ? 'Not returned' : word(related.HasRedZone)]])}
            ${facts(g, ['Md5', 'Sha1', 'Sha256', 'Categories', 'CategoriesWithZone', 'RelatedAptReports'], ['ThreatScore', 'Type', 'Size', 'HitsCount', 'HasApt', 'FirstSeen', 'LastSeen'])}
            ${hashes.length ? table(['Hash', 'Value'], hashes.map(([n, v]) => `<tr><td>${n}</td><td><span class="tfx-value"><code>${esc(v)}</code>${copyBtn(v, n)}</span></td></tr>`).join('')) : ''}
            ${cats.length ? `<h4 class="sbx-heading">Categories</h4><div class="vtr-tags">${unique(cats.map(c => `<span class="vtr-tag">${esc(category(c.Name))} ${zone(c.Zone)}</span>`)).join('')}</div>` : tags('Categories', g.Categories, category)}
            <p class="vtr-note">${String(z).toLowerCase() === 'green' ? 'Green means that Kaspersky knows no threat. It does not prove that the object is safe. ' : ''}${data.collected_at || at ? `Collected by MANTIS: ${esc(time(new Date(data.collected_at || at).toISOString()))}. ` : ''}Popularity and dates come from computers that use Kaspersky products.</p>
            <div class="vtr-rel-head aip-period"><button type="button" class="sigma-btn-secondary hd-small" data-ktx="case">${icon('add')} Add to Case</button></div>`;
    }
    const refused = data => SEARCH.concat('osint_summary').map(k => [k, plain(plain(context(data)[k]).status)]).filter(([, s]) => Number(s.code) >= 400);
    const NAMES = { reporting: 'Reports', osint_articles: 'Open source articles', osint_summary: 'AI summary', dark_web: 'Dark web', surface_web: 'Social media', vulnerabilities: 'Vulnerabilities' };
    const REASON = { 402: 'the license has expired', 403: 'not part of the subscription', 429: 'the quota is used up', 451: 'an agreement has not been accepted' };
    const refusedHtml = data => refused(data).length ? note(`Not searched: ${refused(data).map(([k, s]) => `${NAMES[k]} (${REASON[s.code] || `HTTP ${s.code}`})`).join(', ')}.`) : '';
    function summaryHtml(data) {
        const s = plain(context(data).osint_summary).data;
        return s && Object.keys(plain(s)).length ? more('Summary written by AI at Kaspersky', `<p class="vtr-note">Kaspersky generated this text with AI from open sources. It can be wrong.</p>${readable(s)}`) : '';
    }
    function similarHtml(data, kind) {
        const name = kind === 'hash' ? 'SimilarFiles' : 'HostSimilarDomains', view = viewOf(data, 'similar'), loaded = data.similar || rowsOf(data, name).length;
        const what = kind === 'hash' ? 'files' : 'domains';
        return loaded ? listHtml(data, name, true) || `<p class="vtr-note">Kaspersky returned no similar ${what}.</p>` : `<p class="vtr-note">Kaspersky needs up to three minutes for this search, and it counts as another request.</p>
            <button type="button" class="sigma-btn-secondary hd-small" data-ktx="similar"${view.busy ? ' disabled' : ''}>${icon(view.busy ? 'progress_activity' : 'search')} ${view.busy ? 'Searching...' : `Find Similar ${kind === 'hash' ? 'Files' : 'Domains'}`}</button>${view.error ? note(view.error) : ''}`;
    }
    function infrastructureHtml(data) {
        const view = viewOf(data, 'infra');
        // The normal token does not include this data. An answer of an older version does not say whether it is set up.
        if (!data.infrastructure && data.campaign_infrastructure === false) return `<div class="sbx-task">${M.badge('neutral', 'Not set up')}<span>Campaign infrastructure needs its own Kaspersky subscription. The results on this page are not affected.</span></div>`;
        return data.infrastructure ? listHtml(data, 'infrastructure', true) || '<p class="vtr-note">This address is not in the list of campaign infrastructure.</p>' : `<div class="vtr"><button type="button" class="sigma-btn-secondary hd-small" data-ktx="infra"${view.busy ? ' disabled' : ''}>${icon('lan')} ${view.busy ? 'Checking...' : 'Check Campaign Infrastructure'}</button>${view.error ? note(view.error) : ''}</div>`;
    }
    const KNOWN = new Set([...Object.keys(LISTS), ...GENERAL, 'Zone', 'LicenseInfo', 'RelatedObjects', 'DataFeeds', 'Industries', 'IpWhoIs', 'DomainWhoIsInfo', 'UrlDomainWhoIs', 'IpSpamInfo', 'HostSpamInfo', 'UrlSpamInfo', 'IpPhishingInfo', 'HostPhishingInfo', 'UrlPhishingInfo'].map(k => k.toLowerCase()));
    const kindOf = data => ['hash', 'ip', 'domain', 'url'][GENERAL.findIndex(n => section(data, n))] || '';
    const empty = v => v === null || (Array.isArray(v) ? !v.length : typeof v === 'object' && !Object.keys(v).length);

    function cardsOf(data, at, kind) {
        const feeds = tags('Kaspersky Data Feeds with this object', section(data, 'DataFeeds'), feed), industries = tags('Industries attacked by related actors', section(data, 'Industries'));
        const actors = rowsOf(data, 'Actors').length + rowsOf(data, 'Software').length;
        const threat = `${actors ? '<p class="vtr-note">Matched by the Kaspersky Threat Attribution Engine through code similarity. This is a statement by Kaspersky, not an attribution confirmed by MANTIS.</p>' : ''}${lists(data, ['Actors', 'Software', 'RelatedAptReports', 'reporting'])}${industries}`;
        const other = Object.entries(answer(data)).filter(([k, v]) => !KNOWN.has(k.toLowerCase()) && !empty(v));
        const nothing = Object.entries(answer(data)).filter(([k, v]) => k !== 'LicenseInfo' && empty(v)).map(([k]) => label(k));
        const references = `${feeds}${listHtml(data, 'FeedMasks')}${lists(data, ['osint_articles', 'dark_web', 'surface_web', 'vulnerabilities'], 0)}${summaryHtml(data)}${refusedHtml(data)}${other.length ? more('Other data from Kaspersky', other.map(([k, v]) => `<h4 class="sbx-heading">${esc(label(k))}</h4>${readable(v)}`).join('')) : ''}
            ${nothing.length ? `<p class="vtr-note">Kaspersky has no records in: ${esc(nothing.join(', '))}.</p>` : ''}`;
        const top = ['Overview', 'description', overview(data, at)], reports = ['Threat Actors & Reports', 'groups', threat], last = ['Data Feeds & References', 'database', references];
        if (kind === 'hash') return [['File Overview', 'description', top[2]], ['Detections & Reputation', 'bug_report', lists(data, ['DetectionsInfo'])], ['Threat Actors & Campaigns', 'groups', threat],
            ['Network Relationships', 'lan', lists(data, ['FileAccessedUrls', 'FileDownloadedFromUrls'])],
            ['File Relationships', 'account_tree', lists(data, ['FileStartedObjects', 'FileStartedBy', 'FileDownloadedBy', 'FileDownloadedObjects', 'FileUnpackedFrom', 'FileUnpackedObjects'])],
            ['MITRE ATT&CK & Vulnerabilities', 'security', lists(data, ['TTPs', 'ExploitedVulnerabilities'])], ['Certificates & File Metadata', 'fingerprint', lists(data, ['FileCertificates', 'FileParentCertificates', 'FileNames', 'FilePaths'])], last, ['Similar Files', 'search', similarHtml(data, 'hash')]];
        const network = `${lists(data, ['IpDnsResolutions', 'DomainDnsResolutions', 'HostedUrls', 'Subdomains', 'UrlReferrals', 'UrlReferredTo'])}${kind === 'ip' ? infrastructureHtml(data) : ''}`;
        return [top, ['Phishing & Spam', 'mail', abuse(data)], ['Network & WHOIS', 'dns', whois(data)], ['DNS & Web Relationships', 'lan', network], ['Related Files', 'account_tree', lists(data, ['FilesDownloadedFromIp', 'FilesDownloaded', 'FilesAccessed'])], reports, last,
            ...(kind === 'domain' ? [['Similar Domains', 'search', similarHtml(data, 'domain')]] : [])];
    }
    // AI requests leave out everything in an element with data-ai-withheld.
    const box = (name, html) => `<div class="vtr vt-details-grid ktx" data-ai-withheld data-ktx-part="${esc(name)}">${html}</div>`;
    function sections(data, { at } = {}) {
        if (!data || data.error) return [];
        if (!Object.keys(answer(data)).length) {
            const found = SEARCH.filter(n => rowsOf(data, n).length), extra = summaryHtml(data);
            if (!found.length && !extra) return [];
            return [{ title: 'Search Results', icon: 'search', html: box('search', `${data.lookup_error ? note(data.lookup_error) : ''}<p class="vtr-note">Full-text search in Kaspersky TIP. A match is a mention, not a finding about the search term.</p>${lists(data, found)}${extra}${refusedHtml(data)}`) }];
        }
        return cardsOf(data, at, kindOf(data)).filter(([, , html]) => html.replace(/<p class="vtr-note">.*?<\/p>/g, '').trim()).map(([title, ico, html]) => ({ title, icon: ico, html: box(title, html) }));
    }

    // ---- Actions ----
    const runOf = node => window.IocSearch.runFor(node.closest('.result-block'));
    async function load(button, name, action, field) {
        const run = runOf(button), data = run.results.tip, view = viewOf(data, name), kind = kindOf(data), part = button.closest('[data-ktx-part]'), html = () => name === 'similar' ? similarHtml(data, kind) : '';
        const redraw = () => { const fresh = cardsOf(data, null, kind).find(([title]) => title === part.dataset.ktxPart); if (fresh) part.innerHTML = html() || fresh[2]; };
        view.busy = true; view.error = ''; redraw();
        try { data[field] = await window.ktipFetch('/api/ktip/lookup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind, value: run.indicator, action }) }); } catch (error) { view.error = error.message; }
        view.busy = false; redraw();
    }
    function addToCase(run, data) {
        const T = window.CaseTools, g = general(data), kind = kindOf(data), hash = g.Sha256 || g.Md5, value = kind === 'hash' && hash ? hash : run.indicator, at = data.collected_at || run.sources.get('tip')?.at;
        const names = (key, field = 'Name') => rowsOf(data, key).map(r => r[field]).filter(has).slice(0, 20).join(', ');
        const snapshot = Object.fromEntries([['Zone reported by Kaspersky', section(data, 'Zone')], ['Threat score', g.ThreatScore], ['Detected objects', names('DetectionsInfo', 'DetectionName')], ['Actors matched by Kaspersky (not confirmed)', rowsOf(data, 'Actors').map(a => `${a.Name} ${a.Similarity ?? '?'}%`).join(', ')], ['Software matched by Kaspersky (not confirmed)', names('Software')], ['Data feeds', list(section(data, 'DataFeeds')).join(', ')], ['Reports', names('RelatedAptReports', 'Title')], ['First seen', g.FirstSeen], ['Last seen', g.LastSeen], ['Handling', 'Commercial intelligence. Check the Kaspersky license before sharing.']].filter(([, v]) => has(v)).map(([k, v]) => [k, String(v).slice(0, 1000)]));
        T.addToCase({ open: 'indicators', items: [T.iocItem(value, 'A new indicator starts with the assessment Unknown. An existing one is linked and keeps its assessment.'),
            T.evidenceItem({ kind: 'intelligence', title: `Kaspersky TIP lookup of ${value}`, source: 'Kaspersky TIP', record_id: `kaspersky-tip:${value}`, published_at: '', collected_at: at ? new Date(at).toISOString() : undefined, snapshot })] });
    }
    document.addEventListener('click', event => {
        const button = event.target.closest?.('[data-ktx]');
        if (!button) return;
        const act = button.dataset.ktx;
        if (act === 'access') return checkAccess(button);
        if (act === 'similar') return load(button, 'similar', 'similar', 'similar');
        if (act === 'infra') return load(button, 'infra', 'infrastructure', 'infrastructure');
        const run = runOf(button), data = run.results.tip;
        if (act === 'case') return addToCase(run, data);
        const holder = button.closest('[data-ktx-list]'), name = holder.dataset.ktxList;
        viewOf(data, name).page = Number(button.dataset.page);
        holder.querySelector('[data-ktx-body]').innerHTML = listBody(data, name);
    });
    document.addEventListener('input', event => {
        if (!event.target.matches?.('[data-ktx-search]')) return;
        const holder = event.target.closest('[data-ktx-list]'), data = runOf(holder).results.tip, view = viewOf(data, holder.dataset.ktxList);
        view.q = event.target.value; view.page = 1;
        holder.querySelector('[data-ktx-body]').innerHTML = listBody(data, holder.dataset.ktxList);
    });

    // ---- Settings: token, agreement, licenses and quota ----
    const PARTS = { token: 'Token', agreement: 'Agreement', licenses: 'Licenses' };
    const SERVICES = { cloudSandbox: 'Sandbox', cloudTAE: 'Threat Attribution Engine', similarity: 'Similarity' };
    function accessHtml(data) {
        const part = name => plain(plain(data[name]).data), look = part('lookup'), use = (a, b) => has(b) ? `${word(a ?? null)} of ${word(b)} used` : has(a) ? `${word(a)} used` : '';
        const services = objects(part('licenses').services), errors = plain(data.errors), token = part('token');
        const line = s => objects(s.licenses).length ? objects(s.licenses).map(l => `<tr><td>${esc(SERVICES[s.service] || label(s.service))}</td><td>${esc(word(l.accessType ?? null))}</td><td>${esc(use(l.consumedQuota, l.totalQuota) || NONE)}${has(l.quotaType) ? `, ${esc(String(l.quotaType).toLowerCase())}` : ''}</td><td>${esc(word(s.remainingRequests ?? null))}</td><td>${esc(has(l.expirationDate) ? String(l.expirationDate).slice(0, 10) : NONE)}</td></tr>`).join('') : `<tr><td>${esc(SERVICES[s.service] || label(s.service))}</td><td colspan="4">No license</td></tr>`;
        const body = `${rows([['Token', token.status ? { html: M.badge(token.status === 'active' ? 'valid' : 'high', label(token.status)) } : ''], ['Token expires', has(token.expiresAt) || has(look.TokenExpirationDate) ? time(token.expiresAt || look.TokenExpirationDate) : ''], ['Threat Intelligence Agreement', part('agreement').status], ['Threat Lookup license', look.AccessType],
            ['Detailed lookups today', use(look.DayRequests, look.DayQuota)], ['General lookups today', use(look.ZoneDayRequests, look.ZoneDayQuota)], ['Quota reported by the lookup of', data.lookup?.at ? time(data.lookup.at) : ''], ['Last successful check', data.checked?.at ? time(data.checked.at) : '']])}
            ${typeof data.campaign_infrastructure === 'boolean' ? rows([['Campaign infrastructure', data.campaign_infrastructure ? 'Certificate set. Kaspersky decides at the first check whether the subscription covers it.' : 'Not set up. Needs the subscription Threat Infrastructure Tracking and a client certificate. An administrator sets it on the server, see docs/kaspersky-tip.md.']]) : ''}
            ${services.length ? table(['Service', 'License', 'Quota', 'Remaining', 'Expires'], services.map(line).join('')) : ''}
            ${Object.entries(errors).map(([k, v]) => note(`${PARTS[k] || k}: ${v}`)).join('')}`;
        return `<div class="vtr">${body.trim() || '<p class="vtr-note">Not checked yet.</p>'}<p class="vtr-note">The check reads token, agreement and licenses and changes nothing at Kaspersky. Use of Threat Lookup is known after the first lookup.</p></div>`;
    }
    const accessBox = () => document.getElementById('ktip-access');
    async function checkAccess(button) {
        const target = accessBox();
        button.disabled = true;
        target.innerHTML = '<p class="vtr-note" role="status">Checking access...</p>';
        try { target.innerHTML = accessHtml(await window.ktipFetch('/api/ktip/access', { method: 'POST' })); } catch (error) { target.innerHTML = note(error.message); }
        button.disabled = false;
    }
    /** Shows the last known state when the settings open. This sends no request to Kaspersky. */
    async function showSavedAccess() {
        try { const data = await window.ktipFetch('/api/ktip/access'), target = accessBox(); if (Object.keys(data).length && target && !target.innerHTML) target.innerHTML = accessHtml(data); } catch { /* no token yet */ }
    }
    function watchAccess() {
        const target = accessBox();
        if (!target) return;
        new IntersectionObserver((entries, observer) => { if (entries.some(e => e.isIntersecting)) { observer.disconnect(); showSavedAccess(); } }).observe(target.parentElement);
    }
    document.addEventListener('DOMContentLoaded', watchAccess);
    /** Fields of a lookup that hold no records of a source. */
    const LOOKUP = new Set(['indicator', 'type', 'query_type', 'hash_algorithm', 'ip_version', 'ip_scope', 'infra_query_type', 'sources_queried', 'not_queried', 'duration_ms', 'error', 'error_source', 'collected_at', 'lookup']);
    const LABELS = { securitytrails: 'SecurityTrails', crowdstrike_intel: 'CrowdStrike Falcon Intelligence', recorded_future_intel: 'Recorded Future', tip: 'Kaspersky TIP', fofa: 'FOFA', zoomeye: 'ZoomEye', netlas: 'Netlas', leakix: 'LeakIX', leakix_subdomains: 'LeakIX', silentpush: 'Silent Push', validin: 'Validin', censys: 'Censys', dnsdumpster: 'DNSDumpster', driftnet: 'Driftnet', etugen: 'Etugen', openphish: 'OpenPhish', orkl: 'ORKL CTI', threatcluster: 'ThreatCluster', misp: 'MISP', threatactorusernames: 'ThreatActorUsernames', crtsh: 'crt.sh', ripe: 'RIPEstat', phishstats: 'PhishStats', urlscan: 'URLScan.io', urlhaus: 'URLhaus', archive: 'Internet Archive', commoncrawl: 'Common Crawl', rwlive: 'Ransomware.live', ransom_yara_explorer: 'Ransomware Monitor YARA', twitter: 'Twitter/X', virustotal: 'VirusTotal', threatfox: 'ThreatFox', malwarebazaar: 'MalwareBazaar', yaraify: 'YARAify', alienvault: 'AlienVault OTX', triage: 'Triage', 'hybrid-analysis': 'Hybrid Analysis', malshare: 'MalShare', threatbook: 'ThreatBook', shodan: 'Shodan', pulsedive: 'Pulsedive', abuseipdb: 'AbuseIPDB', greynoise: 'GreyNoise', sans: 'SANS ISC', github: 'GitHub', github_repos: 'GitHub Intel Sources', malware_news: 'Malware.News', threat_actor_knowledge: 'Threat Actor KB', malware_tools_knowledge: 'Malware & Tools KB', vulnerability_intel: 'Vulnerability Intel', cti_mentions: 'CTI Articles', cb: 'CyberBriefing', threatminer: 'ThreatMiner', circl: 'Passive DNS' };
    const NOTE = { withheld: 'Not exported, because the terms of the source do not clearly allow passing its records on.' };
    /** Local sources whose list can leave as titles and links. The texts belong to their authors. */
    const LINKS = {
        cti_articles: ['results', a => pick(a, ['id', 'title', 'url', 'publisher', 'source', 'published', 'match', 'matched_in']), 'text of articles'],
        rss_intel: ['data', a => pick(a, ['id', 'title', 'link', 'url', 'publisher', 'source', 'feed', 'published', 'published_at', 'match']), 'text of articles'],
        x_monitor: ['posts', p => pick(p, ['id', 'source_post_id', 'published_at', 'post_url', 'match']), 'text of X Monitor posts'],
        yara_forge: ['matches', m => m?.repository === 'custom' ? m : (({ content, ...rest }) => rest)(plain(m)), 'text of YARA rules'],
    };
    const pick = (row, keys) => Object.fromEntries(keys.filter(k => plain(row)[k] !== undefined).map(k => [k, row[k]]));
    const OPEN_FEEDS = /^(stevenblack|netapi_(ip|domains)_active|offensive_ai_intel|dyn_(ipsum|tweetfeed\.live|mthcht|carbonblack)_[a-z0-9]+)$/i, CLOSED_FEEDS = /^(kaspersky|(dyn_)?(openphish|threatcluster))/i;
    /** What MANTIS itself wrote about the request. An answer can hold an error and records at the same time, so only these fields stay. */
    const envelope = v => ({ ...pick(v, ['error', 'error_code', 'lookup_status', 'collected_at']), ...NOTE });
    /** Lookup results for a file. Only sources whose license or whose administrator allows it are written, unknown ones are not. `removed` names the others. */
    function forExport(results) {
        const removed = new Set(), label = key => LABELS[key] || key;
        const source = (key, value) => {
            if (LINKS[key]) {
                const [field, one, name] = LINKS[key];
                if (list(value[field]).length) removed.add(name);
                return { ...pick(value, ['error', 'error_code', 'lookup_status', 'total', 'dataset']), [field]: list(value[field]).map(one), ...NOTE };
            }
            if (key === 'reputation_feeds' || key === 'c2_exposure') {
                const all = list(value.matches), allowed = all.filter(m => key === 'c2_exposure' ? list(m?.providers).length && m.providers.every(M.mayExport) : OPEN_FEEDS.test(m?.source || '') || M.mayExport(key) && m?.source && !CLOSED_FEEDS.test(m.source));
                if (allowed.length < all.length) removed.add(key === 'c2_exposure' ? 'C2 exposure records of restricted search indexes' : 'reputation feeds without a named license');
                return { ...pick(value, ['error', 'error_code', 'lookup_status']), matches: allowed, ...(allowed.length < all.length ? NOTE : {}) };
            }
            if (!M.mayExport(key)) { if (Object.keys(value).some(k => !['error', 'error_code', 'error_source', 'lookup_status', 'missing_key'].includes(k))) removed.add(label(key)); return envelope(value); }
            if (value.gti_assessment) { const { gti_assessment, ...own } = value; removed.add('Google Threat Intelligence assessment'); return own; }
            // The records of TweetFeed are CC0, but the other lists that it names have their own terms.
            if (key === 'tweetfeed' && value.external) { const { external, ...own } = value; removed.add('other lists named by TweetFeed'); return own; }
            // Account lookups of NetAPI in older lookups are not under CC BY 4.0 like its lists.
            if (key === 'netapi' && (value.enrichment || value.reverse_ip)) { const { enrichment, reverse_ip, ...lists } = value; removed.add('NetAPI account lookups'); return lists; }
            return value;
        };
        const one = r => !r || typeof r !== 'object' ? r : Object.fromEntries(Object.entries(r).map(([key, value]) => [key, LOOKUP.has(key) || !value || typeof value !== 'object' ? value : Array.isArray(value) ? (removed.add(label(key)), NOTE) : source(key, value)]));
        const data = Array.isArray(results) ? results.map(one) : one(results);
        return { data, removed: [...removed].join(', ') };
    }
    window.IocKaspersky = { sections, forExport };
})();
