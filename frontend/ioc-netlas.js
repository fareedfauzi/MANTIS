/** Netlas results of an address, domain or infrastructure search. The view itself is in ioc-observations.js. */
(() => {
    const O = window.IocObservations, { list, plain, has } = window.IocVirusTotal.ui;
    const cn = name => /(?:^|[,/]\s*)CN\s*=\s*([^,/]+)/i.exec(name)?.[1].trim() || name;

    /** { name, category, <name>: { version } } of a Netlas answer, or an entry that MANTIS already read. */
    const software = tags => (Array.isArray(tags) ? tags : [tags]).map(t => typeof t === 'string' ? { name: t } : plain(t)).filter(t => t.name).map(t => ({ name: t.name, version: t.version || plain(t[t.name]).version, category: t.category }));

    /** Reads normalized records and the records of a Netlas answer, with nested or dotted names. */
    function item(r) {
        const pick = (...paths) => O.pick(r, ...paths), host = pick('host'), ip = pick('ip'), names = O.dig(r, 'certificate_names') || O.dig(r, 'certificate.names');
        const subject = pick('certificate_subject', 'certificate.subject_dn'), issuer = pick('certificate_issuer', 'certificate.issuer_dn'), number = O.dig(r, 'whois.asn.number');
        return {
            ip, name: [host, pick('domain', 'target.domain')].find(n => n && n !== ip && !/^[\d.]+$|:/.test(n)) || '', url: pick('uri'), port: pick('port'), transport: pick('transport', 'prot4'), service: pick('protocol', 'prot7'),
            title: pick('http_title', 'http.title'), server: pick('http_server', 'http.headers.server'), status: pick('http_status', 'http.status_code'),
            country: pick('country', 'geo.country'), city: pick('city', 'geo.city'), asn: O.asn(O.flat(Array.isArray(number) ? number[0] : number) || pick('asn')), asnName: pick('asn_name', 'whois.asn.name'),
            org: pick('organization', 'whois.net.organization'), isp: pick('isp'), network: pick('network', 'whois.net.cidr'), seen: pick('last_seen', '@timestamp', 'last_updated', 'timestamp', 'scan_date'), jarm: pick('jarm'),
            software: software(O.dig(r, 'software') || O.dig(r, 'tag') || []),
            cert: { subject: cn(subject), issuer: cn(issuer), subjectOrg: subject === cn(subject) ? '' : subject, issuerOrg: issuer === cn(issuer) ? '' : issuer, sha256: pick('certificate_sha256', 'certificate.fingerprint_sha256'), serial: pick('certificate_serial', 'certificate.serial_number'),
                from: pick('certificate_valid_from', 'certificate.validity.start'), to: pick('certificate_valid_to', 'certificate.validity.end'), names: list(names).map(String) },
            http: [['Powered by', pick('powered_by', 'http.headers.x_powered_by')], ['Favicon SHA-256', pick('favicon_sha256', 'http.favicon.hash_sha256'), true], ['Body SHA-256', pick('body_sha256', 'http.body_sha256'), true]],
            extra: [['Network name', pick('network_name', 'whois.net.name')]]
        };
    }
    const wanted = r => has(O.pick(r, 'ip')) || has(O.pick(r, 'host')) || has(O.pick(r, 'uri'));
    function sections(data) {
        const norm = plain(data?.normalized), raw = plain(data?.raw), saved = list(norm.records).map(plain).filter(wanted);
        // Older versions saved empty records next to the complete answer. The answer is then read here, without a request.
        const answer = [raw.items, raw.results, raw.data, raw.responses, data?.items].map(list).find(rows => rows.length) || [], own = answer.map(row => Object.keys(plain(row?.data)).length ? row.data : plain(row)).filter(wanted);
        const items = own.length ? own : saved;
        const sent = [raw.total, raw.count, raw.result_count].map(v => plain(v).value ?? v).find(v => typeof v === 'number');
        const total = norm.total_reported ? norm.total : sent;
        return O.sections('Netlas', data, { items: items.map(item), query: norm.query, total, totalKnown: has(total), malformed: norm.malformed ?? (answer.length - own.length) });
    }
    window.IocNetlas = { sections };
})();
