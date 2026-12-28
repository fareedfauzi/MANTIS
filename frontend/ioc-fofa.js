/** FOFA results of an infrastructure search. The view itself is in ioc-observations.js. */
(() => {
    const O = window.IocObservations, { list, plain, has } = window.IocVirusTotal.ui;

    function item(r) {
        const pick = (...paths) => O.pick(r, ...paths), cert = plain(r.certificate), host = pick('host');
        const name = pick('domain') || (/[a-z]/i.test(host) && !/^\[|^[\da-f:]+$/i.test(host) ? host.replace(/^\w+:\/\//, '').replace(/[:/].*$/, '') : '');
        return {
            ip: pick('ip'), name: host && name && host.includes(name) ? host.replace(/^\w+:\/\//, '').replace(/[:/].*$/, '') : name, url: pick('link') || (/^https?:/.test(host) ? host : ''), port: pick('port'),
            transport: pick('base_protocol'), service: pick('protocol'), product: pick('product'), version: pick('product_version', 'product.version', 'version'), category: pick('product_category'),
            title: pick('title'), server: pick('server'), status: pick('http_status', 'status_code'), os: pick('os'), country: pick('country_name', 'country'), region: pick('region'), city: pick('city'),
            asn: O.asn(pick('asn', 'as_number')), org: pick('organization', 'org', 'as_organization'), seen: pick('observed', 'lastupdatetime'), jarm: pick('jarm'), ja3s: pick('ja3s', 'tls.ja3s'), tls: pick('tls_version', 'tls.version'),
            cert: { subject: pick('certificate.subject_name', 'cert.subject.cn'), subjectOrg: pick('certificate.subject_org_name', 'cert.subject.org'), issuer: pick('certificate.issuer_name', 'cert.issuer.cn'), issuerOrg: pick('certificate.issuer_org_name', 'cert.issuer.org'),
                serial: pick('certificate.serial', 'cert.sn'), from: pick('certificate.valid_from', 'cert.not_before'), to: pick('certificate.valid_to', 'cert.not_after'), names: list(cert.names).map(String) },
            http: [['Icon hash', pick('icon_hash'), true], ['Header hash', pick('header_hash'), true], ['Banner hash', pick('banner_hash'), true]],
            extra: [['CNAME', pick('cname'), true]]
        };
    }
    /** Lookups of older versions can hold only the rows of FOFA, in the order of the requested fields. */
    function rawRows(data) {
        const fields = Array.isArray(data.fields) ? data.fields : String(data.fields || 'host,ip,port').split(',').map(f => f.trim());
        return list(data.results).map(row => Array.isArray(row) ? (row.length === fields.length ? Object.fromEntries(fields.map((f, i) => [f, row[i]])) : {}) : plain(row));
    }
    function sections(data) {
        const norm = plain(data?.normalized), records = list(norm.records).length ? norm.records : rawRows(plain(data)), total = Number(norm.total ?? data?.size);
        return O.sections('FOFA', data, { items: records.map(r => item(plain(r))), query: norm.query || data?.query, total, totalKnown: norm.total_reported ?? (has(data?.size) && total >= 0), malformed: norm.malformed, compact: true,
            unavailable: list(norm.unavailable_fields).length ? norm.unavailable_fields : data?.fields_limited ? ['product', 'product version', 'observation time', 'hashes'] : [] });
    }
    window.IocFofa = { sections };
})();
