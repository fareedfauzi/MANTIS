/** ZoomEye results of an address or domain. The view itself is in ioc-observations.js. */
(() => {
    const O = window.IocObservations, { list, plain, has } = window.IocVirusTotal.ui;
    const flag = value => value === '1' ? 'Yes' : value === '0' ? 'No' : value;

    /** Reads normalized records, records of API v2, and records of the old API v1 (portinfo, geoinfo) in saved lookups. */
    function item(r) {
        const pick = (...paths) => O.pick(r, ...paths), text = pick('tls_text') || (typeof r.ssl === 'string' ? r.ssl : '');
        const name = pick('domain', 'hostname', 'site');
        return {
            ip: pick('ip', 'ip_str'), name: name === pick('ip') ? '' : name, url: pick('url'), port: pick('port', 'portinfo.port'), transport: pick('protocol', 'portinfo.transport'),
            service: pick('service', 'portinfo.service'), product: pick('product', 'app', 'portinfo.app'), version: pick('version', 'portinfo.version'), os: pick('os', 'portinfo.os'), device: pick('device', 'portinfo.device'),
            title: pick('title', 'portinfo.title'), server: pick('server', 'header.server.name'), country: pick('country', 'country.name', 'geoinfo.country.names'), region: pick('region', 'province.name', 'geoinfo.subdivisions.names'), city: pick('city', 'city.name', 'geoinfo.city.names'),
            asn: O.asn(pick('asn', 'geoinfo.asn')), org: pick('organization', 'organization.name', 'geoinfo.organization'), isp: pick('isp', 'isp.name', 'geoinfo.isp'), seen: pick('update_time', 'timestamp', 'last_seen'),
            jarm: pick('jarm', 'ssl.jarm'), ja3s: pick('ja3s', 'ssl.ja3s'), tls: /\bVersion:?\s*(TLS ?v?1(?:\.\d)?|SSL ?v?\d(?:\.\d)?)/i.exec(text)?.[1] || '', tlsText: text,
            header: pick('http_header') || (typeof r.header === 'string' ? r.header : ''), banner: pick('service_banner', 'banner', 'portinfo.banner'),
            extra: [['Host name', pick('hostname') === name ? '' : pick('hostname'), true], ['Reverse DNS', pick('rdns'), true], ['Data center address, as reported', flag(pick('idc'))], ['Honeypot, as reported', flag(pick('honeypot'))]]
        };
    }
    function sections(data) {
        const norm = plain(data?.normalized), raw = plain(data?.raw);
        const records = [norm.records, data?.records, data?.hits, data?.matches, raw.data, raw.matches].map(list).find(rows => rows.length) || [], total = Number(norm.total ?? data?.total ?? raw.total);
        return O.sections('ZoomEye', data, { items: records.map(r => item(plain(r))), query: norm.query || data?.query, total, totalKnown: norm.total_reported ?? (has(data?.total ?? raw.total) && total >= 0), malformed: norm.malformed });
    }
    window.IocZoomEye = { sections };
})();
