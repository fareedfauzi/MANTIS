"""Synthetic answers of providers for tests and for checks of the pages. Addresses are from documentation ranges, nothing here is a real finding."""
UUID = "0191a1b2-1111-4222-8333-12345678{:04x}"
SHA = "{:064x}"


def urlscan_row(n=1, url="https://www.example.com/", visibility="public", page=None, malicious=None, time="2026-01-01T00:00:00.000Z"):
    page = page or url
    host, final = url.split("/")[2], page.split("/")[2]
    return {"_id": UUID.format(n), "task": {"uuid": UUID.format(n), "visibility": visibility, "url": url, "domain": host, "apexDomain": ".".join(host.split(".")[-2:]), "time": time, "method": "api", "source": "automatic", "tags": ["synthetic"]},
            "page": {"url": page, "domain": final, "apexDomain": ".".join(final.split(".")[-2:]), "ip": f"192.0.2.{n % 250 + 1}", "asn": "AS64500", "asnname": "EXAMPLE-NET", "country": "NL", "server": "nginx", "status": "200", "title": f"Synthetic page {n}", "mimeType": "text/html", "tlsIssuer": "Example CA", "tlsValidFrom": "2025-12-01T00:00:00.000Z", "tlsValidDays": 90},
            "stats": {"requests": 12, "dataLength": 34567}, "screenshot": f"https://urlscan.io/screenshots/{UUID.format(n)}.png", **({} if malicious is None else {"verdicts": {"malicious": malicious, "hasVerdicts": True, "score": 100 if malicious else 0}})}


URLSCAN = {"total": 10000, "has_more": True, "results": [urlscan_row(1, "http://example.com/", page="https://www.example.com/welcome?session=abcdef0123456789abcdef01"), urlscan_row(2, "https://login.example.com/", malicious=True),
                                                       *[urlscan_row(n, f"https://shop{n}.example.net/", malicious=False if n == 5 else None) for n in range(3, 9)], urlscan_row(10, "https://hidden.example.org/reset", "private"), urlscan_row(11, "https://hidden2.example.org/", "")]}
URLSCAN_DETAIL = {"task": {"uuid": UUID.format(1), "visibility": "public", "url": "https://www.example.com/", "time": "2026-01-01T00:00:00Z"}, "page": {"url": "https://www.example.com/", "domain": "www.example.com", "ip": "192.0.2.1", "status": "200", "title": "Synthetic page", "umbrellaRank": 4200},
                  "verdicts": {"overall": {"score": 80, "malicious": True, "hasVerdicts": True, "categories": ["phishing"], "brands": [{"key": "examplebank", "name": "Example Bank", "country": ["nl"], "vertical": ["Banking"]}]}, "urlscan": {"score": 0, "malicious": False, "hasVerdicts": False}, "engines": {"score": 0, "malicious": False, "hasVerdicts": True}, "community": {"score": 0}},
                  "lists": {"domains": ["www.example.com", "cdn.example.net"], "ips": ["192.0.2.1", "2001:db8::1"], "urls": ["https://cdn.example.net/a.js?token=abc123"], "linkDomains": ["linked.example.org"], "countries": ["NL"], "asns": ["64500", "64501"], "servers": ["nginx"], "certificates": [{"subjectName": "www.example.com", "issuer": "Example CA", "validFrom": 1764547200, "validTo": 1772323200}]},
                  "meta": {"processors": {"wappa": {"data": [{"app": "nginx", "confidenceTotal": 100, "categories": [{"name": "Web servers"}]}]}}}, "stats": {"securePercentage": 90},
                  "data": {"requests": [{"request": {"headers": {"cookie": "secret-cookie"}}}], "cookies": [{"value": "secret-cookie"}], "globals": [{"prop": "x"}]}}

CAPTURE_HEAD = ["timestamp", "original", "statuscode", "mimetype", "digest", "length"]


def cdx(rows, resume=""):
    return [CAPTURE_HEAD, *rows, *([[], [resume]] if resume else [])]


CDX = cdx([[f"{year}0{month}15103000", f"https://example.com/{'' if month == 1 else f'page{month}'}", "200" if month < 3 else "301", "text/html" if month != 2 else "warc/revisit", f"DIGEST{year}", str(500 + month)] for year in (2019, 2021, 2024) for month in (1, 2, 3)])
AVAILABLE = {"url": "example.com", "archived_snapshots": {"closest": {"available": True, "url": "http://web.archive.org/web/20240115103000/https://example.com/", "timestamp": "20240115103000", "status": "200"}}}

COLLECTIONS = [{"id": f"CC-MAIN-{y}", "name": f"Crawl {y}", "cdx-api": f"https://index.commoncrawl.org/CC-MAIN-{y}-index", "from": f"{y[:4]}-01-10T00:00:00", "to": f"{y[:4]}-01-25T00:00:00"} for y in ("2025-51", "2026-05", "2025-47")]


def ndjson(count, **extra):
    import json
    return ("\n".join(json.dumps({"urlkey": "com,example)/", "timestamp": f"202601{n % 12 + 10:02d}{n % 24:02d}0000", "url": f"https://example.com/p{n}", "mime": "text/html", "mime-detected": "application/pdf" if n % 5 == 0 else "text/html", "status": "200", "digest": f"D{n % 7}", "length": str(900 + n), "languages": "eng", "encoding": "UTF-8", **extra}) for n in range(count)) + "\n").encode()


# Host answer by the documentation of URLhaus (POST /v1/host/, read on 27 December 2026). MANTIS does not send this request.
URLHAUS_HOST = {"query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/host/malware.example.com/", "host": "malware.example.com", "firstseen": "2026-01-10 08:00:00 UTC", "url_count": "140", "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
                "urls": [{"id": str(105800 + n), "urlhaus_reference": f"https://urlhaus.abuse.ch/url/{105800 + n}/", "url": f"http://malware.example.com/files/{n}.exe?token=abc123", "url_status": ("online", "offline", None)[min(n, 2) if n < 4 else 1], "date_added": f"2026-{1 + n % 11:02d}-15 10:00:00 UTC", "threat": "malware_download", "reporter": "example_reporter",
                          "larted": "true", "takedown_time_seconds": 7200 if n % 2 else None, "tags": ["exe", "SyntheticRAT"] if n % 3 else None} for n in range(100)]}
URLHAUS_URL = {"query_status": "ok", "id": "105821", "urlhaus_reference": "https://urlhaus.abuse.ch/url/105821/", "url": "http://malware.example.com/files/setup.exe?token=abc123", "url_status": "online", "host": "malware.example.com", "date_added": "2026-01-19 01:33:26 UTC", "last_online": None, "threat": "malware_download",
               "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"}, "reporter": "synthetic", "larted": "true", "takedown_time_seconds": None, "tags": ["exe", "SyntheticLoader"],
               "payloads": [{"firstseen": "2026-01-19", "filename": f"setup{n}.exe", "file_type": "exe", "response_size": str(95000 + n), "response_md5": f"{n:032x}", "response_sha256": SHA.format(n), "urlhaus_download": "https://urlhaus-api.abuse.ch/v1/download/x/", "signature": "SyntheticLoader" if n % 2 else None, "virustotal": {"result": "16 / 71", "percent": "22.54", "link": "https://www.virustotal.com/x"} if n < 3 else None} for n in range(1, 13)]}
URLHAUS_HASH = {"query_status": "ok", "md5_hash": "a" * 32, "sha256_hash": SHA.format(1), "file_type": "exe", "file_size": "241664", "signature": "SyntheticLoader", "firstseen": "2026-01-19 01:33:26", "lastseen": "2026-02-19 01:33:26", "url_count": "140", "urlhaus_download": "https://urlhaus-api.abuse.ch/v1/download/x/", "virustotal": None, "imphash": "b" * 32, "ssdeep": "3:abc:def", "tlsh": "T1AB",
                "urls": [{"url_id": str(n), "url": f"http://host{n}.example.net/{n}.exe", "url_status": ("online", "offline", "unknown")[n % 3], "urlhaus_reference": f"https://urlhaus.abuse.ch/url/{n}/", "filename": f"{n}.exe", "firstseen": f"2026-01-{n % 28 + 1:02d}", "lastseen": None} for n in range(1, 31)]}


def phish(n=1, **extra):
    return {"id": n, "url": f"https://login{n}.example.com/verify?email=victim{n}@example.org&lang=en", "host": f"login{n}.example.com", "domain": "example.com", "ip": f"192.0.2.{n % 4 + 1}", "asn": "AS64500", "isp": "Example Hosting", "countrycode": "NL", "countryname": "Netherlands", "regionname": "North Holland", "city": "Amsterdam", "date": f"202{n % 3 + 4}-03-{n % 27 + 1:02d}T10:20:30.000Z", "date_update": "2026-02-01T00:00:00.000Z",
            "score": [2.5, 6.8, 8.6, 75][n % 4], "title": f"Synthetic sign-in {n}", "http_code": 200, "http_server": "nginx", "technology": "Bootstrap", "ssl_issuer": "Example CA", "ssl_subject": "login.example.com", "ssl_fingerprint": "ab" * 20, "n_times_seen_ip": 12, "n_times_seen_host": 2, "n_times_seen_domain": 30, "domain_registered_n_days_ago": 4,
            "page_text": "do not keep this page text", "abuse_contact": "abuse@example.org", "screenshot": "https://img.example.org/x.png", "vulns": "CVE-2020-0001", "ports": "22", "tags": ["bank"], **extra}


CENSYS_SERVICE = {"port": 443, "protocol": "HTTP", "transport_protocol": "tcp", "scan_time": "2026-01-02T03:04:05Z", "software": [{"vendor": "nginx", "product": "nginx", "version": "1.25"}], "endpoints": [{"path": "/", "http": {"status_code": 200, "html_title": "Synthetic page", "headers": {"Server": {"headers": ["nginx"]}}}}],
                  "tls": {"version_selected": "tls1_3"}, "cert": {"fingerprint_sha256": "c" * 64, "names": ["www.example.com"], "parsed": {"subject_dn": "CN=www.example.com", "issuer_dn": "CN=Example CA", "validity_period": {"not_before": "2026-01-01T00:00:00Z", "not_after": "2026-04-01T00:00:00Z"}}}}
CENSYS_HOST = {"result": {"resource": {"ip": "192.0.2.10", "location": {"city": "Amsterdam", "country": "Netherlands", "country_code": "NL"}, "autonomous_system": {"asn": 64500, "name": "EXAMPLE-NET", "bgp_prefix": "192.0.2.0/24"}, "dns": {"reverse_dns": {"names": ["ptr.example.com"]}, "names": [f"h{n}.example.com" for n in range(60)]}, "service_count": 2,
                                       "services": [CENSYS_SERVICE, {"port": 22, "protocol": "SSH", "transport_protocol": "tcp", "scan_time": "2026-01-01T00:00:00Z", "banner": "SSH-2.0-OpenSSH_9.6"}]}}}
CENSYS_SEARCH = {"result": {"total_hits": 240, "next_page_token": "next", "hits": [{"host_v1": {"resource": {**CENSYS_HOST["result"]["resource"], "ip": f"192.0.2.{n}"}}} for n in range(1, 41)]}}
CENSYS_TIMELINE = {"result": {"scanned_to": "2020-01-01T00:00:00Z", "events": [{"resource": {"event_time": "2026-01-02T00:00:00Z", "service_scanned": {"scan": {"port": 443, "protocol": "HTTP", "transport_protocol": "tcp"}}}}, {"resource": {"event_time": "2026-01-05T00:00:00Z", "route_updated": {"route": {"asn": 64500}}}}]}}

DNSDUMPSTER = {"a": [{"host": f"h{n}.example.com", "ips": [{"ip": f"192.0.2.{n}", "asn": "64500", "asn_name": "EXAMPLE-NET", "asn_range": "192.0.2.0/24", "country": "Netherlands", "country_code": "NL", "ptr": f"ptr{n}.example.net", "banners": {"http": {"server": "nginx", "title": "Synthetic"}}}]} for n in range(1, 51)],
               "aaaa": [{"host": "h1.example.com", "ips": [{"ip": "2001:db8::1", "asn": "64500"}]}], "mx": [{"host": "10 mail.example.com", "ips": [{"ip": "192.0.2.200", "asn": "64500"}]}], "ns": [{"host": "ns1.example.com", "ips": [{"ip": "192.0.2.201"}]}], "cname": [], "txt": ["\"v=spf1 -all\""], "total_a_recs": 320}


def driftnet(call):
    path = call.url.split("?")[0]
    if "fdns" in path:
        return [{"date": "2026-01-03", "id": "d1", "items": [{"type": "host", "context": "", "value": "www.example.com"}, {"type": "ip", "context": "dns-a", "value": "192.0.2.10"}]}]
    if "pwhois" in path:
        return {"as": {"as_number": 64500, "as_name": "EXAMPLE-NET", "cidr": "192.0.2.0/24"}, "org": {"name": "Example Net", "country": "NL"}}
    if "whois" in path:
        return {"domain": {"name": "example.com", "registrar_name": "Example Registrar", "created_norm": "2001-01-01", "nameservers": ["ns1.example.com"]}, "registrant": {"organization": "Example Org", "name": "Private Person", "email": "person@example.org"}}
    return {"page": 0, "pages": 3, "result_count": 120, "results": [{"date": "2026-01-04", "id": f"r{n}", "items": [{"type": "ip", "context": "", "value": "192.0.2.10"}, {"type": "port-tcp", "context": "", "value": str(8000 + n)}, {"type": "server-banner", "context": "http", "value": "nginx"}, {"type": "subject", "context": "", "value": "CN=www.example.com"}, {"type": "issuer", "context": "", "value": "CN=Example CA"}]} for n in range(30)]}


ETUGEN_ONLY_IP = {"ip": "23.165.248.117"}
ETUGEN_THREAT = {"results": [{"id": "t-1", "ip": "192.0.2.10", "score": 87, "asn": 64500, "org": "Example Net", "country": "Netherlands", "classification": ["C2"], "malware": ["SyntheticRAT"], "techniques": [{"id": "T1071", "name": "Application Layer Protocol"}], "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-02-01T00:00:00Z", "services": [{"port": 443, "protocol": "https", "product": "nginx", "banner": "secret-banner"}]}]}
ETUGEN_FILES = {"files": [{"ip": "192.0.2.10", "path": "/home/private/passwords.txt", "filename": "passwords.txt", "classification": "credentials", "preview": "secret-preview", "first_seen": "2026-01-01T00:00:00Z"} for _ in range(3)], "total": 9}
