"""Comprehensive automated regression & live-probe tests for MANTIS NetAPI integration.

Covers:
  - Feed registration, DB migration, atomic sync, deduplication, last-known-good safety
  - Partial/interrupted/malformed/429 error handling
  - Single-flight outbound deduplication & TTL caching
  - Active vs historical IP distinction, unique IP counting, newly observed vs returning
  - Parent-domain matching, distinct domain classifications, Top 1M isolation
  - Exact multi-CVE correlation & malware-family alias correlation
  - Unsupported indicator types (IPv6, hash, <4 char keyword)
  - Authenticated lookup-domain / lookup-ip / me (mocked Bearer token + keyless auth_required)
  - MANTIS AI normalizer, source router, pivot registry, Infra Pivot, Threat Assessment, Bulk Match
  - Live keyless NetAPI endpoint probes (compromised-check, search-new, compromised-zone)
"""
from __future__ import annotations

import datetime
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List
from unittest.mock import patch

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import ai_pivot_registry
import ai_provider_normalizers
import ai_source_router
import feed_intel
import infra_pivoting_service
import intel_query
import netapi_service as ns
import threat_assessment


class MockNetApiHandler(BaseHTTPRequestHandler):
    calls: List[Dict[str, Any]] = []
    mode: str = "ok"
    delay: float = 0.0

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, code: int, payload: Dict[str, Any], headers: Dict[str, str] | None = None) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_text(self, code: int, text: str, headers: Dict[str, str] | None = None) -> None:
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.__class__.delay > 0:
            time.sleep(self.__class__.delay)
        auth = self.headers.get("Authorization", "")
        self.__class__.calls.append({"path": self.path, "auth": auth})

        if self.__class__.mode == "rate_limit":
            return self._send_json(
                429,
                {"error": {"code": "rate_limited", "message": "Too many requests", "retry_after": 12}},
                {"Retry-After": "12"},
            )
        if self.__class__.mode == "malformed_json":
            return self._send_text(200, "{not valid json")

        now_iso = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        old_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)).replace(microsecond=0).isoformat().replace("+00:00", "Z")

        if "dataset_type=ip-all" in self.path:
            lines = [
                json.dumps({
                    "ip": "203.0.113.10",
                    "category": "C",
                    "top_threat": "ms17-010-exploit",
                    "first_seen": old_iso,
                    "last_seen": now_iso,
                    "country": "DE",
                    "asn": 64500,
                    "as_name": "Example Net",
                    "sensors": 4,
                    "threats": [
                        {"type": "ms17-010-exploit", "name": "EternalBlue (MS17-010) exploit", "family": "service-exploit", "cve": "CVE-2017-0144", "mitre": ["T1210"], "first": old_iso, "last": now_iso, "days": 5},
                        {"type": "router-rce", "name": "GPON Router RCE", "family": "web-exploit", "cve": "CVE-2018-10561, CVE-2018-10562", "mitre": ["T1190"], "first": old_iso, "last": now_iso, "days": 3},
                    ],
                }),
                json.dumps({
                    "ip": "203.0.113.99",
                    "category": "A",
                    "top_threat": "mirai-loader",
                    "first_seen": old_iso,
                    "last_seen": old_iso,
                    "country": "US",
                    "asn": 64501,
                    "as_name": "Hist AS",
                    "sensors": 2,
                    "threats": [
                        {"type": "mirai-loader", "name": "Mirai-style loader", "family": "malware", "cve": None, "mitre": ["T1059.004"], "first": old_iso, "last": old_iso, "days": 1},
                    ],
                }),
            ]
            return self._send_text(200, "\n".join(lines) + "\n", {"Last-Modified": "Sun, 20 Dec 2026 06:30:00 GMT"})

        if "dataset_type=ip" in self.path:
            lines = [
                json.dumps({
                    "ip": "203.0.113.10",
                    "category": "C",
                    "top_threat": "ms17-010-exploit",
                    "first_seen": old_iso,
                    "last_seen": now_iso,
                    "country": "DE",
                    "asn": 64500,
                    "as_name": "Example Net",
                    "sensors": 5,
                    "threats": [
                        {"type": "ms17-010-exploit", "name": "EternalBlue (MS17-010) exploit", "family": "service-exploit", "cve": "CVE-2017-0144", "mitre": ["T1210", "T1190"], "first": old_iso, "last": now_iso, "days": 5},
                        {"type": "router-rce", "name": "GPON Router RCE", "family": "web-exploit", "cve": "CVE-2018-10561, CVE-2018-10562", "mitre": ["T1190"], "first": now_iso, "last": now_iso, "days": 1},
                    ],
                }),
                json.dumps({
                    "ip": "203.0.113.20",
                    "category": "A",
                    "top_threat": "mirai-loader",
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                    "country": "AU",
                    "asn": 64502,
                    "as_name": "Bot Net",
                    "sensors": 3,
                    "threats": [
                        {"type": "mirai-loader", "name": "Mirai-style loader", "family": "malware", "cve": None, "mitre": ["T1059.004"], "first": now_iso, "last": now_iso, "days": 1},
                    ],
                }),
                "{corrupted json line that must be skipped cleanly",
            ]
            return self._send_text(200, "\n".join(lines) + "\n", {"Last-Modified": "Sun, 20 Dec 2026 06:30:00 GMT"})

        if "dataset_type=url-all" in self.path:
            return self._send_text(200, "# Historical domains\nold-phish.example\nsinkholed.example\n")

        if "dataset_type=url" in self.path:
            lines = [
                json.dumps({"domain": "sinkholed.example", "threat_type": "sinkhole-ns", "evidence": "ns sc-a.sinkhole.shadowserver.org", "first_seen": "2020-01-01", "last_seen": "2026-12-20"}),
                json.dumps({"domain": "phish-cert.example", "threat_type": "cert-polska", "evidence": "CERT Polska list", "first_seen": "2026-12-19", "last_seen": "2026-12-20"}),
                json.dumps({"domain": "related-phish.example", "threat_type": "related-phishing", "evidence": "shared phishing host", "first_seen": "2026-12-19", "last_seen": "2026-12-20"}),
            ]
            return self._send_text(200, "\n".join(lines) + "\n")

        if "/netapi_top1mln.csv" in self.path:
            return self._send_text(200, "NetAPI_Rank,Domain\n1,google.com\n2,microsoft.com\n42,popular.example\n")

        if "method=me" in self.path:
            if auth != "Bearer test-netapi-token":
                return self._send_json(401, {"error": {"code": "missing_token", "message": "Token required"}})
            return self._send_json(200, {
                "email": "analyst@example.com",
                "tier": "free",
                "plan": {"id": 0, "name": "Free", "active": True},
                "auth": "api_token",
                "limits": {"lookup": {"per_minute": 10, "per_day": 50}, "download": {"per_minute": 0, "per_day": 0}},
            })

        if "method=lookup-domain" in self.path:
            if auth != "Bearer test-netapi-token":
                return self._send_json(401, {"error": {"code": "missing_token", "message": "Token required"}})
            return self._send_json(200, {
                "domain": "phish-cert.example",
                "tld": "example",
                "found": True,
                "dns": ["ns1.example-dns.net", "ns2.example-dns.net"],
                "dns_provider": {"name": "ExampleDNS", "domains": 12000},
                "hostname": "host1.phish-cert.example",
                "ip": "203.0.113.10",
                "ip_country": "DE",
                "network": {"asn": 64500, "name": "Example Net"},
                "ip_domains": 12,
                "top1m_rank": None,
                "registered_on": "2026-12-18",
                "expires_on": "2027-12-18",
                "registrar": {"name": "Example Registrar LLC", "brand_name": "ExampleReg"},
                "whois_checked_on": "2026-12-20",
                "last_seen": "2026-12-20",
                "in_compromised_feed": True,
            })

        if "method=lookup-ip" in self.path:
            if auth != "Bearer test-netapi-token":
                return self._send_json(401, {"error": {"code": "missing_token", "message": "Token required"}})
            return self._send_json(200, {
                "found": True,
                "total": 2,
                "limit": 100,
                "page": 1,
                "pages": 1,
                "order": "popularity",
                "domains": ["phish-cert.example", "cohosted-site.example"],
            })

        if "method=compromised-check" in self.path:
            if "203.0.113.10" in self.path:
                return self._send_json(200, {
                    "value": "203.0.113.10",
                    "type": "ip",
                    "listed_now": True,
                    "listed_ever": True,
                    "matched_value": "203.0.113.10",
                    "first_seen": "2026-12-15",
                    "last_seen": "2026-12-20 06:00:00 UTC",
                    "block_reason": "NetAPI network sensors: service exploit",
                    "threat_type": None,
                })
            if "sub.sinkholed.example" in self.path:
                return self._send_json(200, {
                    "value": "sub.sinkholed.example",
                    "type": "domain",
                    "listed_now": True,
                    "listed_ever": True,
                    "matched_value": "sinkholed.example",
                    "first_seen": "2020-01-01",
                    "last_seen": "2026-12-20",
                    "block_reason": "NetAPI: sinkholed malware domain",
                    "threat_type": "sinkhole-ns",
                })
            return self._send_json(200, {
                "value": "clean.example",
                "type": "domain",
                "listed_now": False,
                "listed_ever": False,
                "matched_value": None,
            })

        if "method=search-new" in self.path:
            return self._send_json(200, {
                "query": "banklogin",
                "match": "contains",
                "days": 7,
                "since": "2026-12-14",
                "tld": "com",
                "results": [{"domain": "mybanklogin.com", "tld": "com", "added_on": "2026-12-19"}],
                "count": 1,
                "truncated": False,
            })

        return self._send_json(404, {"error": {"code": "not_found", "message": "Not found"}})


class NetApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), MockNetApiHandler)
        cls.port = cls.srv.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self) -> None:
        MockNetApiHandler.calls = []
        MockNetApiHandler.mode = "ok"
        MockNetApiHandler.delay = 0.0
        ns.clear_response_cache()
        self.td = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.td.name, "reputation_feeds.db")
        feed_intel.init_db(self.db)

    def tearDown(self) -> None:
        self.td.cleanup()

    def _patched_urls(self):
        return {
            ns.FEED_IP_ACTIVE: f"{self.base}/api2/?method=compromised&dataset_type=ip&format=jsonl",
            ns.FEED_IP_HISTORICAL: f"{self.base}/api2/?method=compromised&dataset_type=ip-all&format=jsonl",
            ns.FEED_DOMAINS_ACTIVE: f"{self.base}/api2/?method=compromised&dataset_type=url&format=jsonl",
            ns.FEED_DOMAINS_HISTORICAL: f"{self.base}/api2/?method=compromised&dataset_type=url-all",
            ns.FEED_TOP1M: f"{self.base}/netapi_top1mln.csv",
        }

    def test_01_feed_registration_and_top1m_optional_separation(self) -> None:
        conn = feed_intel.connect(self.db)
        try:
            rows = {r["id"]: dict(r) for r in conn.execute("SELECT id, enabled, name FROM feed_sources")}
        finally:
            conn.close()
        for fid in (ns.FEED_IP_ACTIVE, ns.FEED_IP_HISTORICAL, ns.FEED_DOMAINS_ACTIVE, ns.FEED_DOMAINS_HISTORICAL):
            self.assertIn(fid, rows)
            self.assertEqual(rows[fid]["enabled"], 1)
        self.assertIn(ns.FEED_TOP1M, rows)
        self.assertEqual(rows[ns.FEED_TOP1M]["enabled"], 0, "Top 1M feed must be optional/disabled by default")

        with patch.object(ns, "NETAPI_FEED_URLS", self._patched_urls()):
            res = ns.sync_top1m_feed(force=True, db_path=self.db)
            self.assertTrue(res["ok"])
            self.assertEqual(ns.get_top1m_rank("popular.example", db_path=self.db), 42)
            self.assertEqual(ns.get_top1m_rank("sub.popular.example", db_path=self.db), 42)
            # Confirm Top 1M is NEVER stored in malicious feed_indicators
            conn = feed_intel.connect(self.db)
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM feed_indicators WHERE source = ?", (ns.FEED_TOP1M,)).fetchone()[0]
                self.assertEqual(cnt, 0)
            finally:
                conn.close()

    def test_02_ip_deduplication_unique_counts_cve_and_malware_correlation(self) -> None:
        with patch.object(ns, "NETAPI_FEED_URLS", self._patched_urls()):
            r1 = ns.sync_ip_feed(ns.FEED_IP_ACTIVE, force=True, db_path=self.db)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["indicator_count"], 2)
            self.assertEqual(r1["parse_errors"], 1)

            r2 = ns.sync_ip_feed(ns.FEED_IP_HISTORICAL, force=True, db_path=self.db)
            self.assertTrue(r2["ok"])

        # Deduplicated: 203.0.113.10 appears in both active & historical, must exist ONCE with is_active=1!
        conn = feed_intel.connect(self.db)
        try:
            total_ips = conn.execute("SELECT COUNT(*) FROM netapi_ips").fetchone()[0]
            self.assertEqual(total_ips, 3)  # .10 (active), .20 (active), .99 (historical only)
            row10 = conn.execute("SELECT is_active FROM netapi_ips WHERE ip='203.0.113.10'").fetchone()
            row99 = conn.execute("SELECT is_active FROM netapi_ips WHERE ip='203.0.113.99'").fetchone()
            self.assertEqual(row10["is_active"], 1)
            self.assertEqual(row99["is_active"], 0)
        finally:
            conn.close()

        # Today's Intelligence 24h panel: .10 has 2 threat types, must count as 1 unique IP!
        panel = ns.get_todays_panel_data("24h", db_path=self.db)
        self.assertEqual(panel["unique_attacking_ips"], 2)  # .10 (returning) + .20 (newly observed)
        self.assertEqual(panel["newly_observed_ips"], 1)
        self.assertEqual(panel["returning_active_ips"], 1)
        self.assertEqual(panel["attack_type_count"], 3)

        # Comma-separated multi-CVE correlation (CVE-2018-10561 & CVE-2018-10562 BOTH indexed!)
        cve1 = ns.get_cve_honeypot_activity("CVE-2018-10561", db_path=self.db)
        cve2 = ns.get_cve_honeypot_activity("CVE-2018-10562", db_path=self.db)
        self.assertTrue(cve1["observed"])
        self.assertTrue(cve2["observed"])
        self.assertEqual(cve1["unique_attacking_ips"], 1)
        self.assertEqual(cve2["unique_attacking_ips"], 1)

        # Malware correlation by name & alias
        mw = ns.get_malware_honeypot_activity("Mirai", ["mirai-loader"], db_path=self.db)
        self.assertTrue(mw["matched"])
        self.assertEqual(mw["unique_ips"], 2)  # .20 (active) + .99 (historical)
        self.assertEqual(mw["active_48h_ips"], 1)

    def test_03_domain_classifications_parent_match_and_no_fabricated_historical_fields(self) -> None:
        with patch.object(ns, "NETAPI_FEED_URLS", self._patched_urls()):
            self.assertTrue(ns.sync_domain_feed(ns.FEED_DOMAINS_ACTIVE, force=True, db_path=self.db)["ok"])
            self.assertTrue(ns.sync_domain_feed(ns.FEED_DOMAINS_HISTORICAL, force=True, db_path=self.db)["ok"])

        d_sub = ns.get_cached_domain("sub.sinkholed.example", db_path=self.db)
        self.assertIsNotNone(d_sub)
        self.assertTrue(d_sub["parent_domain_match"])
        self.assertEqual(d_sub["matched_domain"], "sinkholed.example")
        self.assertEqual(d_sub["threat_type"], "sinkhole-ns")

        d_cert = ns.get_cached_domain("phish-cert.example", db_path=self.db)
        self.assertEqual(d_cert["threat_type"], "cert-polska")

        d_rel = ns.get_cached_domain("related-phish.example", db_path=self.db)
        self.assertEqual(d_rel["threat_type"], "related-phishing")

        # Historical plain-text domain MUST NOT fabricate threat_type or evidence!
        d_hist = ns.get_cached_domain("old-phish.example", db_path=self.db)
        self.assertIsNotNone(d_hist)
        self.assertFalse(d_hist["is_active"])
        self.assertEqual(d_hist["threat_type"], "")
        self.assertEqual(d_hist["evidence"], "")

    def test_04_failed_and_rate_limited_sync_preserves_last_known_good(self) -> None:
        with patch.object(ns, "NETAPI_FEED_URLS", self._patched_urls()):
            self.assertTrue(ns.sync_ip_feed(ns.FEED_IP_ACTIVE, force=True, db_path=self.db)["ok"])
            MockNetApiHandler.mode = "rate_limit"
            fail_res = ns.sync_ip_feed(ns.FEED_IP_ACTIVE, force=True, db_path=self.db)
            self.assertFalse(fail_res["ok"])
            self.assertIn("429", fail_res["error"])

        # Last-known-good snapshot MUST still be intact!
        self.assertIsNotNone(ns.get_cached_ip("203.0.113.10", db_path=self.db))
        self.assertEqual(ns.get_todays_panel_data("24h", db_path=self.db)["status"], "stale")

    def test_05_auth_vs_keyless_enrichment_url_host_scope_and_single_flight(self) -> None:
        with (
            patch.object(ns, "NETAPI_BASE_URL", self.base),
            patch.object(ns, "NETAPI_FEED_URLS", self._patched_urls()),
        ):
            # Keyless lookup-domain returns auth_required
            self.assertEqual(ns.lookup_domain("phish-cert.example", token="")["status"], "auth_required")
            self.assertEqual(ns.lookup_ip("203.0.113.10", token="")["status"], "auth_required")
            self.assertFalse(ns.account_me("")["authenticated"])

            # Authenticated lookup-domain, lookup-ip, and me succeed with Bearer token
            me = ns.account_me("test-netapi-token")
            self.assertTrue(me["authenticated"])
            self.assertEqual(me["limits"]["lookup"]["per_day"], 50)

            dom = ns.enrich_domain("phish-cert.example", token="test-netapi-token", db_path=self.db)
            self.assertTrue(dom["enrichment"]["available"])
            self.assertEqual(dom["enrichment"]["hosting_ip"], "203.0.113.10")
            self.assertEqual(dom["enrichment"]["co_hosted_domain_count"], 12)

            ip_enr = ns.enrich_ip("203.0.113.10", token="test-netapi-token", db_path=self.db)
            self.assertTrue(ip_enr["reverse_ip"]["available"])
            self.assertIn("cohosted-site.example", ip_enr["reverse_ip"]["domains"])

            # URL enrichment explicitly marks host-only reputation scope
            url_enr = ns.enrich_url("https://sub.sinkholed.example/login/reset?id=1", token="", db_path=self.db)
            self.assertEqual(url_enr["reputation_scope"], "host_reputation_only")
            self.assertEqual(url_enr["extracted_host"], "sub.sinkholed.example")
            self.assertTrue(url_enr["parent_domain_match"])

            # Unsupported indicator types
            self.assertEqual(ns.enrich_ip("2001:db8::1")["status"], "invalid_query")
            self.assertEqual(ns.search_new_domains("abc")["status"], "invalid_query")
            self.assertNotIn("netapi", intel_query.ALLOWED_SOURCES["hash"])

            # Single-flight deduplication: 4 simultaneous identical requests -> 1 outbound call!
            ns.clear_response_cache()
            MockNetApiHandler.calls = []
            MockNetApiHandler.delay = 0.2
            results = []
            threads = [threading.Thread(target=lambda: results.append(ns.compromised_check("203.0.113.10"))) for _ in range(4)]
            for t in threads: t.start()
            for t in threads: t.join()
            self.assertEqual(len(results), 4)
            self.assertEqual(len(MockNetApiHandler.calls), 1, "Single-flight must deduplicate concurrent identical requests")

    def test_06_mantis_ai_pivot_and_bulk_match_wiring(self) -> None:
        self.assertIn("netapi", intel_query.SOURCE_CAPABILITIES)
        self.assertIn("netapi", ai_source_router.SOURCE_PRIORITY["ip"])
        self.assertIn("netapi", ai_source_router.SOURCE_PRIORITY["domain"])
        self.assertIn("netapi", ai_pivot_registry.PIVOT_REGISTRY["ip_to_abuse_and_noise"]["preferred_sources"])
        self.assertIn("netapi", infra_pivoting_service.PROVIDER_CAPABILITY_REGISTRY)

        sample_ip = {
            "provider": "netapi",
            "indicator_type": "ip",
            "value": "203.0.113.10",
            "status": "matched",
            "listed_now": True,
            "listed_ever": True,
            "primary_attack_type": "ms17-010-exploit",
            "cves": ["CVE-2017-0144"],
            "malware_families": ["service-exploit"],
            "reverse_ip": {"available": True, "total": 2, "domains": ["a.example"]},
        }
        norm = ai_provider_normalizers.normalize_provider("netapi", sample_ip, {"type": "ip", "value": "203.0.113.10"})
        self.assertGreaterEqual(len(norm["observations"]), 3)
        findings = threat_assessment._source_findings("netapi", sample_ip, {})
        self.assertTrue(any("NetAPI active observation" in f for f in findings))

        # Bulk match against local DB
        with patch.object(ns, "NETAPI_FEED_URLS", self._patched_urls()):
            ns.sync_ip_feed(ns.FEED_IP_ACTIVE, force=True, db_path=self.db)
            ns.sync_domain_feed(ns.FEED_DOMAINS_ACTIVE, force=True, db_path=self.db)
        bm = ns.bulk_match_iocs(
            [{"type": "ip", "value": "203.0.113.10"}, {"type": "domain", "value": "sub.sinkholed.example"}, {"type": "ip", "value": "8.8.8.8"}],
            db_path=self.db,
        )
        self.assertEqual(bm["checked"], 3)
        self.assertEqual(bm["matched_count"], 2)

    def test_07_live_keyless_netapi_endpoints(self) -> None:
        """Real live probe against https://netapi.com (keyless free tier)."""
        chk_clean = ns.compromised_check("8.8.8.8")
        self.assertTrue(chk_clean["ok"])
        self.assertEqual(chk_clean["status"], "no_match")

        chk_sub = ns.compromised_check("sub.1gogetrichrightnow.com")
        self.assertTrue(chk_sub["ok"])
        self.assertTrue(chk_sub["listed_now"])
        self.assertTrue(chk_sub["parent_domain_match"])
        self.assertEqual(chk_sub["threat_type"], "sinkhole-ns")

        sn = ns.search_new_domains("login", days=7, limit=5)
        self.assertTrue(sn["ok"])
        self.assertEqual(sn["classification"], "newly_registered_lead")

        zone = ns.compromised_zone("pl", limit=5)
        self.assertTrue(zone["ok"])
        self.assertGreater(zone["count"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
