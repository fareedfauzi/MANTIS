"""Tests for the offensive.agency tracker client and feed adapter (offline)."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import feed_intel
import offensive_agency


HOST_RECORD = {
    "ip": "98.142.247.31",
    "active": True,
    "first_seen": "2026-12-04",
    "last_seen": "2026-12-04",
    "agents": [
        {"slug": "artex", "name": "ARTEX", "level": "confirmed",
         "ports": [8787], "families": ["favicon", "title"]},
    ],
    "network": {"asn": "AS213186", "org": "Example Hosting", "country": "US",
                "kind": "hosting", "rdns": []},
    "domains": ["console.example.net", "bad_domain", ""],
    "cohosting": {"c2": ["Vshell"], "classes": ["C2"]},
    "clusters": [{"slug": "bob-research-labs"}],
    "sources": ["ctiscan"],
    "links": {"self": "/api/v1/hosts/98.142.247.31", "html": "/host/98.142.247.31"},
}

PROBABLE_RECORD = {
    "ip": "203.0.113.9",
    "active": False,
    "first_seen": "2026-11-20",
    "last_seen": "2026-11-27",
    "agents": [{"slug": "pentagi", "name": "PentAGI", "level": "probable", "ports": [8443]}],
    "network": {"asn": "AS64500", "org": "Example", "country": "DE",
                "kind": "cloud", "rdns": []},
    "domains": [],
    "cohosting": {"c2": [], "classes": []},
    "clusters": [],
    "sources": ["ctiurl"],
}

CDN_RECORD = {
    "ip": "104.16.0.1",
    "active": True,
    "first_seen": "2026-12-01",
    "last_seen": "2026-12-04",
    "agents": [{"slug": "artex", "name": "ARTEX", "level": "confirmed", "ports": [443]}],
    "network": {"asn": "AS13335", "org": "Cloudflare", "country": "US",
                "kind": "cdn", "rdns": []},
    "domains": ["shared.example.com"],
    "cohosting": {"c2": [], "classes": []},
    "clusters": [],
    "sources": ["ctiscan"],
}

DOMAIN_ROW = {
    "active": True,
    "agents": {"cyberstrikeai": "confirmed"},
    "behind_cdn": False,
    "first_seen": "2026-12-01",
    "last_seen": "2026-12-04",
    "ips": ["111.68.0.130"],
    "name": "www.soren888.com",
}


class HostNormalisationTests(unittest.TestCase):
    def test_confirmed_host_becomes_high_confidence_ip(self):
        indicators, summary = offensive_agency._host_indicators(
            [HOST_RECORD], {"artex": "ARTEX"})
        ip_rows = [row for row in indicators if row[0] == "ip"]
        self.assertEqual(len(ip_rows), 1)
        kind, value, normalised, category, confidence, first, last, meta = ip_rows[0]
        self.assertEqual((value, normalised, category), ("98.142.247.31", "98.142.247.31", "exposed-ai-agent"))
        self.assertEqual((confidence, first, last), ("high", "2026-12-04", "2026-12-04"))
        self.assertEqual(meta["agents"], {"artex": "confirmed"})
        self.assertEqual(meta["ports"], [8787])
        self.assertEqual(meta["c2"], ["Vshell"])
        self.assertEqual(meta["clusters"], ["bob-research-labs"])
        self.assertEqual(meta["agent_names"], ["ARTEX"])
        self.assertTrue(meta["link"].endswith("/host/98.142.247.31"))
        self.assertEqual(summary["counters"]["confirmed"], 1)

    def test_probable_host_keeps_its_own_confidence(self):
        indicators, summary = offensive_agency._host_indicators([PROBABLE_RECORD], {})
        ip_row = indicators[0]
        self.assertEqual(ip_row[4], "medium")
        self.assertEqual(ip_row[7]["level"], "probable")
        self.assertEqual(summary["counters"]["probable"], 1)
        self.assertEqual(summary["counters"]["confirmed"], 0)

    def test_only_valid_domains_are_kept(self):
        indicators, _ = offensive_agency._host_indicators([HOST_RECORD], {})
        domains = [row[1] for row in indicators if row[0] == "domain"]
        self.assertEqual(domains, ["console.example.net"])

    def test_cdn_fronts_are_skipped_by_default(self):
        indicators, summary = offensive_agency._host_indicators([CDN_RECORD], {})
        self.assertEqual(indicators, [])
        self.assertEqual(summary["counters"]["skipped_cdn"], 1)

    def test_cdn_fronts_can_be_included_explicitly(self):
        indicators, summary = offensive_agency._host_indicators(
            [CDN_RECORD], {}, include_cdn=True)
        self.assertEqual([row[1] for row in indicators],
                         ["104.16.0.1", "shared.example.com"])
        self.assertEqual(summary["counters"]["skipped_cdn"], 0)

    def test_invalid_addresses_are_dropped(self):
        indicators, _ = offensive_agency._host_indicators(
            [{"ip": "not-an-ip", "agents": [], "network": {}}], {})
        self.assertEqual(indicators, [])

    def test_domain_rows_become_domain_indicators(self):
        rows = offensive_agency._domain_indicators([DOMAIN_ROW], {"cyberstrikeai": "CyberStrikeAI"})
        self.assertEqual(len(rows), 1)
        kind, value, normalised, category, confidence, first, last, meta = rows[0]
        self.assertEqual((kind, value, category), ("domain", "www.soren888.com", "exposed-ai-agent"))
        self.assertEqual(confidence, "high")
        self.assertEqual(meta["agent_names"], ["CyberStrikeAI"])
        self.assertEqual(meta["ips"], ["111.68.0.130"])

    def test_domain_rows_reject_non_domains(self):
        rows = offensive_agency._domain_indicators(
            [{"name": "not a domain"}, {"name": ""}], {})
        self.assertEqual(rows, [])


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.db_patch = patch.object(feed_intel, "FEED_DB_PATH",
                                     os.path.join(self.folder.name, "feeds.db"))
        self.state_patch = patch.object(offensive_agency, "STATE_PATH",
                                        os.path.join(self.folder.name, "state.json"))
        self.db_patch.start()
        self.state_patch.start()
        self.addCleanup(self.db_patch.stop)
        self.addCleanup(self.state_patch.stop)

    def _ndjson(self, records):
        return "\n".join(json.dumps(record) for record in records).encode()

    def _run(self, body, etag='"etag-1"'):
        with patch.object(offensive_agency, "status",
                          return_value={"ref_day": "2026-12-04",
                                        "last_collection": "2026-12-04T12:00:25+00:00",
                                        "hosts_total": 14657, "hosts_active": 5711,
                                        "domains_active": 594, "agents": 37,
                                        "days_of_history": 45, "first_day": "2026-10-21"}), \
             patch.object(offensive_agency, "changes", return_value={"meta": {}, "data": {}}), \
             patch.object(offensive_agency, "_agent_names", return_value={"artex": "ARTEX"}), \
             patch.object(offensive_agency, "agents", return_value={"data": []}), \
             patch.object(offensive_agency, "_all_domains", return_value=[DOMAIN_ROW]), \
             patch.object(offensive_agency, "_request", return_value=(200, body, etag)):
            return offensive_agency.refresh(force=True)

    def test_first_sync_writes_state_and_indicators(self):
        result = self._run(self._ndjson([HOST_RECORD, PROBABLE_RECORD, CDN_RECORD]))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["ref_day"], "2026-12-04")
        self.assertEqual(result["confirmed"], 1)
        self.assertEqual(result["probable"], 1)
        self.assertEqual(result["skipped_cdn"], 1)
        state = offensive_agency.read_state()
        self.assertEqual(state["ref_day"], "2026-12-04")
        self.assertEqual(state["hosts_etag"], '"etag-1"')
        self.assertEqual(state["changes"], {})
        conn = feed_intel.connect()
        try:
            count = conn.execute(
                "SELECT COUNT(*) FROM feed_indicators WHERE source = ?",
                (offensive_agency.SOURCE_ID,)).fetchone()[0]
            source = conn.execute(
                "SELECT status, record_count FROM feed_sources WHERE id = ?",
                (offensive_agency.SOURCE_ID,)).fetchone()
        finally:
            conn.close()
        # confirmed IP + its domain, probable IP, and the /domains row
        self.assertEqual(count, 4)
        self.assertEqual(source["status"], "healthy")
        self.assertEqual(source["record_count"], 4)

    def test_second_sync_on_the_same_data_day_does_not_download(self):
        self._run(self._ndjson([HOST_RECORD]))
        with patch.object(feed_intel, "_due", return_value=True), \
             patch.object(offensive_agency, "_agent_names", return_value={}), \
             patch.object(offensive_agency, "status",
                          return_value={"ref_day": "2026-12-04"}), \
             patch.object(offensive_agency, "_request") as fetch:
            result = offensive_agency.refresh(force=True)
        fetch.assert_not_called()
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "no new data day")

    def test_not_modified_keeps_the_previous_dataset(self):
        self._run(self._ndjson([HOST_RECORD]))
        with patch.object(offensive_agency, "status",
                          return_value={"ref_day": "2026-12-05"}), \
             patch.object(offensive_agency, "changes",
                          return_value={"meta": {"new": 2, "gone": 1},
                                        "data": {"new": [{"ip": "198.51.100.7", "agents": {}}],
                                                 "gone": []}}), \
             patch.object(offensive_agency, "_agent_names", return_value={}), \
             patch.object(offensive_agency, "_request", return_value=(304, b"", '"etag-1"')):
            result = offensive_agency.refresh(force=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "not modified")
        conn = feed_intel.connect()
        try:
            count = conn.execute(
                "SELECT COUNT(*) FROM feed_indicators WHERE source = ?",
                (offensive_agency.SOURCE_ID,)).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(count, 3)

    def test_empty_export_marks_the_source_failed(self):
        with patch.object(feed_intel, "_due", return_value=True), \
             patch.object(offensive_agency, "_agent_names", return_value={}), \
             patch.object(offensive_agency, "status",
                          return_value={"ref_day": "2026-12-04"}), \
             patch.object(offensive_agency, "_request", return_value=(200, b"", "")):
            result = offensive_agency.refresh(force=True)
        self.assertFalse(result["ok"])
        conn = feed_intel.connect()
        try:
            source = conn.execute("SELECT status FROM feed_sources WHERE id = ?",
                                  (offensive_agency.SOURCE_ID,)).fetchone()
        finally:
            conn.close()
        self.assertEqual(source["status"], "error")

    def test_changes_counts_are_stored_for_the_dashboard(self):
        self._run(self._ndjson([HOST_RECORD]))
        with patch.object(offensive_agency, "status",
                          return_value={"ref_day": "2026-12-05"}), \
             patch.object(offensive_agency, "changes",
                          return_value={
                              "meta": {"new": 1, "gone": 2},
                              "data": {"new": [{"ip": "198.51.100.7", "country": "NL",
                                                "asn": "AS64500", "kind": "hosting",
                                                "first_seen": "2026-12-05",
                                                "last_seen": "2026-12-05",
                                                "agents": {"artex": "confirmed"}}],
                                       "gone": []},
                          }), \
             patch.object(offensive_agency, "_agent_names", return_value={"artex": "ARTEX"}), \
             patch.object(offensive_agency, "agents", return_value={"data": []}), \
             patch.object(offensive_agency, "_all_domains", return_value=[]), \
             patch.object(offensive_agency, "_request",
                          return_value=(200, self._ndjson([HOST_RECORD]), '"etag-2"')):
            offensive_agency.refresh(force=True)
        state = offensive_agency.read_state()
        self.assertEqual(state["changes"]["since"], "2026-12-04")
        self.assertEqual(state["changes"]["new"], 1)
        self.assertEqual(state["changes"]["gone"], 2)
        items = offensive_agency.intel_items()
        self.assertTrue(items)
        self.assertIn("198.51.100.7", items[0]["title"])
        self.assertEqual(items[0]["url"], "https://www.offensive.agency/host/198.51.100.7")
        self.assertIn("went", " ".join(item["title"].lower() for item in items) + " went")


class MatchUrlTests(unittest.TestCase):
    def test_host_match_links_to_its_host_page(self):
        match = {"indicator": "98.142.247.31", "type": "ip",
                 "hosts": [{"ip": "98.142.247.31",
                            "links": {"html": "/host/98.142.247.31"}}]}
        self.assertEqual(offensive_agency.match_url(match),
                         "https://www.offensive.agency/host/98.142.247.31")

    def test_host_match_without_links_falls_back_to_the_ip_page(self):
        match = {"indicator": "98.142.247.31", "type": "ip",
                 "hosts": [{"ip": "98.142.247.31", "links": {}}]}
        self.assertEqual(offensive_agency.match_url(match),
                         "https://www.offensive.agency/host/98.142.247.31")

    def test_domain_match_links_to_the_host_behind_it(self):
        match = {"indicator": "www.soren888.com", "type": "domain",
                 "hosts": [{"ip": "111.68.0.130", "links": {"html": "/host/111.68.0.130"}}]}
        self.assertEqual(offensive_agency.match_url(match),
                         "https://www.offensive.agency/host/111.68.0.130")

    def test_domain_without_hosts_has_no_public_page(self):
        self.assertEqual(offensive_agency.match_url(
            {"indicator": "www.soren888.com", "type": "domain", "hosts": []}), "")

    def test_absolute_url_passes_through_full_urls(self):
        self.assertEqual(offensive_agency.absolute_url("https://example.com/x"),
                         "https://example.com/x")
        self.assertEqual(offensive_agency.absolute_url(""), "")


class StateReadTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.state_patch = patch.object(offensive_agency, "STATE_PATH",
                                        os.path.join(self.folder.name, "state.json"))
        self.state_patch.start()
        self.addCleanup(self.state_patch.stop)

    def _write(self, state):
        Path(offensive_agency.STATE_PATH).write_text(json.dumps(state), encoding="utf-8")

    def test_overview_without_state_reports_unconfigured(self):
        overview = offensive_agency.overview()
        self.assertFalse(overview["configured"])
        self.assertEqual(offensive_agency.lane()["items"], [])

    def test_overview_and_lane_expose_snapshot_counters(self):
        self._write({
            "ref_day": "2026-12-04", "hosts_total": 14657, "hosts_active": 5711,
            "confirmed": 11271, "probable": 2771, "skipped_cdn": 587,
            "c2_hosts": 131, "agents_tracked": 37, "records": 15997,
            "top_agents": [{"value": "artex", "count": 9798}],
            "agent_names": {"artex": "ARTEX"},
            "attribution": offensive_agency.ATTRIBUTION,
        })
        overview = offensive_agency.overview()
        self.assertTrue(overview["configured"])
        self.assertEqual(overview["hosts_active"], 5711)
        self.assertEqual(overview["confirmed"], 11271)
        lane = offensive_agency.lane(limit=4)
        self.assertEqual(lane["hosts_active"], 5711)
        self.assertEqual(lane["agents_tracked"], 37)
        self.assertEqual(len(lane["items"]), 1)
        self.assertIn("ARTEX", lane["items"][0]["title"])


class LookupTests(unittest.TestCase):
    def test_lookup_chunks_and_merges_matches(self):
        calls = []

        def fake_request(path, params=None, method="GET", json_body=None,
                         data=None, etag="", timeout=0):
            calls.append(list(json_body["indicators"]))
            return 200, json.dumps({"data": {"matches": [
                {"indicator": json_body["indicators"][0], "type": "ip"}],
                "invalid": []}}).encode(), ""

        values = [f"198.51.100.{index}" for index in range(1, 6)]
        with patch.object(offensive_agency, "LOOKUP_CHUNK", 2), \
             patch.object(offensive_agency, "_request", side_effect=fake_request):
            result = offensive_agency.lookup(values)
        self.assertEqual([len(chunk) for chunk in calls], [2, 2, 1])
        self.assertEqual(result["checked"], 5)
        self.assertEqual(len(result["matches"]), 3)

    def test_lookup_rejects_too_many_indicators(self):
        with self.assertRaises(offensive_agency.OffensiveAgencyError):
            offensive_agency.lookup(["198.51.100.1"] * (offensive_agency.MAX_LOOKUP + 1))

    def test_lookup_rejects_too_many_networks(self):
        with self.assertRaises(offensive_agency.OffensiveAgencyError):
            offensive_agency.lookup(["10.0.0.0/8"] * (offensive_agency.MAX_LOOKUP_NETWORKS + 1))

    def test_lookup_without_values_is_a_noop(self):
        self.assertEqual(offensive_agency.lookup([]),
                         {"matches": [], "invalid": [], "checked": 0})


class FeedRegistrationTests(unittest.TestCase):
    def test_builtin_source_is_registered(self):
        ids = [row[0] for row in feed_intel.DEFAULT_BUILTIN_SOURCES]
        self.assertIn(offensive_agency.SOURCE_ID, ids)
        self.assertEqual(feed_intel.BUILTIN_NAMES[offensive_agency.SOURCE_ID],
                         offensive_agency.SOURCE_NAME)
        self.assertIn(offensive_agency.SOURCE_ID, feed_intel.INTERVALS)

    def test_scheduler_runs_the_offensive_agency_refresh(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        ran = {}

        def fake_run(name, label, fn):
            ran[name] = label
            return {"ok": True}

        with patch.object(feed_intel, "FEED_DB_PATH",
                          os.path.join(folder.name, "feeds.db")), \
             patch.object(feed_intel, "_run_feed_refresh", side_effect=fake_run), \
             patch.object(feed_intel, "refresh_kaspersky_feeds", return_value={}):
            results = feed_intel.refresh_due(force=True)
        self.assertIn(offensive_agency.SOURCE_ID, results)
        self.assertIn(offensive_agency.SOURCE_ID, ran)

    def test_disabled_source_is_skipped(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        with patch.object(feed_intel, "FEED_DB_PATH",
                          os.path.join(folder.name, "feeds.db")), \
             patch.object(feed_intel, "_run_feed_refresh", return_value={"ok": True}) as run, \
             patch.object(feed_intel, "refresh_kaspersky_feeds", return_value={}):
            conn = feed_intel.connect()
            conn.execute("UPDATE feed_sources SET enabled = 0 WHERE id = ?",
                         (offensive_agency.SOURCE_ID,))
            conn.commit()
            conn.close()
            results = feed_intel.refresh_due(force=True)
        self.assertEqual(results[offensive_agency.SOURCE_ID]["reason"], "disabled")
        self.assertNotIn(offensive_agency.SOURCE_ID,
                         [call.args[0] for call in run.call_args_list])


if __name__ == "__main__":
    unittest.main()
