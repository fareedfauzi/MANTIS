import json
import os
import sys
import tempfile
import time
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import feed_intel
import offensive_ai_intel as oai
import ai_provider_normalizers
import requests
import ti_cases


class OffensiveAIIntelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_path = feed_intel.FEED_DB_PATH
        feed_intel.FEED_DB_PATH = os.path.join(self.temp.name, "feeds.db")

    def tearDown(self):
        feed_intel.FEED_DB_PATH = self.old_path
        self.temp.cleanup()

    @staticmethod
    def payloads(count=101):
        feed = {
            "version": 3,
            "updatedAt": "2026-12-19T17:24:04.478Z",
            "asnSource": {"name": "iptoasn"},
            "credit": "Publisher credit",
            "sources": [{"id": "research", "name": "Research source", "url": "https://source.example/report"}],
            "indicators": [
                {"indicator": f"198.51.100.{index}", "asn": 64500, "name": "TEST-NET",
                 "country": "MY", "sources": ["research"],
                 "frameworks": ["ARTEX", "PentAGI"], "services": [{"port": 443, "protocol": "tcp"}]}
                for index in range(1, count + 1)
            ],
        }
        curated = [{
            "id": "ioc-1", "indicator": "198.51.100.1", "type": "ip", "article": "article-1",
            "campaign": "Example Campaign", "context": "Published incident context", "notes": "Analyst note",
            "first_seen": date(2026, 12, 1), "reference": "https://publisher.example/article",
            "network": {"asn": 64500},
        }]
        articles = [{"id": "article-1", "title": "Example research", "publisher": "Publisher",
                     "date": date(2026, 12, 2), "url": "https://publisher.example/article",
                     "tools": ["ARTEX"], "actors": ["actor-1"], "evidence_type": "incident"}]
        actors = [{"id": "actor-1", "name": "Example Actor", "aliases": ["Alias One"],
                   "actor_type": "criminal", "references": ["https://publisher.example/actor"]}]
        return feed, curated, articles, actors

    def mocked_get(self, url, limit=0, etag="", modified=""):
        feed, curated, articles, actors = self.payloads()
        import yaml
        name = next(d[0] for d in oai.DATASETS if d[2] == url)
        defanged = [{**row, "indicator": row["indicator"].replace(".", "[.]")} for row in curated]
        summary = {"sources": [{"id": "research", "name": "Research source", "history": [{"date": "2026-12-18", "activeHosts": 90}, {"date": "2026-12-19", "activeHosts": 101}]}]}
        documents = {"infrastructure": feed, "indicators": oai._json_safe(defanged), "summary": summary}
        if name in documents:
            return json.dumps(documents[name]).encode(), {"ETag": name}
        if name in {"research", "actors"}:
            return yaml.safe_dump(articles if name == "research" else actors).encode(), {}
        raise requests.exceptions.ConnectionError("secret-host.internal refused")

    def test_merge_preserves_aggregated_and_curated_evidence(self):
        record = oai.merge(*self.payloads())[("ip", "198.51.100.1")]
        self.assertEqual(record["aggregated"]["asn"], "AS64500")
        self.assertEqual(record["aggregated"]["frameworks"], ["ARTEX", "PentAGI"])
        self.assertEqual(record["aggregated"]["services"][0]["port"], 443)
        incident = record["curated_incidents"][0]
        self.assertEqual(incident["first_seen"], "2026-12-01")
        self.assertEqual(incident["research"]["threat_actors"][0]["name"], "Example Actor")

    def test_refresh_lookup_history_export_and_last_known_good(self):
        with patch.object(oai, "_fetch", side_effect=self.mocked_get):
            first = oai.refresh(force=True)
            second = oai.refresh(force=True)
        self.assertTrue(first["ok"])
        self.assertEqual(first["added"], 101)
        self.assertEqual(second["added"], 0)
        self.assertEqual(second["updated"], 0)
        self.assertTrue(second["unchanged"])
        self.assertEqual(oai.lookup("198.51.100.1", "ip")["count"], 1)
        self.assertEqual(oai.lookup("AS64500", "asn", 2)["count"], 2)
        self.assertEqual(oai.lookup("198.51.100.0/25", "cidr")["count"], 101)
        self.assertEqual(oai.lookup("Example Campaign", "campaign")["count"], 1)
        self.assertEqual(oai.bulk_lookup(["198.51.100.1", "203.0.113.1"])["matched"], 1)
        self.assertEqual(oai.snapshots()["count"], 1)
        self.assertIn("framework", oai.overview()["statistics"])
        self.assertIn("full_record_json", "".join(oai.export_rows("csv")))
        def removed_get(url, limit=0, etag="", modified=""):
            if url == oai.FEED_URL:
                feed = self.payloads(101)[0]
                feed["indicators"] = feed["indicators"][:-1]
                return json.dumps(feed).encode(), {}
            return self.mocked_get(url, limit)
        with patch.object(oai, "_fetch", side_effect=removed_get):
            removed = oai.refresh(force=True)
        self.assertEqual(removed["removed"], 1)
        history = oai.bulk_lookup(["198.51.100.101"])
        self.assertEqual(history["matched"], 0)
        self.assertEqual(history["historical_matches"][0]["status"], "no-longer-listed")
        with patch.object(oai, "_fetch", side_effect=RuntimeError("upstream unavailable")), \
             patch.object(oai.logger, "exception"):
            failed = oai.refresh(force=True)
        self.assertFalse(failed["ok"])
        self.assertTrue(failed["kept_last_good"])
        self.assertEqual(oai.lookup("198.51.100.1", "ip")["count"], 1)

    def test_one_failed_dataset_does_not_stop_the_others(self):
        with patch.object(oai, "_fetch", side_effect=self.mocked_get):
            result = oai.refresh(force=True)
        self.assertTrue(result["ok"])
        page = oai.aof_overview(0)
        self.assertEqual(page["status"], "Partially synchronized")
        states = {d["id"]: d for d in page["datasets"]}
        self.assertFalse(states["infrastructure"]["error"])
        self.assertTrue(states["artifacts"]["error"])
        self.assertNotIn("secret-host", json.dumps(page))
        # A missing dataset is unavailable, not zero.
        self.assertIsNone(page["metrics"]["artifacts"]["value"])
        self.assertIsNone(page["artifacts"])
        self.assertEqual(page["metrics"]["ips"]["value"], 101)
        self.assertEqual(page["metrics"]["incidents"]["value"], 1)
        self.assertEqual(oai.aof_overview(0, "MY")["total"], 101)

    def test_history_of_a_source_is_kept_apart(self):
        with patch.object(oai, "_fetch", side_effect=self.mocked_get):
            oai.refresh(force=True)
            oai.refresh(force=True)
        trend = {t["id"]: t for t in oai.aof_overview(0)["trend"]}
        self.assertEqual([p["value"] for p in trend["source:research"]["points"]], [90, 101])
        self.assertEqual(len(trend["mantis"]["points"]), 1)
        self.assertEqual(trend["mantis"]["latest"], {"day": "2026-12-19", "value": 101})
        with patch.object(oai, "_fetch", side_effect=self.mocked_get):
            oai.refresh(force=True)
        again = {t["id"]: t["points"] for t in oai.aof_overview(0)["trend"]}
        self.assertEqual(again, {k: t["points"] for k, t in trend.items()})

    def test_trend_source_without_a_snapshot_in_the_period(self):
        with patch.object(oai, "_fetch", side_effect=self.mocked_get):
            oai.refresh(force=True)
        conn = feed_intel.connect()
        conn.execute("UPDATE offensive_ai_history SET day='2020' || substr(day, 5)")
        conn.commit()
        conn.close()
        trend = {t["id"]: t for t in oai.aof_overview(7)["trend"]}
        self.assertEqual((trend["mantis"]["points"], trend["mantis"]["latest"]), ([], {"day": "2020-12-19", "value": 101}))

    def test_not_modified_and_outage_keep_the_saved_copy(self):
        with patch.object(oai, "_fetch", side_effect=self.mocked_get):
            oai.refresh(force=True)
        with patch.object(oai, "_fetch", return_value=(None, {})) as fetch:
            self.assertTrue(oai.refresh(force=True)["unchanged"])
        self.assertIn("infrastructure", [call.args[2] for call in fetch.call_args_list])
        with patch.object(oai, "_fetch", side_effect=requests.exceptions.Timeout("raw detail")):
            failed = oai.refresh(force=True)
        self.assertFalse(failed["ok"])
        self.assertTrue(failed["kept_last_good"])
        page = oai.aof_overview(30)
        self.assertEqual(page["metrics"]["ips"]["value"], 101)
        self.assertNotIn("raw detail", json.dumps(page))

    def test_overview_does_not_wait_for_a_running_import(self):
        with patch.object(oai, "_fetch", side_effect=self.mocked_get):
            oai.refresh(force=True)
        writer = feed_intel.connect()
        try:
            writer.execute("BEGIN IMMEDIATE")
            started = time.time()
            self.assertEqual(oai.aof_overview(30)["metrics"]["ips"]["value"], 101)
            self.assertLess(time.time() - started, 5)
        finally:
            writer.rollback()
            writer.close()

    def test_never_synchronized(self):
        page = oai.aof_overview(30)
        self.assertEqual(page["status"], "Not synchronized")
        self.assertIsNone(page["metrics"]["ips"]["value"])
        self.assertEqual(page["trend"], [])

    def test_ai_normalization_and_versioned_case_evidence(self):
        record = oai.merge(*self.payloads())[("ip", "198.51.100.1")]
        normalized = ai_provider_normalizers.normalize_provider(
            "offensive_ai_intel", {"matches": [record]}, {"type": "ip", "value": "198.51.100.1"})
        relations = {row["relation"] for row in normalized["relationships"]}
        self.assertIn("associated_ai_framework", relations)
        self.assertIn("published_asn", relations)
        self.assertIn("research_linked_campaign", relations)
        self.assertIn("documented_threat_actor_context", relations)

        original_db = ti_cases.DB
        ti_cases.DB = os.path.join(self.temp.name, "cases.db")
        try:
            ti_cases.init()
            ioc = ti_cases.save_ioc({"value": "198.51.100.1", "type": "ip", "tags": [], "references": []}, "analyst")
            ti_cases.save_ioc_enrichment(ioc["id"], oai.SOURCE_NAME, "3", "2026-12-19T17:24:04.478Z", record, "analyst")
            saved = ti_cases.ioc_detail(ioc["id"])["enrichments"]
            self.assertEqual(saved[0]["feed_version"], "3")
            self.assertEqual(saved[0]["record_json"]["aggregated"]["frameworks"], ["ARTEX", "PentAGI"])
        finally:
            ti_cases.DB = original_db


if __name__ == "__main__":
    unittest.main()
