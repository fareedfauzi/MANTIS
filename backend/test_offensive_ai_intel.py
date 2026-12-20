import json
import os
import sys
import tempfile
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import feed_intel
import offensive_ai_intel as oai
import ai_provider_normalizers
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

    def mocked_get(self, url, limit=0):
        feed, curated, articles, actors = self.payloads()
        if url == oai.FEED_URL:
            return json.dumps(feed).encode()
        import yaml
        values = {oai.CURATED_URL: curated, oai.ARTICLES_URL: articles, oai.ACTORS_URL: actors}
        return yaml.safe_dump(values[url]).encode()

    def test_merge_preserves_aggregated_and_curated_evidence(self):
        record = oai.merge(*self.payloads())[("ip", "198.51.100.1")]
        self.assertEqual(record["aggregated"]["asn"], "AS64500")
        self.assertEqual(record["aggregated"]["frameworks"], ["ARTEX", "PentAGI"])
        self.assertEqual(record["aggregated"]["services"][0]["port"], 443)
        incident = record["curated_incidents"][0]
        self.assertEqual(incident["first_seen"], "2026-12-01")
        self.assertEqual(incident["research"]["threat_actors"][0]["name"], "Example Actor")

    def test_refresh_lookup_history_export_and_last_known_good(self):
        with patch.object(oai, "_get", side_effect=self.mocked_get):
            first = oai.refresh(force=True)
            second = oai.refresh(force=True)
        self.assertTrue(first["ok"])
        self.assertEqual(first["added"], 101)
        self.assertEqual(second["added"], 0)
        self.assertEqual(second["updated"], 0)
        self.assertEqual(oai.lookup("198.51.100.1", "ip")["count"], 1)
        self.assertEqual(oai.lookup("AS64500", "asn", 2)["count"], 2)
        self.assertEqual(oai.lookup("198.51.100.0/25", "cidr")["count"], 101)
        self.assertEqual(oai.lookup("Example Campaign", "campaign")["count"], 1)
        self.assertEqual(oai.bulk_lookup(["198.51.100.1", "203.0.113.1"])["matched"], 1)
        self.assertEqual(oai.snapshots()["count"], 2)
        self.assertIn("framework", oai.overview()["statistics"])
        self.assertIn("full_record_json", "".join(oai.export_rows("csv")))
        def removed_get(url, limit=0):
            if url == oai.FEED_URL:
                feed = self.payloads(101)[0]
                feed["indicators"] = feed["indicators"][:-1]
                return json.dumps(feed).encode()
            return self.mocked_get(url, limit)
        with patch.object(oai, "_get", side_effect=removed_get):
            removed = oai.refresh(force=True)
        self.assertEqual(removed["removed"], 1)
        history = oai.bulk_lookup(["198.51.100.101"])
        self.assertEqual(history["matched"], 0)
        self.assertEqual(history["historical_matches"][0]["status"], "no-longer-listed")
        with patch.object(oai, "_get", side_effect=RuntimeError("upstream unavailable")), \
             patch.object(oai.logger, "exception"):
            failed = oai.refresh(force=True)
        self.assertFalse(failed["ok"])
        self.assertTrue(failed["kept_last_good"])
        self.assertEqual(oai.lookup("198.51.100.1", "ip")["count"], 1)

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
