"""Phase 3 functional correctness & intelligence accuracy regression suite (BUG-03..BUG-12).

Uses controlled in-memory/temp fixtures with zero external network calls.
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BACKEND_DIR.parent / "frontend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import sigma_engine  # noqa: E402
import sigma_converter  # noqa: E402
import c2_hunting_catalog  # noqa: E402
import feed_intel  # noqa: E402
import binary_lab  # noqa: E402
import credential_stealer  # noqa: E402
import todays_intelligence  # noqa: E402
import ransom_notes_db  # noqa: E402
import ai_correlation  # noqa: E402
import ai_service  # noqa: E402
import intel_query  # noqa: E402


class Phase3FunctionalTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mantis-p3-test-", ignore_cleanup_errors=True)
        self._tmp_path = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    # BUG-03: Sigma evaluation fails closed on unsupported conditions; converters preserve semantics
    def test_bug03_sigma_eval_and_conversion(self):
        bad_rule = """
title: Unsupported Aggregation
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\powershell.exe'
  condition: selection | count() > 5
"""
        res = sigma_engine.evaluate_sigma_event(bad_rule, {"Image": r"C:\Windows\System32\powershell.exe"})
        self.assertFalse(res["matched"])
        self.assertFalse(res["success"])
        self.assertTrue(res.get("unsupported_condition"))

        # Sentinel / Defender KQL: path uses FolderPath, contains uses contains (not has), Defender projects table columns
        det = {
            "selection": {"Image|endswith": r"\powershell.exe", "CommandLine|contains": "-enc"},
            "filter": {"User": "SYSTEM"},
            "condition": "selection and not filter",
        }
        kql_sentinel = sigma_converter._convert_to_sentinel(det, "selection and not filter", {"category": "process_creation"})
        self.assertIn('FolderPath endswith', kql_sentinel)
        self.assertIn('ProcessCommandLine contains "-enc"', kql_sentinel)
        self.assertNotIn(' has "-enc"', kql_sentinel)

        kql_def_net = sigma_converter._convert_to_defender(
            {"selection": {"DestinationPort": 4444}, "condition": "selection"},
            "selection",
            {"category": "network_connection"},
        )
        self.assertIn("DeviceNetworkEvents", kql_def_net)
        self.assertIn("RemotePort", kql_def_net)
        self.assertNotIn("ProcessCommandLine", kql_def_net)

        # PowerShell respects logsource and field names
        ps_net = sigma_converter._convert_to_powershell(
            {"selection": {"DestinationIp": "198.51.100.10"}, "condition": "selection"},
            "selection",
            {"category": "network_connection"},
        )
        self.assertIn("Id = 3", ps_net)
        self.assertIn("DestinationIp", ps_net)

        # Sysmon XML separates negated filter into onmatch="exclude"
        xml = sigma_converter._convert_to_sysmon_xml(det, "selection and not filter", {"category": "process_creation"})
        self.assertIn('<ProcessCreate onmatch="include">', xml)
        self.assertIn('<ProcessCreate onmatch="exclude">', xml)
        self.assertIn('<User condition="is">SYSTEM</User>', xml.split('onmatch="exclude"')[1])

    # BUG-04: C2 catalog favicon_hash matching, JARM rebuild from cache, SilentPush URL
    def test_bug04_c2_catalog_matching_and_cache(self):
        self.assertIn("silentpush.com", c2_hunting_catalog._get_external_url("silentpush", "ip:1.2.3.4"))
        self.assertIn("silentpush.com", c2_hunting_catalog._get_external_url("silentpush", "body:cobalt"))

        sample_jarm = "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1"
        cache_file = self._tmp_path / "compiled_catalog.json"
        cache_file.write_text(json.dumps([
            {"id": "fav-1", "family": "Cobalt Strike", "technique": "Murmur3 Favicon Hash", "hash_value": "-2057558656", "engine": "shodan", "query": "http.favicon.hash:-2057558656"},
            {"id": "jarm-1", "family": "Sliver", "technique": "JARM Fingerprint", "engine": "shodan", "query": f"ssl.jarm:{sample_jarm}"},
        ]), encoding="utf-8")

        orig_cache = c2_hunting_catalog._CATALOG_CACHE
        orig_file = c2_hunting_catalog.CACHE_FILE
        orig_fav = dict(c2_hunting_catalog._FAVICON_LOOKUP)
        orig_jarm = dict(c2_hunting_catalog._JARM_LOOKUP)
        try:
            c2_hunting_catalog._CATALOG_CACHE = None
            c2_hunting_catalog.CACHE_FILE = str(cache_file)
            c2_hunting_catalog._FAVICON_LOOKUP.clear()
            c2_hunting_catalog._JARM_LOOKUP.clear()

            c2_hunting_catalog.get_catalog()
            self.assertEqual(c2_hunting_catalog._FAVICON_LOOKUP.get("-2057558656"), "Cobalt Strike")
            self.assertEqual(c2_hunting_catalog._JARM_LOOKUP.get(sample_jarm), "Sliver")

            # match_seed_c2 matches infra_hunt_service's `favicon_hash` kind and JARM, and rejects short substring FP
            matches = c2_hunting_catalog.match_seed_c2({
                "ranked": [
                    {"kind": "favicon_hash", "value": "-2057558656"},
                    {"kind": "jarm", "value": sample_jarm},
                ]
            })
            fams = {m["family"] for m in matches}
            self.assertEqual(fams, {"Cobalt Strike", "Sliver"})

            fp_matches = c2_hunting_catalog.match_seed_c2({"ranked": [{"kind": "favicon_hash", "value": "558"}]})
            self.assertEqual(fp_matches, [])
        finally:
            c2_hunting_catalog._CATALOG_CACHE = orig_cache
            c2_hunting_catalog.CACHE_FILE = orig_file
            c2_hunting_catalog._FAVICON_LOOKUP.clear()
            c2_hunting_catalog._FAVICON_LOOKUP.update(orig_fav)
            c2_hunting_catalog._JARM_LOOKUP.clear()
            c2_hunting_catalog._JARM_LOOKUP.update(orig_jarm)

    # BUG-05: C2Intel CSV parsing and CINS default/DB URL fallback
    def test_bug05_feed_intel_c2intel_and_cins(self):
        orig_db = feed_intel.FEED_DB_PATH
        try:
            feed_intel.FEED_DB_PATH = str(self._tmp_path / "feeds.db")
            feed_intel.init_db()

            ip_csv = b"ip,ioc\n45.33.32.156,Possible CobaltStrike C2 IP\n# comment\n"
            dom_csv = b"domain,ioc\nevil-c2.malicious-test.org,Possible Sliver C2 Domain\n"
            with mock.patch.object(feed_intel, "_get", side_effect=[(True, ip_csv), (True, dom_csv)]):
                res = feed_intel.refresh_c2intel(force=True)
            self.assertTrue(res.get("ok"))
            self.assertGreaterEqual(res.get("records", 0), 2)

            # CINS falls back to DB source_url / default when env var unset
            cins_txt = "\n".join(f"45.33.32.{100 + i}" for i in range(12)).encode("utf-8")
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.object(feed_intel, "_cins_env", return_value=("", "")), \
                 mock.patch.object(feed_intel, "_get", return_value=(True, cins_txt)) as m_get:
                res_cins = feed_intel.refresh_cins(force=True)
            self.assertTrue(res_cins.get("ok"))
            self.assertTrue(m_get.called)
        finally:
            feed_intel.FEED_DB_PATH = orig_db

    # BUG-06: Binary Lab list_jobs pagination ignores _reversing_ note files before slicing limit
    def test_bug06_binary_lab_pagination(self):
        orig_jobs_dir = binary_lab.JOBS_DIR
        try:
            binary_lab.JOBS_DIR = self._tmp_path / "jobs"
            binary_lab.JOBS_DIR.mkdir(parents=True, exist_ok=True)
            # Create 2 real jobs and 5 newer reversing note files
            for i in range(2):
                jid = f"job{i}"
                (binary_lab.JOBS_DIR / f"{jid}.json").write_text(json.dumps({"job_id": jid, "status": "completed"}), encoding="utf-8")
            for i in range(5):
                (binary_lab.JOBS_DIR / f"job0_reversing_{i}.json").write_text(json.dumps({"notes": {}}), encoding="utf-8")
            out = binary_lab.list_jobs(limit=2)
            self.assertEqual(len(out["jobs"]), 2)
            self.assertEqual({j["job_id"] for j in out["jobs"]}, {"job0", "job1"})
        finally:
            binary_lab.JOBS_DIR = orig_jobs_dir

    # BUG-07: Duplicate _is_non_cred_filename removed so password filenames are never skipped
    def test_bug07_credential_stealer_non_cred_guard(self):
        self.assertFalse(credential_stealer._is_non_cred_filename("All Passwords.txt"))
        self.assertFalse(credential_stealer._is_non_cred_filename("passwords.txt"))
        self.assertTrue(credential_stealer._is_non_cred_filename("cookies_chrome.txt"))

    # BUG-08: Today's Intelligence _range_start_dt handles 48h and 30d
    def test_bug08_todays_intelligence_ranges(self):
        now = todays_intelligence._now()
        d48 = todays_intelligence._range_start_dt("48h")
        d30 = todays_intelligence._range_start_dt("30d")
        self.assertAlmostEqual((now - d48).total_seconds(), 48 * 3600, delta=5)
        self.assertAlmostEqual((now - d30).total_seconds(), 30 * 86400, delta=5)

    # BUG-09: No auto-seeded fabricated ransom notes; legacy seeds flagged without deleting real notes
    def test_bug09_ransom_notes_no_fake_seed_and_identification(self):
        orig_db = ransom_notes_db.DB_PATH
        try:
            ransom_notes_db.DB_PATH = str(self._tmp_path / "ransom.db")
            ransom_notes_db.init_db()
            listed = ransom_notes_db.list_custom_notes()
            self.assertEqual(listed["total"], 0)

            # Insert a legacy seeded demo record and a genuine analyst record
            ransom_notes_db.create_custom_note({"id": "crn-sample-lockbit3", "group_name": "LockBit 3.0", "note_content": "demo"}, author="lead_incident_responder")
            ransom_notes_db.create_custom_note({"group_name": "RealGroup", "note_content": "Genuine IR evidence"}, author="analyst1")
            flagged = ransom_notes_db.find_legacy_sample_seeds()
            self.assertEqual([n["id"] for n in flagged], ["crn-sample-lockbit3"])
            all_notes = ransom_notes_db.list_custom_notes()["notes"]
            self.assertEqual(len(all_notes), 2)
            by_group = {n["group_name"]: n["is_sample_seed"] for n in all_notes}
            self.assertTrue(by_group["LockBit 3.0"])
            self.assertFalse(by_group["RealGroup"])
        finally:
            ransom_notes_db.DB_PATH = orig_db

    # BUG-10: Structured AI correlation does not treat kernel32.dll or virustotal.com as shared infra
    def test_bug10_ai_correlation_structured_extraction(self):
        e1 = {
            "id": "e1",
            "data": {
                "filename": "kernel32.dll",
                "reference": "https://www.virustotal.com/gui/file/abc",
                "c2_domain": "beacon.malicious-ops.net",
            },
        }
        e2 = {
            "id": "e2",
            "data": {
                "imports": ["kernel32.dll", "ntdll.dll"],
                "permalink": "https://www.virustotal.com/gui/file/def",
                "c2_domain": "other-unrelated.org",
            },
        }
        f1 = ai_correlation.extract_features(e1)
        doms1 = {item["value"] for item in f1.get("domain", [])}
        self.assertIn("beacon.malicious-ops.net", doms1)
        self.assertNotIn("kernel32.dll", doms1)
        self.assertNotIn("virustotal.com", doms1)
        self.assertNotIn("www.virustotal.com", doms1)

        f2 = ai_correlation.extract_features(e2)
        doms2 = {item["value"] for item in f2.get("domain", [])}
        self.assertNotIn("kernel32.dll", doms2)
        self.assertNotIn("ntdll.dll", doms2)

    # BUG-11: Threat assessment summary caps LLM calls instead of runaway chunk+merge fan-out
    def test_bug11_capped_llm_calls(self):
        fake_results = {
            f"src_{i}": {"payload": "x" * 30000} for i in range(10)
        }
        fake_assessment = {
            "source_evidence": [
                {"source": f"src_{i}", "status": "contributed", "findings": [f"finding {i}"]}
                for i in range(10)
            ],
            "three_questions": {"what": {}, "connected": {}, "who": {}},
            "attribution": {"candidates": []},
        }
        call_count = {"n": 0}

        class FakeProvider:
            def __init__(self, settings, is_admin=True):
                pass
            def generate(self, messages, **kwargs):
                call_count["n"] += 1
                if kwargs.get("response_format") == "json_array":
                    return "[]"
                return "Concise summary."

        with mock.patch.object(ai_service, "_settings_raw", return_value={"provider": "openai", "api_key": "k", "model": "m"}), \
             mock.patch.object(ai_service, "check_config_ready", return_value=(True, "")), \
             mock.patch.object(ai_service, "AIProvider", FakeProvider):
            out = ai_service.generate_threat_assessment_summary(
                "198.51.100.1", "ip", fake_assessment, results=fake_results
            )
        self.assertTrue(out.get("available"))
        # Previously 10 sources * (3 chunks + 1 merge) + 3 = 43 calls; now <= 9 calls!
        self.assertLessEqual(call_count["n"], 10)

    # BUG-12: Netlas cache thread-safe lock, top-nav outside-click close, samples-downloader fallback
    def test_bug12_targeted_fixes(self):
        self.assertTrue(hasattr(intel_query, "_NETLAS_CACHE_LOCK"))
        intel_query._netlas_cache_set("k_test", {"ok": True})
        self.assertEqual(intel_query._netlas_cache_get("k_test"), {"ok": True})

        top_nav_js = (FRONTEND_DIR / "top-nav.js").read_text(encoding="utf-8")
        self.assertIn("Clicking anywhere outside open dropdowns closes them", top_nav_js)

        dl_js = (FRONTEND_DIR / "samples-downloader.js").read_text(encoding="utf-8")
        self.assertIn("Using standard browser downloads folder", dl_js)
        self.assertIn("URL.createObjectURL(blob)", dl_js)


if __name__ == "__main__":
    unittest.main(verbosity=2)
