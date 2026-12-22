"""Phase 4 dead-code cleanup & performance optimization regression suite."""
import concurrent.futures
import inspect
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent
FRONTEND_DIR = ROOT_DIR / "frontend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ai_case_service  # noqa: E402
import intel_query  # noqa: E402
import ransom_notes_db  # noqa: E402
import tg_mtproto  # noqa: E402
import x_monitor  # noqa: E402
from sample_similarity import service as sim_service  # noqa: E402


class Phase4CleanupAndPerfTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mantis-p4-test-", ignore_cleanup_errors=True)
        self._tmp_path = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_dead01_files_and_orphan_handlers_removed(self):
        for rel in (
            "backend/similarity_service.py",
            "backend/similarity_ida_extract.py",
            "backend/similarity_headless_ida_runner.py",
            "backend/tg_auth.py",
            "frontend/misp_cb_renderers.js",
            "frontend/vt-monitoring.js",
            "frontend/vt-monitoring.css",
            "docs/infra_hunting.md",
        ):
            self.assertFalse((ROOT_DIR / rel).exists(), f"Dead file still exists: {rel}")
        # Vendored package entry point preserved
        self.assertTrue((ROOT_DIR / "backend/omni_idb/app.py").exists())
        # Orphaned handlers removed
        html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('id="mantis-ai-pane"', html)
        self.assertNotIn('world-map-data.js', html)
        app_js = (FRONTEND_DIR / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("currentTab === 'vt-monitoring'", app_js)
        self.assertNotIn("currentTab === 'mantis-ai'", app_js)

    def test_dead02_ai_case_service_dead_code_removed(self):
        self.assertFalse(hasattr(ai_case_service, "_build_source_breakdown_html"))
        src = inspect.getsource(ai_case_service.run_case_aead)
        self.assertNotIn("acquire_{case_id}.json", src)

    def test_dead03_intel_query_dead_functions_removed(self):
        for name in (
            "query_malshare_hashlookup", "query_malshare_gettypes", "query_validin",
            "query_fofa_hash", "query_pulsedive_hash", "query_driftnet_hash",
            "query_censys_host", "query_ransomlook_ip", "query_sans_threatcategory",
            "query_sans_cloudips", "_ha_first_str", "_ha_as_list", "_rep_has_source",
        ):
            self.assertFalse(hasattr(intel_query, name), f"Dead function still present: {name}")

    def test_perf01_world_map_lazy_load(self):
        map_js = (FRONTEND_DIR / "mapchart-draw.js").read_text(encoding="utf-8")
        self.assertIn("ensureWorldMapData", map_js)
        self.assertIn("world-map-data.js?v=1", map_js)

    def test_perf01_tg_mtproto_offloads_blocking_io(self):
        src = inspect.getsource(tg_mtproto.sync_channel_history)
        self.assertIn("asyncio.to_thread", src)
        self.assertIn("asyncio.to_thread(process_and_cleanup_archive", src)

    def test_perf01_x_monitor_single_init_fts5_and_batch_entities(self):
        orig_db = x_monitor.DB_PATH
        try:
            db_file = str(self._tmp_path / "x_mon.db")
            x_monitor.DB_PATH = db_file
            x_monitor._INITIALIZED_DB_PATHS.discard(os.path.abspath(db_file))

            # First init creates DB; subsequent 50 calls should be near-instant (<10ms total)
            x_monitor.init_db(db_file)
            t0 = time.perf_counter()
            for _ in range(50):
                x_monitor.init_db(db_file)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 50.0, f"Repeated init_db too slow: {elapsed_ms:.1f}ms")

            # Seed posts + FTS5 + entities and verify FTS5 search & batch entity fetch
            conn = x_monitor.connect(db_file)
            now_z = x_monitor.now_iso()
            for i in range(25):
                pid = f"p{i}"
                text = f"CobaltStrike beacon alert #{i} on evil{i}.net" if i % 5 == 0 else f"Routine security update #{i}"
                conn.execute(
                    "INSERT INTO x_posts (id, source, source_post_id, account_id, author_username, published_at, collected_at, text, raw_metadata) "
                    "VALUES (?, 'x', ?, 'a1', 'analyst_x', ?, ?, ?, '{}')",
                    (pid, pid, now_z, now_z, text),
                )
                conn.execute(
                    "INSERT INTO x_posts_fts (post_id, author_username, author_display_name, text, urls, hashtags) "
                    "VALUES (?, 'analyst_x', 'analyst_x', ?, '', '')",
                    (pid, text),
                )
                conn.execute(
                    "INSERT INTO x_post_entities (post_id, kind, observed_value) VALUES (?, 'domain', ?)",
                    (pid, f"evil{i}.net"),
                )
            conn.commit()
            conn.close()

            res = x_monitor.dashboard({"q": "CobaltStrike", "range": "7d"})
            self.assertEqual(res["pagination"]["total"], 5)
            self.assertEqual(len(res["posts"]), 5)
            for p in res["posts"]:
                self.assertIn("domain", p["entities"])
        finally:
            x_monitor.DB_PATH = orig_db

    def test_perf01_sample_similarity_single_init(self):
        orig_db = sim_service.DB_PATH
        try:
            db_file = str(self._tmp_path / "sim.db")
            sim_service.DB_PATH = db_file
            sim_service._INITIALIZED_PATHS.discard(os.path.abspath(db_file))
            sim_service.init_db(db_file)
            t0 = time.perf_counter()
            for _ in range(50):
                sim_service.init_db(db_file)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 50.0, f"Repeated sample_similarity.init_db too slow: {elapsed_ms:.1f}ms")
        finally:
            sim_service.DB_PATH = orig_db

    def test_intel_query_caches_thread_safe_and_bounded(self):
        orig = dict(intel_query._SHODAN_CACHE)
        try:
            intel_query._SHODAN_CACHE.clear()
            def worker(idx: int):
                for j in range(40):
                    k = f"k_{idx}_{j}"
                    intel_query._shodan_cache_set(k, {"idx": idx, "j": j}, 60)
                    intel_query._shodan_cache_get(k)
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                list(pool.map(worker, range(16)))
            self.assertLessEqual(len(intel_query._SHODAN_CACHE), intel_query._PROVIDER_CACHE_MAX_ENTRIES)
        finally:
            intel_query._SHODAN_CACHE.clear()
            intel_query._SHODAN_CACHE.update(orig)

    def test_ransom_notes_monitor_excludes_legacy_sample_seeds_by_default(self):
        orig_db = ransom_notes_db.DB_PATH
        try:
            ransom_notes_db.DB_PATH = str(self._tmp_path / "rn.db")
            ransom_notes_db.init_db()
            ransom_notes_db.create_custom_note({"id": "crn-sample-lockbit3", "group_name": "LockBit 3.0", "note_content": "demo"}, author="lead_incident_responder")
            ransom_notes_db.create_custom_note({"group_name": "GenuineGroup", "note_content": "Real note"}, author="analyst1")

            monitor_notes = ransom_notes_db.get_all_custom_notes_for_monitor()
            self.assertEqual([n["group"] for n in monitor_notes], ["GenuineGroup"])

            all_monitor_notes = ransom_notes_db.get_all_custom_notes_for_monitor(include_sample_seeds=True)
            self.assertEqual(len(all_monitor_notes), 2)
        finally:
            ransom_notes_db.DB_PATH = orig_db


if __name__ == "__main__":
    unittest.main(verbosity=2)
