import os
import sys

# Ensure both repo root and backend directory are on sys.path
_BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_BACKEND_DIR)
for _p in (_REPO_ROOT, _BACKEND_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Several modules migrate their database when imported, so the backup comes first.
import data_safety
data_safety.main_guard()

# Before the other modules, so that their messages during the import reach the log as well.
import console_logging
console_logging.configure()

import json
import socket
import urllib.parse
from datetime import date
import analysis_engines
import binary_lab as binary_lab_mod
import binary_reversing as binary_reversing_mod
import tool_installer
from fastapi import Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
import requests
import http_defaults
from version import __version__

# Every outbound provider call gets a socket timeout unless the caller sets one.
http_defaults.install()
from typing import Any, Dict, List, Literal, Optional, Tuple
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from misp_updater import download_misp_clusters
import yara_updater
from yara_updater import (
    download_yara_forge,
    download_elastic_yara,
    download_yaraify,
    download_malpedia_yara,
)
import startup_progress
from rss_manager import update_feeds
import cti_collect as cti_collect_mod
import cti_catalog as cti_catalog_mod
import cti_db as cti_db_mod
import cti_images as cti_images_mod
import cti_query as cti_query_mod
import ai_service as ai_mod
import ai_case_service as ai_case_mod
from agent_tools.router import router as agent_tools_router
from sample_similarity.routes import router as similarity_router
import tg_intel as tg_mod
import ransomware_monitor as ransomware_monitor_mod
import ransomware_intel as ransomware_intel_mod
import ktip_actor_snapshots as ktip_actor_snapshots_mod
import intel_reports as intel_reports_mod
import ransom_notes_db as ransom_notes_db_mod
import daily_briefing
import sample_repositories
import todays_intelligence as todays_intel_mod
import x_monitor as x_monitor_mod
import breach_watcher
import credential_stealer as cred_stealer_mod
import tweetfeed_service as tweetfeed_mod
import infra_hunt_service as infra_hunt_mod
import vt_hunting_service as vt_hunting_mod
import deployment_config
import auth_service
import login_throttle
import malware_db as mwdb_mod
from yara_repos import (
    discover_repos as yara_discover_repos,
    discover_explorer_repos as yara_discover_explorer_repos,
    ensure_all_built as yara_ensure_all_built,
    engine_status as yara_engine_status,
    search_rules as yara_search_rules,
    get_rule_source as yara_get_rule_source,
    save_rule_in_repo as yara_save_rule_in_repo,
    delete_rule as yara_delete_rule,
    export_valid_rules as yara_export_valid_rules,
    delete_invalid_rules as yara_delete_invalid_rules,
    corpus_roots as yara_corpus_roots,
)
from yara_service import (
    scan_limits as yara_scan_limits,
    scan_upload as yara_scan_upload,
    workbench_validate as yara_workbench_validate,
    workbench_save as yara_workbench_save,
    writable_repos as yara_writable_repos,
    corpus_test as yara_corpus_test,
    test_upload_sources as yara_test_upload_sources,
    test_path_sources as yara_test_path_sources,
    MAX_UPLOAD_BYTES as YARA_MAX_UPLOAD_BYTES,
    MAX_TEST_BYTES as YARA_MAX_TEST_BYTES,
    MAX_TEST_FILES as YARA_MAX_TEST_FILES,
)
import knowledge_base as knowledge_base_mod
from misp_galaxy import (
    MISP_GALAXY_CATEGORIES,
    GALAXY_GROUP_SCOPES,
    categories_for_scope,
    refresh_galaxy,
    search_scope,
)
import sigma_repos
import sigma_engine
import sigma_converter
import sigma_updater
import data_updater
import asyncio
import logging
import threading
import traceback
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from pydantic import BaseModel, Field
import os
import re
import secrets
import shutil
import time
from uuid import UUID
import tempfile
import hashlib
import subprocess
import intel_query
from intel_query import do_domain_intel, do_ip_intel, do_hash_intel, do_keyword_intel, do_url_intel, do_infra_intel, is_ip, is_hash, is_domain, is_url, normalize_domain, normalize_ip, normalize_url, query_vt_relation,  query_threatfox_ioc, query_otx_pulse_indicators, query_triage_overview, query_triage_summary, query_triage_static, query_triage_behavioral, query_triage, query_triage_report, normalize_triage_static, normalize_triage_behavioral, get_source_metadata,     query_ransomlook_group_or_search, query_ransomlook_actor_or_search, query_ransomlook_posts, query_ransomlook_export, query_ha_report, query_ransomware_live_group_victims, query_ransomware_live_recent_victims, query_ransomware_live_country, query_ransomware_live_sector, query_ransomware_live_cyberattacks, query_ransomware_live_yara, query_ransomware_live_victim_detail, query_ransomware_live_iocs, query_ransomware_live_ransom_notes, query_ransomware_live_negotiations,     query_ransomware_live_stats, query_ransomware_live_sectors, query_ransomware_live_validate, query_abuseipdb, query_abuseipdb_reports, query_urlscan_result, query_urlscan_hash, query_urlscan_keyword, query_urlscan_infra, query_urlscan, query_malshare_limit, query_malshare_feed, _malshare_problem, query_dnsdumpster, query_dnsdumpster_map, query_orkl, query_orkl_library_entry, query_orkl_report_sha1, query_orkl_threat_actors, query_orkl_threat_actor, query_orkl_sources, query_orkl_source, query_orkl_news, query_validin_lazy, query_validin_fingerprint, query_validin_threat, query_validin_infra
import pocindex_mod
from intel_query import (
    query_github_search, query_github_repo,
    query_github_commits, query_github_commit_detail, query_github_readme,
    query_github_issues, query_github_issue_comments, query_github_user,
    query_github_user_repos, query_github_org, query_github_specific_repos, check_github_repos, query_malware_news_topic,
    query_archive_historical_urls,
    query_shodan_host_history, query_shodan_search, query_shodan_domain,
    query_censys_host_timeline, query_censys_search, query_censys_aggregate,
    query_censys_certificate, query_censys_webproperty,
    query_silent_push_padns, query_silent_push_domain_search, query_silent_push_scan_data,
    query_driftnet_search,
    query_pulsedive_indicator_properties, query_pulsedive_indicator_links,
    query_pulsedive_explore, query_pulsedive_threat, query_pulsedive_threat_links,
    query_pulsedive_feed, query_pulsedive_feed_links,
)

logger = logging.getLogger("mantis.startup")


def _mantis_env(*names: str, default: str = "") -> str:
    """Return the first set env var. MANTIS_* names take precedence; legacy
    IOCINTEL_* names are still honoured for backward compatibility."""
    for name in names:
        value = os.environ.get(name, "")
        if value is not None and str(value).strip() != "":
            return str(value)
    return default


def _timed_task(name: str, func, *args, **kwargs):
    """Run one startup task with start/finish/duration logging."""
    started = time.monotonic()
    logger.info("startup task started: %s", name)
    _startup_status[name] = {"state": "running", "started_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    try:
        result = func(*args, **kwargs)
        elapsed = time.monotonic() - started
        logger.info("startup task finished: %s in %.2fs", name, elapsed)
        _startup_status[name] = {
            "state": "done",
            "duration_s": round(elapsed, 2),
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        prog_key = "pocindex" if name == "pocindex-init" else name
        t_info = startup_progress.get_task(prog_key)
        # The PoC index downloads in a thread of its own after this task has ended, and reports its end itself.
        if prog_key != "pocindex" and t_info and t_info.get("state") in ("waiting", "running"):
            startup_progress.finish(prog_key, "Ready")
        return result
    except Exception as exc:
        elapsed = time.monotonic() - started
        logger.exception("startup task FAILED: %s after %.2fs", name, elapsed)
        _startup_status[name] = {
            "state": "error",
            "duration_s": round(elapsed, 2),
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        prog_key = "pocindex" if name == "pocindex-init" else name
        t_info = startup_progress.get_task(prog_key)
        if t_info and t_info.get("state") in ("waiting", "running"):
            startup_progress.fail(prog_key, str(exc) or exc.__class__.__name__)
        return None


_startup_status: dict = {}
_startup_executor: ThreadPoolExecutor | None = None


def refresh_rss_feeds_periodically():
    try:
        interval = max(900, int(_mantis_env("MANTIS_RSS_REFRESH_SECONDS", "IOCINTEL_RSS_REFRESH_SECONDS", default="21600")))
    except ValueError:
        interval = 21600
    while True:
        try:
            _timed_task("rss-refresh", update_feeds)
        except Exception as e:
            logger.exception("RSS feed update failed: %s", e)
        time.sleep(interval)


def refresh_rep_feeds_periodically():
    """Batch 4 reputation feeds: refresh stale feeds, then hourly check.

    ET Open / Spamhaus / CINS / blocklist.de / Tor / StevenBlack refresh
    on their own intervals; refresh_due() skips fresh ones cheaply.
    """
    import feed_intel as _fi
    try:
        _timed_task("rep-feeds-refresh", _fi.refresh_due)
    except Exception as e:
        logger.exception("Reputation feed refresh failed: %s", e)
    while True:
        time.sleep(3600)
        try:
            _timed_task("rep-feeds-refresh", _fi.refresh_due)
        except Exception as e:
            logger.exception("Reputation feed refresh failed: %s", e)


def refresh_cti_periodically():
    """CTI article collection loop. Registry first (idempotent), then poll
    enabled feeds on schedule. Failures never stop the loop or the app."""
    try:
        interval = max(900, int(_mantis_env("MANTIS_CTI_SYNC_INTERVAL_S",
                                            "IOCINTEL_CTI_SYNC_INTERVAL_S",
                                            default=str(3 * 3600))))
    except ValueError:
        interval = 3 * 3600
    try:
        _timed_task("cti-registry", cti_collect_mod.ensure_registry)
    except Exception as e:
        logger.exception("CTI registry build failed: %s", e)
    while True:
        try:
            _timed_task("cti-sync", cti_collect_mod.sync_feeds)
            
            try:
                import cti_db
                import tg_intel
                # Stored articles and messages are kept unless the operator chooses a limit.
                keep_days = int(os.environ.get("MANTIS_RETENTION_DAYS") or 0)
                if keep_days > 0:
                    _timed_task("cti-prune", lambda: cti_db.prune_old_articles(keep_days))
                    _timed_task("tg-prune", lambda: tg_intel.prune_old_messages(keep_days))
            except Exception as e:
                logger.warning("Database pruning failed: %s", e)
                
        except Exception as e:
            logger.exception("CTI article sync failed: %s", e)
        time.sleep(interval)

# Paths that must answer without a session even in server mode: signing in and out, the deployment mode that the login page reads
# and the startup progress that the loader polls. Every other account operation needs a session like the rest of the API.
_SERVER_MODE_PUBLIC_PATHS = {
    "/api/health",
    "/api/auth/login",
    "/api/auth/logout",
    "/api/config/deployment",
    "/api/meta/startup-progress",
    "/api/meta/startup-status",
}
# Token-authenticated agent endpoints: every /api/agent/* route enforces its own Depends(require_agent) bearer/header token check.
_SERVER_MODE_PUBLIC_PREFIXES = ("/api/agent/",)


def _bearer_token(request: Request) -> str:
    header = request.headers.get("authorization") or ""
    return header[7:].strip() if header.lower().startswith("bearer ") else ""


def _reject_cross_origin(request: Request) -> None:
    """A browser names the page that sent a request. Changes that another website sends with the session cookie are refused.
    Clients that name no page, such as scripts, are not browsers and pass. A bearer token is never sent by a browser on its own."""
    if request.method.upper() not in ("POST", "PUT", "PATCH", "DELETE") or _bearer_token(request):
        return
    source = (request.headers.get("origin") or request.headers.get("referer") or "").strip()
    host = (request.headers.get("host") or "").strip().lower()
    if source and host and urllib.parse.urlsplit(source).netloc.lower() != host:
        raise HTTPException(status_code=403, detail="Cross-origin state-changing request rejected.")


def _protect_workstation(request: Request) -> None:
    """A workstation has no sign-in, so any website open in the same browser could change its data, or read it by pointing its own name at 127.0.0.1.
    Requests of other websites are refused, and so are unknown names for this computer. MANTIS_ALLOWED_ORIGINS adds an address, for example of a reverse proxy."""
    allowed = _cors_origins()
    if "*" in allowed:
        return
    names = {urllib.parse.urlsplit(o).hostname for o in allowed} | {"localhost", socket.gethostname().lower()}
    try:
        name = urllib.parse.urlsplit("//" + (request.headers.get("host") or "localhost")).hostname or ""
    except ValueError:
        name = ""
    if request.client and request.client.host in ("127.0.0.1", "::1", "::ffff:127.0.0.1") and name not in names and not name.endswith(".localhost"):
        try:
            ipaddress.ip_address(name)
        except ValueError:
            raise HTTPException(status_code=403, detail="Unknown host name. Open MANTIS with http://127.0.0.1, or add this address to MANTIS_ALLOWED_ORIGINS.")
    if (request.headers.get("origin") or "").rstrip("/") in allowed:
        return
    if request.headers.get("sec-fetch-site") == "cross-site" and request.headers.get("sec-fetch-mode") != "navigate":
        raise HTTPException(status_code=403, detail="Request of another website rejected.")
    _reject_cross_origin(request)


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(None),
    mantis_session: Optional[str] = Cookie(None),
) -> Dict[str, Any]:
    """Resolve active user. Checks session token; in workstation mode defaults to local analyst."""
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    elif mantis_session:
        token = mantis_session.strip()

    if token:
        user = auth_service.verify_session_token(token)
        if user:
            user["mode"] = "server" if deployment_config.is_server_mode() else "workstation"
            return user

    if not deployment_config.is_server_mode():
        return {
            "id": "workstation_user",
            "username": "local_analyst",
            "role": "admin",
            "mode": "workstation",
        }

    raise HTTPException(status_code=401, detail="Authentication required in Team Server mode.")


def require_admin_user(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required.")
    return current_user


def _enforce_server_mode_auth(request: Request) -> None:
    """Require a session for every API call when running as a team server.

    `get_current_user` already returns 401 in server mode, but it was only wired
    into a handful of routes, so the rest of the API (including destructive
    endpoints and the AI/provider settings) answered anonymously. Applied
    app-wide it covers every current and future route. A workstation has no
    session: `get_current_user` resolves the local analyst, and only requests
    of other websites are refused.
    """
    path = request.url.path
    if not path.startswith("/api/"):
        return None  # static shell, health, docs
    if not deployment_config.is_server_mode():
        return _protect_workstation(request)
    if any(path.startswith(p) for p in _SERVER_MODE_PUBLIC_PREFIXES):
        return None
    if path in _SERVER_MODE_PUBLIC_PATHS:
        _reject_cross_origin(request)  # also signing in: another website must not sign a browser in to an account of its choice
        return None
    # Pass the header/cookie explicitly: calling the dependency directly would
    # leave its FastAPI markers (Header(None), Cookie(None)) as the arguments.
    user = get_current_user(request, request.headers.get("authorization"), request.cookies.get("mantis_session"))  # raises 401 without a session
    _reject_cross_origin(request)
    request.state.lookup_user = str(user.get("id") or user.get("username") or "")
    return None


async def _remember_lookup_user(request: Request) -> None:
    """Provider caches keep the answers of each analyst apart. An async dependency shares its context with the route."""
    intel_query.LOOKUP_USER.set(getattr(request.state, "lookup_user", ""))


from contextlib import asynccontextmanager

@asynccontextmanager
async def _app_lifespan(_app: FastAPI):
    try:
        tg_mod.reconcile_stale_jobs()
    except Exception:
        pass
    # What the last run left unfinished. Its jobs show as interrupted from the start, not only after somebody opens the list.
    for recover in (binary_lab_mod.recover_interrupted_jobs, deployment_config.remove_unfinished_uploads):
        try:
            recover()
        except Exception:
            logger.exception("Recovery after a restart failed")
    start_background_update_loops()
    try:
        yield
    finally:
        try:
            tg_mod.stop_all_jobs()
        except Exception:
            pass
        hermes_runs.cancel_all(wait_s=15)
        stop_background_update_loops()

app = FastAPI(title="MANTIS", version=__version__, lifespan=_app_lifespan, dependencies=[Depends(_enforce_server_mode_auth), Depends(_remember_lookup_user)])
import tg_mtproto
app.include_router(tg_mtproto.router, dependencies=[Depends(require_admin_user)])
_background_updates_started = False

def _sigma_sync_then_warm_index() -> None:
    """Sync Sigma repositories, then build the YAML index off the request path.

    Indexing ~9.5k rule files takes ~30s; doing it inside the first GET made
    /api/sigma/repos, /api/sigma/stats and /api/sigma/rules look like they had
    hung, and the UI retried, stacking the work.
    """
    try:
        sigma_updater.download_all_repositories(force=False)
    except Exception as e:
        logger.warning("Sigma repository sync failed: %s", e)
    try:
        rules = sigma_repos.index_rules()
        logger.info("Sigma rule index warmed: %d rules", len(rules or []))
    except Exception as e:
        logger.warning("Sigma rule index warm-up failed: %s", e)


def start_background_update_loops():
    global _background_updates_started, _startup_executor
    if _background_updates_started:
        return
    _background_updates_started = True
    t0 = time.monotonic()
    try:
        auth_service.init_users_db(rotate_admin=True)
    except Exception as e:
        logger.exception("Failed to initialize user authentication database on startup: %s", e)
    # UI-first startup: the server is already listening, but the browser (opened
    # ~2s after launch) must get the page shell, CSS/JS and first API calls in a
    # quiet process. So only fast cached jobs run now; the heavy jobs
    # (large YARA bundle download, multi-repo compile of ~16k rules, first RSS
    # crawl) start after a short delay, each still in its own thread, with YARA
    # repo prebuild opt-in because it can monopolize the process for minutes.
    try:
        heavy_delay = float(_mantis_env("MANTIS_HEAVY_STARTUP_DELAY_S",
                                        "IOCINTEL_HEAVY_STARTUP_DELAY_S", default="120"))
    except ValueError:
        heavy_delay = 120.0
    heavy_delay = max(0.0, heavy_delay)
    def _warm_ai_settings():
        try:
            ai_mod.get_settings()
        except Exception:
            pass
    threading.Thread(target=_warm_ai_settings, name="mantis-ai-warmup", daemon=True).start()
    logger.info("MANTIS startup: UI-first mode (fast jobs now, heavy jobs in %.0fs)", heavy_delay)
    _startup_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="mantis-startup")
    _register_startup_progress(heavy_delay)
    _startup_executor.submit(_timed_task, "misp-clusters", download_misp_clusters)
    _startup_executor.submit(_timed_task, "pocindex-init", pocindex_mod.init_pocindex)
    for name in ("yara-forge", "yara-elastic", "yaraify", "malpedia-yara", "yara-repos", "rss-refresh", "cti-registry", "cti-sync"):
        _startup_status[name] = {"state": "waiting", "starts_in_s": heavy_delay}
    threading.Thread(target=_delayed_heavy_startup, name="mantis-heavy-starter",
                     args=(heavy_delay,), daemon=True).start()
    try:
        cred_stealer_mod.start_weekly_scheduler()
    except Exception:
        logger.exception("Credential Stealer scheduler init failed")
    try:
        import threat_hunting_library
        threat_hunting_library.start_scheduler()
    except Exception:
        logger.exception("Threat Hunting Library scheduler init failed")
    try:
        ransomware_monitor_mod.start_snapshot_scheduler()
    except Exception:
        logger.exception("Ransomware Intelligence snapshot scheduler init failed")
    try:
        ktip_actor_snapshots_mod.start_scheduler()
    except Exception:
        logger.exception("Kaspersky Threat Actor snapshot scheduler init failed")
    logger.info("MANTIS startup: fast tasks submitted in %.2fs (heavy tasks deferred, see per-task finish logs)", time.monotonic() - t0)


def stop_background_update_loops():
    global _startup_executor
    ex, _startup_executor = _startup_executor, None
    if ex is not None:
        ex.shutdown(wait=False, cancel_futures=True)
    ransomware_monitor_mod.stop_snapshot_scheduler()
    ktip_actor_snapshots_mod.stop_scheduler()


_STARTUP_PROGRESS_TASKS = (
    ("misp-clusters", "MISP galaxies (threat actors, malware, tools)", None, "files"),
    ("pocindex", "PoC index (CVE exploits, KEV, CVSS)", None, "files"),
    ("cveproject", "CVEProject baseline", None, "bytes"),
    ("yara-forge", "YARA Forge rules", None, "bytes"),
    ("yara-elastic", "Elastic YARA rules", None, "files"),
    ("yaraify", "YARAify rules", None, "bytes"),
    ("malpedia-yara", "Malpedia YARA rules", None, "bytes"),
    ("sigma-hq", "SigmaHQ Detection Rules (Official)", None, "bytes"),
    ("sigma-hayabusa", "Hayabusa Event Log Rules (Yamato Security)", None, "bytes"),
    ("sigma-mdecrevoisier", "mdecrevoisier Cloud & AD Rules", None, "bytes"),
    ("sigma-joe-security", "Joe Security Cloud Sigma Rules", None, "bytes"),
    ("sigma-mbabinski", "mbabinski Red Team & Threat Rules", None, "bytes"),
    ("sigma-tsale", "tsale Adversary Tradecraft Rules", None, "bytes"),
)


def _register_startup_progress(heavy_delay: float) -> None:
    """Declare every first-run download up front so the UI lists them immediately."""
    for key, label, total, unit in _STARTUP_PROGRESS_TASKS:
        startup_progress.register(key, label, total=total, unit=unit)
    startup_progress.register("yara-repos", "Local YARA repositories", unit="files")
    startup_progress.skip("yara-repos", "Built when the Rule Explorer needs it", inactive=True)
    try:
        from datetime import datetime as _dt
        import threat_hunting_library as hunting_library
        recovered = hunting_library.recover_stale_running()
        if recovered:
            logger.info("Recovered stale hunting-library sync state for: %s", ", ".join(recovered))
        now = time.time()
        for repo in hunting_library.repos():
            key = hunting_library.progress_key(repo["name"])
            startup_progress.register(key, repo["name"] + " hunting queries", unit="bytes")
            if not repo["enabled"]:
                startup_progress.skip(key, "Turned off", inactive=True)
                continue
            try:
                last = _dt.fromisoformat(repo["last_sync"]).timestamp() if repo["last_sync"] else 0
            except ValueError:
                last = 0
            if repo["last_sync"] and repo["state"] == "complete" and (now - last) <= 86400:
                startup_progress.skip(key, f"{repo['count']} source queries cached")
    except Exception as e:
        logger.debug("Hunting Library progress registration error: %s", e)

    # Pre-check local caches immediately so returning users aren't left in 'Waiting' state
    try:
        if yara_updater._is_fresh(yara_updater.YARA_FORGE_EXTRACT):
            startup_progress.skip("yara-forge", "Already up to date (cached)")
        if yara_updater._is_fresh(yara_updater.ELASTIC_YARA_EXTRACT):
            startup_progress.skip("yara-elastic", "Already up to date (cached)")
        if yara_updater._is_fresh(yara_updater.YARAIFY_EXTRACT):
            startup_progress.skip("yaraify", "Already up to date (cached)")
        if yara_updater._is_fresh(yara_updater.MALPEDIA_YARA_EXTRACT):
            startup_progress.skip("malpedia-yara", "Already up to date (cached)")
    except Exception as e:
        logger.debug("YARA cache check error: %s", e)

    try:
        if os.path.exists(pocindex_mod.CVEPROJECT_LIST):
            startup_progress.skip("cveproject", "Already up to date (cached)")
    except Exception as e:
        logger.debug("CVEProject cache check error: %s", e)

    try:
        if sigma_updater.is_repo_downloaded("sigma-hq"):
            startup_progress.skip("sigma-hq", "Already up to date (cached)")
        if sigma_updater.is_repo_downloaded("hayabusa"):
            startup_progress.skip("sigma-hayabusa", "Already up to date (cached)")
        if sigma_updater.is_repo_downloaded("mdecrevoisier"):
            startup_progress.skip("sigma-mdecrevoisier", "Already up to date (cached)")
        if sigma_updater.is_repo_downloaded("joe-security"):
            startup_progress.skip("sigma-joe-security", "Already up to date (cached)")
        if sigma_updater.is_repo_downloaded("mbabinski"):
            startup_progress.skip("sigma-mbabinski", "Already up to date (cached)")
        if sigma_updater.is_repo_downloaded("tsale"):
            startup_progress.skip("sigma-tsale", "Already up to date (cached)")
    except Exception as e:
        logger.debug("Sigma cache check error: %s", e)


def _yara_startup_build():
    # Startup build is serial (one repo at a time): parallel multi-repo
    # compiles oversubscribe the CPU and starve request serving.
    # On-demand refreshes elsewhere keep full parallelism.
    return yara_ensure_all_built(max_workers=1)


def _delayed_heavy_startup(delay_s: float):
    """Sleep, then launch the heavy refresh jobs in parallel threads."""
    needs_download = False
    try:
        if not yara_updater._is_fresh(yara_updater.YARA_FORGE_EXTRACT) or \
           not yara_updater._is_fresh(yara_updater.ELASTIC_YARA_EXTRACT) or \
           not yara_updater._is_fresh(yara_updater.YARAIFY_EXTRACT) or \
           not yara_updater._is_fresh(yara_updater.MALPEDIA_YARA_EXTRACT):
            needs_download = True
    except Exception:
        needs_download = True

    if needs_download and delay_s > 0:
        time.sleep(delay_s)
    elif delay_s > 0:
        time.sleep(min(3.0, delay_s))

    if _startup_executor is None:  # shutting down before the delay elapsed
        return
    logger.info("MANTIS startup: launching deferred heavy tasks in parallel threads")
    _startup_executor.submit(_timed_task, "yara-forge", download_yara_forge)
    _startup_executor.submit(_timed_task, "yara-elastic", download_elastic_yara)
    _startup_executor.submit(_timed_task, "yaraify", download_yaraify)
    _startup_executor.submit(_timed_task, "malpedia-yara", download_malpedia_yara)
    # Local YARA rule repositories are built lazily by Rule Explorer/search.
    # Prebuilding them at startup is opt-in because it can monopolize CPU for
    # minutes and make unrelated pages feel hung.
    yara_startup_build = _mantis_env("MANTIS_YARA_STARTUP_BUILD",
                                     "IOCINTEL_YARA_STARTUP_BUILD", default="0").strip().lower()
    if yara_startup_build in {"1", "true", "yes", "on"}:
        _startup_executor.submit(_timed_task, "yara-repos", _yara_startup_build)
    else:
        # Lightweight non-blocking warm-up: loads persisted disk index caches in ~1-2s
        # without stalling app startup, and only compiles missing/changed repos in background.
        try:
            import yara_repos as _yr
            _yr.schedule_background_build()
        except Exception:
            pass
        _startup_status["yara-repos"] = {
            "state": "skipped",
            "message": "Persisted YARA index caches warm in background; full compilation runs lazily when needed.",
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
    # RSS does its first refresh inside its own loop thread (also parallel),
    # then keeps refreshing on schedule — no duplicate initial refresh.
    threading.Thread(target=refresh_rss_feeds_periodically, name="mantis-rss-loop", daemon=True).start()
    # CTI articles: registry build (catalog + approved domains) then polite
    # periodic collection, all in one background thread. Collection failures
    # never affect startup or other tasks.
    threading.Thread(target=refresh_cti_periodically, name="mantis-cti-loop", daemon=True).start()
    # Reputation feeds and the OpenPhish index: background refresh only (~hourly check, each feed on its own interval).
    threading.Thread(target=refresh_rep_feeds_periodically, name="mantis-repfeeds-loop", daemon=True).start()
    # Sigma detection rules: download & sync all 6 upstream repositories, then
    # warm the YAML index. Building it inside a request cost ~30s per cold call
    # (three routes use it), which read as a hang.
    threading.Thread(target=_sigma_sync_then_warm_index, name="mantis-sigma-sync", daemon=True).start()
    # Weekly & startup auto-updater: checks every startup and runs recurring 7-day refresh for all data/
    threading.Thread(target=data_updater.start_weekly_updater_loop, name="mantis-weekly-data-updater", daemon=True).start()


@app.get("/api/meta/startup-progress")
def startup_progress_status():
    """Per-dataset download progress for the background activity indicator."""
    status, retryable = startup_progress.snapshot(), _startup_retry_tasks()
    for task in status["tasks"]:
        task["can_retry"] = task["key"].startswith("hunt-") or task["key"] in retryable
    return status


def _startup_retry_tasks() -> Dict[str, tuple]:
    """Tasks that can be started again without a restart: progress key -> (name of the task, function)."""
    return {
        "misp-clusters": ("misp-clusters", download_misp_clusters),
        "pocindex": ("pocindex-init", pocindex_mod._download_worker),  # one update. `init_pocindex` would start a second update loop
        "yara-forge": ("yara-forge", download_yara_forge),
        "yara-elastic": ("yara-elastic", download_elastic_yara),
        "yaraify": ("yaraify", download_yaraify),
        "malpedia-yara": ("malpedia-yara", download_malpedia_yara),
    }


@app.post("/api/meta/startup-progress/retry/{task_key}")
def retry_startup_progress_task(task_key: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    """Retry a failed or timed-out startup initialization task."""
    t_info = startup_progress.get_task(task_key)
    if not t_info:
        raise HTTPException(status_code=404, detail="Unknown startup task")
    if task_key.startswith("hunt-"):
        import threat_hunting_library as hunting_library
        for repo in hunting_library.repos():
            if hunting_library.progress_key(repo["name"]) == task_key:
                hunting_library.sync(repo["name"])
                return {"ok": True, "task_key": task_key, "state": "running"}
        raise HTTPException(status_code=404, detail="Hunting repository not found")
    task_map = _startup_retry_tasks()
    if task_key in task_map:
        tname, fn = task_map[task_key]
        startup_progress.start(task_key, message="Starting again")
        threading.Thread(target=_timed_task, args=(tname, fn), daemon=True, name=f"retry-{task_key}").start()
        return {"ok": True, "task_key": task_key, "state": "running"}
    raise HTTPException(status_code=400, detail="Task does not support manual retry")


@app.get("/api/meta/auto-update-status")
def get_auto_update_status_endpoint():
    """Returns persistent state of the automatic startup and weekly data updates."""
    return data_updater.get_auto_update_status()


_auto_update_lock = threading.Lock()
_auto_update_running = False


def _run_auto_update_background() -> None:
    global _auto_update_running
    try:
        data_updater.run_full_data_update(force=True, caller="user_api")
    finally:
        with _auto_update_lock:
            _auto_update_running = False


@app.post("/api/meta/auto-update-now")
def trigger_auto_update_now_endpoint(admin: Dict[str, Any] = Depends(require_admin_user)):
    """Triggers an immediate background synchronization across all data/ resources."""
    global _auto_update_running
    with _auto_update_lock:
        if _auto_update_running:
            return {"success": True, "already_running": True, "message": "A background update is already running."}
        _auto_update_running = True
    threading.Thread(target=_run_auto_update_background, daemon=True).start()
    return {"success": True, "message": "Full background update initiated for all datasets in data/."}


@app.get("/api/meta/startup-status")
def startup_status():
    """Diagnostics: per-task startup timing so slow starts are explainable."""
    return {"tasks": dict(_startup_status)}


class DeploymentModeRequest(BaseModel):
    mode: str


@app.get("/api/health")
def health_check():
    """Minimal liveness probe without exposing internal host paths or metadata."""
    return {"status": "ok"}


@app.get("/api/config/deployment")
def get_deployment_config(request: Request):
    """Returns deployment mode, and role-appropriate tool/staging metadata when authenticated (TS-01)."""
    if not deployment_config.is_server_mode():
        return {**deployment_config.get_deployment_summary(), "engines": analysis_engines.states(host_paths=True)}
    token = _bearer_token(request) or request.cookies.get("mantis_session") or ""
    user = auth_service.verify_session_token(token) if token else None
    if not user:
        return {"mode": "server", "is_server": True}
    is_admin = user.get("role") == "admin"
    summary = deployment_config.get_deployment_summary() if is_admin else deployment_config.get_analyst_summary()
    return {**summary, "engines": analysis_engines.states(host_paths=is_admin)}


@app.post("/api/config/deployment/mode")
def set_deployment_mode_endpoint(
    req: DeploymentModeRequest,
    admin: Dict[str, Any] = Depends(require_admin_user),
):
    """Updates deployment mode (workstation vs server) and persists to .env."""
    requested = (req.mode or "").strip().lower()
    if requested not in ("server", "team", "team_server", "workstation", "local"):
        raise HTTPException(
            status_code=400,
            detail="Invalid deployment mode. Expected 'workstation' or 'server'.",
        )
    if deployment_config.is_server_mode() and requested in ("workstation", "local"):
        raise HTTPException(
            status_code=400,
            detail="Switching to Workstation mode from the web interface is disabled while running in Team Server mode. Configure MANTIS_MODE at startup via run.bat or .env."
        )
    try:
        deployment_config.set_deployment_mode(requested)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return deployment_config.get_deployment_summary()


def _sees_host_paths(user: Dict[str, Any]) -> bool:
    return user.get("role") == "admin" or not deployment_config.is_server_mode()


@app.get("/api/staging/list")
def list_staging_files_endpoint(category: str = "all", current_user: Dict[str, Any] = Depends(get_current_user)):
    """Files of the shared storage (samples, stealer_logs)."""
    if category not in ("all", *deployment_config.STAGING_CATEGORIES):
        raise HTTPException(status_code=400, detail="Invalid staging category.")
    return deployment_config.list_staging_items(category, host_paths=_sees_host_paths(current_user))


# ===========================================================================
# MULTI-USER AUTHENTICATION & PERSONAL ENCRYPTED API KEY VAULT
# ===========================================================================

class LoginRequest(BaseModel):
    username: str
    password: str


class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class ResetUserPasswordRequest(BaseModel):
    new_password: str


class UserKeySaveRequest(BaseModel):
    provider: str = Field(pattern=r"^\s*[A-Za-z0-9_.-]{1,60}\s*$")
    key: str = Field(max_length=16384)


from ti_cases_routes import build_router as build_ti_cases_router
app.include_router(build_ti_cases_router(get_current_user, require_admin_user))


@app.post("/api/staging/upload")
def staging_upload_endpoint(
    category: str = Form("samples"),
    files: List[UploadFile] = File(...),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Upload files into the shared storage. Each file succeeds or fails on its own: `results` names every one.
    HTTP 207 when only some were saved. When none was saved, the status and `detail` belong to the first file."""
    if category not in deployment_config.STAGING_CATEGORIES:
        raise HTTPException(status_code=400, detail="Invalid staging category.")
    files = [f for f in files if f.filename]
    if not files:
        raise HTTPException(status_code=400, detail="No files provided for upload.")
    results = [deployment_config.staging_upload_outcome(category, f.filename, f.file) for f in files]
    codes = [r.pop("http") for r in results]
    saved = [r["item"] for r in results if r["item"]]
    body = {
        "success": len(saved) == len(files),
        "partial": 0 < len(saved) < len(files),
        "category": category,
        "count": len(saved),
        "failed": len(files) - len(saved),
        "items": saved,
        "results": results,
        "staging": deployment_config.list_staging_items(category, host_paths=_sees_host_paths(current_user)),
    }
    if not saved:
        body["detail"] = results[0]["detail"]
    return JSONResponse(body, status_code=200 if body["success"] else 207 if saved else codes[0])


@app.delete("/api/staging/item")
def staging_delete_item_endpoint(
    category: str = Query(...),
    filename: str = Query(...),
    admin: Dict[str, Any] = Depends(require_admin_user),
):
    """Delete a file or folder from the shared storage."""
    if category not in deployment_config.STAGING_CATEGORIES:
        raise HTTPException(status_code=400, detail="Invalid staging category.")
    try:
        deleted = deployment_config.delete_staging_file(category, filename)
    except OSError:
        logger.exception("Deleting from the shared storage failed")
        raise HTTPException(status_code=409, detail="The file could not be deleted. An analysis may still be reading it. Try again later.") from None
    if not deleted:
        raise HTTPException(status_code=404, detail="This file is no longer in the shared storage.")
    return {
        "success": True,
        "category": category,
        "filename": filename,
        "staging": deployment_config.list_staging_items(category, host_paths=True),
    }


def _cookie_secure(request: Request) -> bool:
    """Whether the session cookie is marked Secure.

    `MANTIS_COOKIE_SECURE` forces the value (1/0); otherwise it follows the scheme of the request. Behind an HTTPS proxy, Uvicorn
    sets that scheme from X-Forwarded-Proto, but only when the proxy is trusted: this computer, or what FORWARDED_ALLOW_IPS names.
    The header itself is never read here, because every client can send it.
    """
    raw = (os.environ.get("MANTIS_COOKIE_SECURE") or "auto").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return request.url.scheme == "https"


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        key="mantis_session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=_cookie_secure(request),
        max_age=86400 * 7,
        path="/",
    )


@app.post("/api/auth/login")
def auth_login(req: LoginRequest, response: Response, request: Request):
    client_addr = request.client.host if request.client else ""
    wait = login_throttle.get_throttle().retry_after(req.username, client_addr)
    if wait:
        # Same generic wording as a bad password: the throttle must not reveal
        # whether the account exists.
        response.headers["Retry-After"] = str(wait)
        raise HTTPException(status_code=429,
                            detail=f"Too many failed sign-in attempts. Try again in {wait} seconds.",
                            headers={"Retry-After": str(wait)})
    user = auth_service.authenticate_user(req.username, req.password)
    if not user:
        remaining_wait = login_throttle.get_throttle().register_failure(req.username, client_addr)
        if remaining_wait:
            logger.warning("Login throttled for %s from %s (%ss)",
                           req.username[:64], client_addr or "unknown", remaining_wait)
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    login_throttle.get_throttle().reset(req.username, client_addr)
    token = auth_service.create_session_token(user)
    _set_session_cookie(response, request, token)
    return {"success": True, "token": token, "user": user}


@app.post("/api/auth/logout")
def auth_logout(request: Request, response: Response):
    # Delete the cookie and also kill the token server-side: clearing the cookie
    # alone left a copied token valid for its full 7-day lifetime.
    token = request.cookies.get("mantis_session", "")
    if not token:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
    if token:
        try:
            auth_service.revoke_session(token)
        except Exception as e:
            logger.warning("Session revocation failed: %s", e)
    response.delete_cookie(key="mantis_session", path="/", httponly=True, samesite="lax", secure=_cookie_secure(request))
    return {"success": True}


@app.get("/api/auth/me")
def auth_me(current_user: Dict[str, Any] = Depends(get_current_user)):
    account = auth_service.get_user_by_id(current_user["id"]) if current_user.get("mode") == "server" else None
    return {
        "authenticated": True,
        "user": {**current_user, **({k: account[k] for k in ("created_at", "last_login")} if account else {})},
        "mode": current_user.get("mode", "workstation"),
    }


@app.get("/api/auth/users")
def auth_list_users(admin: Dict[str, Any] = Depends(require_admin_user)):
    return {"users": auth_service.list_users()}


@app.post("/api/auth/users")
def auth_create_user(req: CreateUserRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        new_u = auth_service.create_user(req.username, req.password, req.role)
        return {"success": True, "user": new_u}
    except auth_service.UsernameTakenError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise _account_error(exc)


def _account_error(exc: ValueError) -> HTTPException:
    return HTTPException(status_code=403 if isinstance(exc, auth_service.ReservedAccountError) else 400, detail=str(exc))


class UserActiveRequest(BaseModel):
    is_active: bool


@app.patch("/api/auth/users/{user_id}/active")
def auth_set_user_active(
    user_id: str,
    req: UserActiveRequest,
    admin: Dict[str, Any] = Depends(require_admin_user),
):
    """Activate or deactivate an account; deactivating immediately revokes active sessions (TS-07)."""
    if user_id == admin.get("id") and not req.is_active:
        raise HTTPException(status_code=400, detail="Cannot deactivate your own administrator account.")
    try:
        updated = auth_service.set_user_active(user_id, req.is_active)
    except ValueError as exc:
        raise _account_error(exc)
    if not updated:
        raise HTTPException(status_code=404, detail="User not found.")
    return {"success": True, "user": updated}


@app.delete("/api/auth/users/{user_id}")
def auth_delete_user(user_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    if user_id == admin.get("id"):
        raise HTTPException(status_code=400, detail="Cannot delete your own admin account.")
    try:
        deleted = auth_service.delete_user(user_id)
    except ValueError as exc:
        raise _account_error(exc)
    if not deleted:
        raise HTTPException(status_code=404, detail="User not found.")
    return {"success": True, "deleted": user_id}


_ALLOWED_USER_PREFS = frozenset({"github_repos"})


class UserPreferenceRequest(BaseModel):
    value: str = Field(default="", max_length=16384)


@app.get("/api/user/preferences/{pref_key}")
def get_user_preference_route(pref_key: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    key = (pref_key or "").strip().lower()
    if key not in _ALLOWED_USER_PREFS:
        raise HTTPException(status_code=400, detail="Unsupported preference key.")
    val = auth_service.get_user_preference(current_user["id"], key)
    return {"key": key, "value": val, "stored": val is not None}


@app.put("/api/user/preferences/{pref_key}")
def set_user_preference_route(
    pref_key: str,
    req: UserPreferenceRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    key = (pref_key or "").strip().lower()
    if key not in _ALLOWED_USER_PREFS:
        raise HTTPException(status_code=400, detail="Unsupported preference key.")
    auth_service.set_user_preference(current_user["id"], key, req.value)
    return {"success": True, "key": key, "value": req.value}


@app.post("/api/auth/password")
def auth_change_password(
    req: ChangePasswordRequest,
    request: Request,
    response: Response,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Allows any logged in user (or admin) to change their own password."""
    if current_user.get("id") == "workstation_user":
        raise HTTPException(status_code=400, detail="Cannot change password for local workstation guest.")

    # The same limit as signing in, so an open session cannot be used to guess the password.
    throttle, client_addr = login_throttle.get_throttle(), request.client.host if request.client else ""
    if wait := throttle.retry_after(current_user["username"], client_addr):
        raise HTTPException(status_code=429, detail=f"Too many failed attempts. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})
    user = auth_service.authenticate_user(current_user["username"], req.current_password)
    if not user:
        throttle.register_failure(current_user["username"], client_addr)
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    throttle.reset(current_user["username"], client_addr)

    if len(req.new_password) < auth_service.MIN_ADMIN_PASSWORD_LEN:
        raise HTTPException(
            status_code=400,
            detail=f"New password must be at least {auth_service.MIN_ADMIN_PASSWORD_LEN} characters long."
        )

    auth_service.set_user_password(current_user["id"], req.new_password, persist_env=False)

    # Issue refreshed session token
    refreshed_user = auth_service.get_user_by_id(current_user["id"]) or user
    new_token = auth_service.create_session_token(refreshed_user)
    _set_session_cookie(response, request, new_token)

    return {
        "success": True,
        "token": new_token,
        "message": "Password updated successfully."
    }


@app.post("/api/auth/users/{user_id}/password")
def auth_reset_user_password(
    user_id: str,
    req: ResetUserPasswordRequest,
    admin: Dict[str, Any] = Depends(require_admin_user),
):
    """Allows an administrator to reset another analyst's password."""
    user = auth_service.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    if len(req.new_password) < auth_service.MIN_ADMIN_PASSWORD_LEN:
        raise HTTPException(
            status_code=400,
            detail=f"New password must be at least {auth_service.MIN_ADMIN_PASSWORD_LEN} characters long."
        )

    try:
        auth_service.set_user_password(user_id, req.new_password, persist_env=False)
    except ValueError as exc:
        raise _account_error(exc)
    return {
        "success": True,
        "message": f"Password for '{user['username']}' updated successfully."
    }


@app.get("/api/user/keys")
def get_user_keys_endpoint(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Return all configured API keys for the current logged-in analyst (masked)."""
    keys = auth_service.get_all_user_api_keys(current_user["id"], mask=True)
    unreadable = [name for name, value in auth_service.get_all_user_api_keys(current_user["id"], mask=False).items() if not value]
    return {"user_id": current_user["id"], "username": current_user["username"], "keys": keys, "unreadable": unreadable}


class KeyStatusRequest(BaseModel):
    keys: Dict[str, str] = Field(default_factory=dict, max_length=100)  # the keys of this browser, never saved


@app.post("/api/user/keys/status")
def user_key_status(req: KeyStatusRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """The state of every provider key for this analyst, without values and without a provider request."""
    return {"keys": _key_status(current_user, {k: v for k, v in req.keys.items() if len(v) <= 16384})}


@app.post("/api/user/keys")
def save_user_key_endpoint(req: UserKeySaveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Encrypt and save a personal API key for the current logged-in analyst."""
    if req.key.strip() and req.provider.strip().lower() in auth_service.NOT_A_PROVIDER:
        raise HTTPException(status_code=400, detail="This field does not hold an API key.")
    import enterprise_providers
    if req.provider.strip().lower() in enterprise_providers.PROVIDERS:
        raise HTTPException(status_code=400, detail="Save this provider on its own card in Settings, API Keys.")
    auth_service.save_user_api_key(current_user["id"], req.provider, req.key)
    return {
        "success": True,
        "provider": req.provider,
        "keys": auth_service.get_all_user_api_keys(current_user["id"], mask=True),
    }


class ThreatClusterStatusRequest(BaseModel):
    api_key: str = ""


@app.post("/api/threatcluster/status")
def threatcluster_status(req: ThreatClusterStatusRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Plan, scopes and daily credits of a ThreatCluster key. Uses the key of the request, to test it before it is saved,
    otherwise the key that this analyst saved. One request that costs no credits. HTTP 401 stays reserved for the MANTIS session."""
    state = intel_query.check_provider_access("threatcluster", _analyst_key(req.api_key, current_user, "threatcluster"))
    if not state.get("error"):
        return state
    from fastapi.responses import JSONResponse
    status = {"missing_key": 400, "auth": 400, "request": 400, "scope": 403, "plan": 403, "denied": 403, "window": 403, "rate_limit": 429, "credits": 429, "timeout": 504}.get(state.get("error_code"), 502)
    return JSONResponse({**state, "detail": state["error"]}, status_code=status, headers={"Retry-After": str(state["retry_after"])} if state.get("retry_after") else None)


@app.delete("/api/user/keys/{provider}")
def delete_user_key_endpoint(provider: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Remove a personal API key for the current logged-in analyst."""
    import enterprise_providers
    if provider.strip().lower() in enterprise_providers.PROVIDERS:
        raise HTTPException(status_code=400, detail="Remove this provider on its own card in Settings, API Keys.")
    auth_service.delete_user_api_key(current_user["id"], provider)
    return {"success": True, "deleted": provider}





class FeedToggleRequest(BaseModel):
    id: str
    enabled: bool


def _tip_key(tip_key: str = Header("", alias="x-tip-key"), current_user: Dict[str, Any] = Depends(get_current_user)) -> str:
    """The Kaspersky TIP token of this browser, else the one that this analyst saved."""
    return _analyst_key(tip_key, current_user, "tip")


class FeedExportRequest(BaseModel):
    feed_ids: list[str]

@app.get("/api/feeds/catalog")
def feeds_catalog_list(tip_key: str = Depends(_tip_key), current_user: Dict[str, Any] = Depends(get_current_user)):
    import feed_intel
    import feed_manager
    try:
        return {"sources": feed_manager.get_feed_list(tip_key), "unique_indicators": feed_intel.unique_indicator_count()}
    except Exception:
        logger.exception("Failed to get feed catalog")
        raise HTTPException(status_code=500, detail="The feed directory could not be loaded. Details are in the MANTIS log.")


@app.get("/api/feeds/indicators")
def feeds_browse_indicators(
    q: str = "",
    source: str = "",
    indicator_type: str = "",
    category: str = "",
    since: str = "",
    until: str = "",
    limit: int = 50,
    offset: int = 0,
    tip_key: str = Depends(_tip_key),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    import feed_intel
    return feed_intel.browse_indicators(
        q=q[:200],
        source=source[:100],
        indicator_type=indicator_type[:40],
        category=category[:100],
        since=since[:40],
        until=until[:40],
        limit=limit,
        offset=offset,
        tip_key=tip_key,
    )


@app.get("/api/feeds/indicators/detail")
def feeds_indicator_detail(value: str, tip_key: str = Depends(_tip_key), current_user: Dict[str, Any] = Depends(get_current_user)):
    import feed_intel
    return feed_intel.indicator_detail(value[:300], tip_key)


@app.post("/api/feeds/catalog/sync")
def feeds_catalog_sync(tip_key: str = Depends(_tip_key), admin: Dict[str, Any] = Depends(require_admin_user)):
    import feed_manager
    try:
        res = feed_manager.sync_catalog()
        if not res.get("ok"):
            logger.warning("Feed directory: %s", res.get("reason"))
            raise HTTPException(status_code=502, detail="The feed directory could not be read. The saved list stays. Details are in the MANTIS log.")
        return {"sources": feed_manager.get_feed_list(tip_key), "added": res.get("added", 0)}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to sync feed catalog")
        raise HTTPException(status_code=500, detail="The feed directory could not be synchronized. Details are in the MANTIS log.")

@app.post("/api/feeds/toggle")
def feeds_catalog_toggle(req: FeedToggleRequest, tip_key: str = Depends(_tip_key), admin: Dict[str, Any] = Depends(require_admin_user)):
    import feed_manager
    try:
        result = feed_manager.toggle_feed(req.id, req.enabled, tip_key)
        if not result.get("ok"):
            raise HTTPException(status_code=result.get("status", 404), detail=result.get("reason", "Feed source not found"))
        return result
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to toggle feed")
        raise HTTPException(status_code=500, detail="The feed could not be changed. Details are in the MANTIS log.")

@app.post("/api/feeds/kaspersky/refresh")
def feeds_kaspersky_refresh(force: bool = False, tip_key: str = Depends(_tip_key), current_user: Dict[str, Any] = Depends(get_current_user)):
    # Without force only feeds that are due are read. Loading all of them again uses quota and changes the data of everyone.
    if force:
        require_admin_user(current_user)
    from feed_intel import refresh_kaspersky_feeds
    from feed_manager import get_feed_list

    refresh_kaspersky_feeds(tip_key, force=force)
    return {"sources": get_feed_list(tip_key)}


class OffensiveAgencyLookupRequest(BaseModel):
    indicators: list[str]


class OffensiveAIIntelLookupRequest(BaseModel):
    value: str = ""
    type: str = ""
    limit: int = Field(default=200, ge=1, le=1000)


class OffensiveAIIntelBulkRequest(BaseModel):
    indicators: list[str] = Field(default_factory=list)


@app.get("/api/feeds/offensive-agency/overview")
def feeds_offensive_agency_overview():
    """Local snapshot of the offensive.agency tracker (no network call)."""
    import offensive_agency

    return offensive_agency.overview()


@app.post("/api/feeds/offensive-agency/refresh")
def feeds_offensive_agency_refresh(force: bool = False,
                                   tip_key: str = Depends(_tip_key), admin: Dict[str, Any] = Depends(require_admin_user)):
    """Sync the exposed-AI-agent tracker into the reputation-feed store."""
    import offensive_agency
    import feed_manager

    try:
        result = offensive_agency.refresh(force=force)
    except Exception as exc:
        logger.exception("offensive.agency sync failed")
        raise HTTPException(status_code=502, detail="offensive.agency could not be synchronized. Details are in the MANTIS log.")
    sources = feed_manager.get_feed_list(tip_key)
    if not result.get("ok"):
        return {"ok": False, "result": result, "sources": sources}
    return {"ok": True, "result": result, "sources": sources}


@app.post("/api/feeds/offensive-agency/lookup")
def feeds_offensive_agency_lookup(req: OffensiveAgencyLookupRequest):
    """Match IPs, networks and domains against the whole tracker history."""
    import offensive_agency

    indicators = [value.strip() for value in req.indicators if value.strip()]
    if not indicators:
        raise HTTPException(status_code=400, detail="Provide at least one indicator.")
    if len(indicators) > offensive_agency.MAX_LOOKUP:
        raise HTTPException(
            status_code=400,
            detail=f"At most {offensive_agency.MAX_LOOKUP} indicators per request.")
    try:
        result = offensive_agency.lookup(indicators)
    except offensive_agency.OffensiveAgencyError as exc:
        logger.warning("Offensive Agency lookup failed: %s", exc)
        raise HTTPException(status_code=502, detail="Offensive Agency did not answer. Try again later.")
    matches = []
    for match in result.get("matches") or []:
        hosts = match.get("hosts") or []
        domains = match.get("domains") or []
        matches.append({
            "indicator": match.get("indicator"),
            "type": match.get("type"),
            "hosts": len(hosts),
            "domains": len(domains),
            "active": any(host.get("active") for host in hosts),
            "agents": sorted({agent.get("name") for host in hosts
                              for agent in (host.get("agents") or [])
                              if agent.get("name")}),
            "countries": sorted({(host.get("network") or {}).get("country") or ""
                                 for host in hosts} - {""}),
            "first_seen": min((str(host.get("first_seen") or "") for host in hosts),
                              default=""),
            "last_seen": max((str(host.get("last_seen") or "") for host in hosts),
                             default=""),
            "link": offensive_agency.match_url(match),
        })
    return {
        "checked": result.get("checked") or len(indicators),
        "invalid": result.get("invalid") or [],
        "matches": matches,
        "attribution": offensive_agency.ATTRIBUTION,
    }


@app.get("/api/feeds/offensive-ai-intel/overview")
def feeds_offensive_ai_intel_overview():
    """Cached freshness, deltas and statistics; never performs network I/O."""
    import offensive_ai_intel
    return offensive_ai_intel.overview()


@app.get("/api/aof-intelligence/overview", tags=["Threat Intelligence"])
def aof_intelligence_overview(days: int = Query(30, ge=0, le=3660), country: str = Query("", max_length=2)):
    """AOF Intelligence overview from the saved datasets; never performs network I/O. days=0 means all."""
    import offensive_ai_intel
    return offensive_ai_intel.aof_overview(days, country)


@app.get("/api/aof-intelligence/status", tags=["Threat Intelligence"])
def aof_intelligence_status():
    import offensive_ai_intel
    return offensive_ai_intel.dataset_status()


class AofCheckRequest(BaseModel):
    values: List[str] = Field(default_factory=list, max_length=1000)


@app.post("/api/aof-intelligence/check", tags=["Threat Intelligence"])
def aof_intelligence_check(req: AofCheckRequest):
    """Compare your own addresses or ranges with the saved observations. Local only."""
    import aof_intelligence
    return aof_intelligence.check_addresses(req.values)


@app.get("/api/aof-intelligence/export/{page}", tags=["Threat Intelligence"])
def aof_intelligence_export(page: str, request: Request):
    """The filtered indicators or artifacts as CSV."""
    import aof_intelligence
    if page not in {"indicators", "artifacts"}:
        raise HTTPException(status_code=404, detail="This list has no export.")
    return Response(aof_intelligence.export_csv(page, dict(request.query_params)), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="aof-{page}.csv"'})


@app.get("/api/aof-intelligence/{page}", tags=["Threat Intelligence"])
def aof_intelligence_page(page: str, request: Request, page_number: int = Query(1, alias="page", ge=1), page_size: int = Query(25, ge=1, le=200), days: int = Query(0, ge=0, le=3660)):
    """One page of AOF Intelligence: frameworks, infrastructure, indicators, artifacts, detections, research or actors."""
    import aof_intelligence
    if page not in aof_intelligence.PAGES:
        raise HTTPException(status_code=404, detail="Unknown AOF Intelligence page.")
    return aof_intelligence.PAGES[page]({**request.query_params, "page": page_number, "page_size": page_size, "days": days})


@app.get("/api/aof-intelligence/{page}/{record_id}", tags=["Threat Intelligence"])
def aof_intelligence_detail(page: str, record_id: str):
    import aof_intelligence
    if page not in aof_intelligence.DETAILS:
        raise HTTPException(status_code=404, detail="Unknown AOF Intelligence page.")
    try:
        return aof_intelligence.DETAILS[page](record_id)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e.args[0]))


@app.post("/api/feeds/offensive-ai-intel/refresh")
def feeds_offensive_ai_intel_refresh(force: bool = True,
                                     tip_key: str = Depends(_tip_key), admin: Dict[str, Any] = Depends(require_admin_user)):
    """Manually synchronize aggregated infrastructure and curated incidents."""
    import offensive_ai_intel
    import feed_manager
    result = offensive_ai_intel.refresh(force=force)
    if result.get("syncing"):
        return {"ok": True, "result": result, "overview": {"status": "syncing"}, "sources": []}
    return {"ok": bool(result.get("ok")), "result": result,
            "overview": offensive_ai_intel.overview(),
            "sources": feed_manager.get_feed_list(tip_key)}


@app.post("/api/feeds/offensive-ai-intel/lookup")
def feeds_offensive_ai_intel_lookup(req: OffensiveAIIntelLookupRequest):
    import offensive_ai_intel
    if not req.value.strip():
        raise HTTPException(status_code=400, detail="Provide an indicator, ASN, CIDR, framework, campaign or actor.")
    return offensive_ai_intel.lookup(req.value, req.type, req.limit)


@app.post("/api/feeds/offensive-ai-intel/bulk-match")
def feeds_offensive_ai_intel_bulk(req: OffensiveAIIntelBulkRequest):
    import offensive_ai_intel
    if len(req.indicators) > 5000:
        raise HTTPException(status_code=400, detail="At most 5,000 indicators per request.")
    return offensive_ai_intel.bulk_lookup(req.indicators)


@app.get("/api/feeds/offensive-ai-intel/snapshots")
def feeds_offensive_ai_intel_snapshots(limit: int = Query(30, ge=1, le=90)):
    import offensive_ai_intel
    return offensive_ai_intel.snapshots(limit)


@app.get("/api/feeds/offensive-ai-intel/changes")
def feeds_offensive_ai_intel_changes(change_type: str = "", snapshot_id: int = 0,
                                     limit: int = Query(200, ge=1, le=1000)):
    import offensive_ai_intel
    if change_type and change_type not in {"added", "updated", "removed"}:
        raise HTTPException(status_code=400, detail="change_type must be added, updated or removed.")
    return offensive_ai_intel.changes(change_type, limit, snapshot_id)


@app.get("/api/feeds/offensive-ai-intel/export", tags=["Threat Intelligence"])
def feeds_offensive_ai_intel_export(
    format: str = "json",
    limit: Optional[int] = None,
    offset: int = 0,
    indicator_type: str = "",
):
    import offensive_ai_intel
    format = format.lower()
    if format not in {"json", "csv"}:
        raise HTTPException(status_code=400, detail="format must be json or csv.")
    if limit is not None and (limit < 1 or limit > 100000):
        raise HTTPException(status_code=400, detail="limit must be between 1 and 100000.")
    if offset < 0:
        raise HTTPException(status_code=400, detail="offset must be >= 0.")
    media = "application/json" if format == "json" else "text/csv"
    return StreamingResponse(
        offensive_ai_intel.export_rows(format, limit=limit, offset=offset, indicator_type=indicator_type),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="offensive-ai-intelligence.{format}"',
                 "Cache-Control": "no-store"},
    )


class NetApiStatusRequest(BaseModel):
    api_key: str = ""


class NetApiLazyRequest(BaseModel):
    kind: str  # lookup-domain | lookup-ip | search-new | compromised-zone | compromised-check
    value: str = ""
    netapi_key: str = ""
    days: int = 7
    match: str = "contains"
    tld: str = ""
    limit: int = 50
    page: int = 1


class NetApiBulkMatchRequest(BaseModel):
    iocs: List[Dict[str, Any]] = Field(default_factory=list)


def _resolve_user_netapi_key(explicit_key: str, user_id: str) -> str:
    if (explicit_key or "").strip():
        return explicit_key.strip()
    try:
        user_keys = auth_service.get_all_user_api_keys(user_id, mask=False)
        return _stored_key(user_keys, "netapi")
    except Exception:
        return ""


@app.post("/api/netapi/status")
def netapi_status(req: NetApiStatusRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Test NetAPI connectivity and return actual account tier, limits, and free/auth capabilities."""
    import netapi_service
    token = _resolve_user_netapi_key(req.api_key, current_user["id"])
    res = netapi_service.account_me(token)
    res["token_configured"] = bool(netapi_service.resolve_netapi_token(token))
    return res


@app.get("/api/feeds/netapi/status")
def feeds_netapi_status(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Local synchronization status for all 5 logical NetAPI feeds (no network call)."""
    import netapi_service
    return netapi_service.get_sync_status()


@app.post("/api/feeds/netapi/refresh")
def feeds_netapi_refresh(
    feed_id: str = "netapi_ip_active",
    force: bool = True,
    tip_key: str = Depends(_tip_key),
    admin_user: Dict[str, Any] = Depends(require_admin_user),
):
    """Manually synchronize one or all NetAPI feeds into reputation_feeds.db."""
    import netapi_service
    import feed_manager

    if feed_id == "all":
        results = {}
        for fid in (
            netapi_service.FEED_IP_ACTIVE,
            netapi_service.FEED_IP_HISTORICAL,
            netapi_service.FEED_DOMAINS_ACTIVE,
            netapi_service.FEED_DOMAINS_HISTORICAL,
        ):
            results[fid] = netapi_service.sync_feed(fid, force=force)
        return {"ok": any(r.get("ok") for r in results.values()), "results": results, "sources": feed_manager.get_feed_list(tip_key)}

    if feed_id not in netapi_service.NETAPI_FEED_IDS:
        raise HTTPException(status_code=400, detail=f"Unknown NetAPI feed_id: {feed_id}")
    res = netapi_service.sync_feed(feed_id, force=force)
    return {"ok": bool(res.get("ok")), "result": res, "sources": feed_manager.get_feed_list(tip_key)}


@app.post("/api/netapi/lazy")
def netapi_lazy(req: NetApiLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """On-demand NetAPI lookups (domain enrichment, reverse IP, search-new with filters, TLD zone)."""
    import netapi_service
    token = _resolve_user_netapi_key(req.netapi_key, current_user["id"])
    kind = (req.kind or "").strip().lower()
    if kind == "lookup-domain":
        return netapi_service.lookup_domain(req.value, token=token)
    if kind == "lookup-ip":
        return netapi_service.lookup_ip(req.value, token=token, limit=req.limit, page=req.page)
    if kind == "search-new":
        return netapi_service.search_new_domains(req.value, days=req.days, match=req.match, tld=req.tld, limit=req.limit, token=token)
    if kind == "compromised-zone":
        return netapi_service.compromised_zone(req.tld or req.value, limit=req.limit, token=token)
    if kind == "compromised-check":
        return netapi_service.compromised_check(req.value, token=token)
    raise HTTPException(status_code=400, detail=f"Unknown NetAPI lookup kind: {kind}")


@app.get("/api/netapi/cve/{cve_id}")
def netapi_cve_activity(cve_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Exact CVE honeypot exploitation activity correlated from cached NetAPI feeds."""
    import netapi_service
    return netapi_service.get_cve_honeypot_activity(cve_id)


@app.get("/api/netapi/malware")
def netapi_malware_activity(name: str = "", aliases: str = "", current_user: Dict[str, Any] = Depends(get_current_user)):
    """Recent NetAPI honeypot activity matching an existing malware family name and aliases."""
    import netapi_service
    alias_list = [a.strip() for a in (aliases or "").split(",") if a.strip()]
    return netapi_service.get_malware_honeypot_activity(name, alias_list)


@app.post("/api/netapi/bulk-match")
def netapi_bulk_match(req: NetApiBulkMatchRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Bulk match case/registry IOCs against locally cached NetAPI feeds (no network I/O)."""
    import netapi_service
    if len(req.iocs) > 1000:
        raise HTTPException(status_code=400, detail="At most 1,000 IOCs per bulk match request.")
    return netapi_service.bulk_match_iocs(req.iocs)


@app.post("/api/feeds/export")
def feeds_export(req: FeedExportRequest, tip_key: str = Depends(_tip_key), current_user: Dict[str, Any] = Depends(get_current_user)):
    from feed_manager import export_feed_csv, get_feed_list

    feed_ids = list(dict.fromkeys(req.feed_ids))
    if not feed_ids or len(feed_ids) > 500:
        raise HTTPException(status_code=400, detail="Select between 1 and 500 feeds.")
    sources = {source["id"]: source for source in get_feed_list(tip_key)}
    for feed_id in feed_ids:
        source = sources.get(feed_id)
        if source is None:
            raise HTTPException(status_code=404, detail="A selected feed no longer exists.")
        if source["status"] == "not-configured":
            raise HTTPException(status_code=403, detail=source["locked_reason"])
        if source.get("export_blocked"):
            raise HTTPException(status_code=403, detail=f"{source['name']} cannot be downloaded. {source['export_blocked']}")
        if not source["record_count"]:
            raise HTTPException(status_code=409, detail=f"{source['name']} has no cached indicators yet.")

    return StreamingResponse(
        export_feed_csv(feed_ids), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="mantis-data-feeds.csv"', "Cache-Control": "no-store"},
    )

# Below every refresh with a name of its own: the first route that fits an address answers.
@app.post("/api/feeds/{feed_id}/refresh")
async def feeds_single_refresh(
    feed_id: str,
    force: bool = True,
    admin: Dict[str, Any] = Depends(require_admin_user),
):
    import feed_intel
    res = await asyncio.to_thread(feed_intel.refresh_single_feed, feed_id[:100], force)
    if not res.get("ok"):
        raise HTTPException(status_code=int(res.get("status") or 400), detail=res.get("reason", "Refresh failed"))
    return res


@app.get("/api/feeds/status")
def feeds_status(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Compact feed health for Settings (no new page)."""
    import feed_intel as _fi
    import phish_feeds as _pf
    try:
        out = _fi.feed_status()
    except Exception:
        logger.exception("The feed status could not be read")
        out = {"sources": [], "error": "The feed status could not be read."}
    try:
        op = _pf.feed_status()
        out["openphish"] = {
            "count": op.get("count", 0),
            "feed_timestamp": op.get("feed_timestamp", ""),
            "stale": op.get("stale", True), "health": op.get("health", {})}
    except Exception:
        pass
    return out

# Deployment mode note: this deployment mode stores API credentials in the
# browser (localStorage). Use only on trusted/local deployments.
# CORS is configurable via environment variables; a wildcard default is only
# used when explicitly enabled for local development.
def _cors_origins() -> list:
    allow_all = _mantis_env("MANTIS_ALLOW_ALL_CORS", "IOCINTEL_ALLOW_ALL_CORS", default="false")
    if allow_all.lower() in {"1", "true", "yes"}:
        return ["*"]
    raw = _mantis_env("MANTIS_ALLOWED_ORIGINS", "IOCINTEL_ALLOWED_ORIGINS").strip()
    if raw:
        return [o.strip() for o in raw.split(",") if o.strip()]
    return [
        "http://localhost",
        "http://127.0.0.1",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://localhost:9999",
        "http://127.0.0.1:9999",
    ]

from fastapi.middleware.gzip import GZipMiddleware

app.add_middleware(GZipMiddleware, minimum_size=1024)


@app.middleware("http")
async def _mantis_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=[
        "Content-Disposition",
        "X-VT-Failed-Samples", "X-VT-Succeeded-Count",
        "X-Failed-Samples", "X-Succeeded-Count",
    ],
)

@app.middleware("http")
async def no_cache_static_middleware(request, call_next):
    response = await call_next(request)
    path = request.url.path.lower()
    if path.endswith((".js", ".css", ".html")) or path == "/":
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

app.include_router(agent_tools_router)

from opendir_routes import router as opendir_router  # noqa: E402
app.include_router(opendir_router)
from evidence_routes import router as evidence_router  # noqa: E402
app.include_router(evidence_router)
import discord_c2_routes  # noqa: E402
app.include_router(discord_c2_routes.build_router(get_current_user, require_admin_user))
from threat_hunting_library_routes import router as hunting_library_router  # noqa: E402
app.include_router(hunting_library_router)

# Basic input validation for lazy detail endpoints: accept legitimate
# provider IDs while rejecting empty strings, newlines and URL fragments.
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,128}$")
_HEX_ID_RE = re.compile(r"^[A-Fa-f0-9]{1,64}$")
_RWLIVE_VICTIM_ID_RE = re.compile(r"^[A-Za-z0-9+/_=-]{1,256}$")
_RWLIVE_IOC_TYPE_RE = re.compile(r"^(|md5|sha1|sha256|hash|ip|domain|url|email|btc)$")
_TWEET_ID_RE = re.compile(r"^[0-9]{1,20}$")
_X_HANDLE_RE = re.compile(r"^[A-Za-z0-9_]{1,15}$")

def _require_id(value: str, label: str, pattern=None) -> str:
    v = (value or "").strip()
    if not v or "\n" in v or "\r" in v:
        raise HTTPException(status_code=400, detail=f"Invalid {label}.")
    if pattern is not None and not pattern.match(v):
        raise HTTPException(status_code=400, detail=f"Invalid {label}.")
    return v


def _intel_or_500(label: str, fn, *args, **kwargs):
    """Run an intel fan-out; upstream crashes become a generic 500.

    Tracebacks are logged server-side only — never returned to clients."""
    try:
        return fn(*args, **kwargs)
    except HTTPException:
        raise
    except Exception as e:
        import requests
        if isinstance(e, requests.exceptions.HTTPError) and e.response is not None and e.response.status_code == 429:
            logger.warning("%s rate limited (429)", label)
            raise HTTPException(status_code=429, detail=f"{label} rate limit exceeded.")
        logger.exception("%s intel query failed", label)
        raise HTTPException(status_code=500, detail="Internal Server Error")

class IntelRequest(BaseModel):
    indicator: str
    vt_key: str = ""
    abusech_key: str = ""
    otx_key: str = ""
    triage_key: str = ""
    tip_key: str = ""
    rwlive_key: str = ""
    ransomlook_key: str = ""
    threatbook_key: str = ""
    silentpush_key: str = ""
    driftnet_key: str = ""
    urlscan_key: str = ""
    ha_key: str = ""
    malshare_key: str = ""
    shodan_key: str = ""
    censys_key: str = ""
    etugen_key: str = ""
    zoomeye_key: str = ""
    pulsedive_key: str = ""
    fofa_key: str = ""
    validin_key: str = ""
    netlas_key: str = ""
    github_key: str = ""
    dnsdumpster_key: str = ""
    mnemonic_key: str = ""
    greynoise_key: str = ""
    leakix_key: str = ""
    phishstats_key: str = ""
    misp_url: str = ""
    misp_key: str = ""
    misp_verify_ssl: bool = True

    abuseipdb_key: str = ""
    threatcluster_key: str = ""
    netapi_key: str = ""
    sources: list = Field(default_factory=list)  # empty = all sources
    github_repos: list = Field(default_factory=list)


# The Settings UI saves a key under the id of its input element, which is the
# short name for some providers ("vt-key" -> "vt"), while the query layer asks
# for the long one ("virustotal"). Without these aliases a key typed into
# Settings was stored but never used.
USER_KEY_ALIASES = {
    "virustotal": ("vt",),
    "hybrid_analysis": ("ha",),
    "ransomware_live": ("rwlive",),
    "misp": ("misp_key",),
    "twitter": ("x_official",),
}


def _stored_key(user_keys: Dict[str, str], provider: str) -> str:
    """Look a provider key up under its canonical id, then its UI aliases."""
    for name in (provider,) + USER_KEY_ALIASES.get(provider, ()):
        value = (user_keys.get(name) or "").strip()
        if value:
            return value
    return ""


def _analyst_key(given: str, user: Dict[str, Any], provider: str) -> str:
    """The key of the request, else the key that this analyst saved."""
    if (given or "").strip():
        return given.strip()
    try:
        return _stored_key(auth_service.get_all_user_api_keys(user["id"], mask=False), provider)
    except Exception as e:
        logger.warning("Saved keys were not available for %s: %s", provider, type(e).__name__)
        return ""


INTEL_KEY_FIELDS = {
    # Field on IntelRequest -> provider id used by the key vault.
    "vt_key": "virustotal",
    "shodan_key": "shodan",
    "censys_key": "censys",
    "otx_key": "otx",
    "urlscan_key": "urlscan",
    "abuseipdb_key": "abuseipdb",
    "threatcluster_key": "threatcluster",
    "greynoise_key": "greynoise",
    "fofa_key": "fofa",
    "zoomeye_key": "zoomeye",
    "validin_key": "validin",
    "netlas_key": "netlas",
    "etugen_key": "etugen",
    "pulsedive_key": "pulsedive",
    "silentpush_key": "silentpush",
    "driftnet_key": "driftnet",
    "leakix_key": "leakix",
    "phishstats_key": "phishstats",
    "github_key": "github",
    "triage_key": "triage",
    "ha_key": "hybrid_analysis",
    "malshare_key": "malshare",
    "rwlive_key": "ransomware_live",
    "threatbook_key": "threatbook",
    "misp_key": "misp",
    "dnsdumpster_key": "dnsdumpster",
    "tip_key": "tip",
    "abusech_key": "abusech",
    "ransomlook_key": "ransomlook",
    "mnemonic_key": "mnemonic",
    "netapi_key": "netapi",
}


def _key_status(user: Dict[str, Any], given: Optional[Dict[str, str]] = None) -> Dict[str, Dict[str, Any]]:
    """Which key a lookup of this analyst would use for each provider: the key of the browser, of the account or of the server.

    Holds no key values and sends no request. It says that a key is available, not what the provider allows with it."""
    try:
        saved = auth_service.get_all_user_api_keys(user["id"], mask=False)
    except Exception as e:
        logger.warning("Saved keys were not available: %s", type(e).__name__)
        saved = {}
    ids = {m["key"] for m in intel_query.SOURCE_CAPABILITIES.values() if m.get("key")} | {"twitter", "x_official", "leaklookup", "nvd", "vulncheck"}
    out = {}
    for key_id in sorted(ids):
        vault = INTEL_KEY_FIELDS.get(f"{key_id}_key")
        names = (vault, *USER_KEY_ALIASES.get(vault, ())) if vault else (key_id, key_id.replace("_", "-"))
        browser = str((given or {}).get(key_id) or "").strip()
        account = next((saved[n].strip() for n in names if (saved.get(n) or "").strip()), "")
        server = intel_query.provider_server_key(key_id)
        key = browser or account or server
        unreadable = not account and any(n in saved for n in names)
        status = "unreadable_key" if not key and unreadable else "missing_key" if not key else "missing_config" if key_id == "censys" and not intel_query._censys_org_id(browser or account) else "ready"
        out[key_id] = {"status": status, "source": "browser" if browser else "account" if account else "server" if server else None,
                       "account": bool(account), "server": bool(server), "unreadable": unreadable, "note": intel_query.key_note(key_id, key)}
    import enterprise_providers
    for row in enterprise_providers.status(user["id"]):
        if row["provider"] != "gti" and row["group"] in ("intelligence", "infrastructure"):  # the others are not in IOC Search
            out[row["provider"]] = {"status": "ready" if row["configured"] else "missing_key", "source": {"personal": "account", "shared": "server"}.get(row["source"]), "account": row["personal"], "server": row["source"] == "shared", "unreadable": False, "note": None}
    return out


def _lookup(req: IntelRequest, user: Dict[str, Any], results: Any) -> Any:
    """Keeps what the providers said about the keys of this lookup, for the key status."""
    try:
        intel_query.note_lookup_keys(results, {field[:-4]: getattr(req, field, "") or "" for field in INTEL_KEY_FIELDS})
    except Exception as e:
        logger.warning("The key status was not updated: %s", type(e).__name__)
    import enterprise_gti
    enterprise_gti.claim(results, user, getattr(req, "vt_key", "") or "")  # a keyword search has no VirusTotal key
    return results


def _populate_user_keys(req: IntelRequest, user_id: str) -> IntelRequest:
    """Inject current user's encrypted personal API keys if not supplied in request."""
    try:
        user_keys = auth_service.get_all_user_api_keys(user_id, mask=False)
        for field, prov in INTEL_KEY_FIELDS.items():
            if getattr(req, field, None):
                continue  # an explicit request value always wins
            value = _stored_key(user_keys, prov)
            if value:
                setattr(req, field, value)
    except Exception as e:
        logger.warning("Saved keys were not available: %s", type(e).__name__)
    import enterprise_gti
    enterprise_gti.allow(user_id, getattr(req, "vt_key", "") or "")
    return req


class VTSampleDownloadRequest(BaseModel):
    file_hash: str
    vt_key: str = ""


class VTSampleZipRequest(BaseModel):
    hashes: List[str]
    vt_key: str = ""
    password: str = "infected"
    request_id: str = Field(default="", max_length=64)


class SampleRequest(BaseModel):
    provider: Literal["virustotal", "malwarebazaar"]
    file_hash: str
    api_key: str = ""


class SampleLookupRequest(BaseModel):
    provider: Literal["virustotal", "malwarebazaar", "malshare"]
    file_hash: str
    api_key: str = ""


class SampleQuotaRequest(BaseModel):
    provider: Literal["malshare"]
    api_key: str = ""


class SampleZipRequest(BaseModel):
    provider: Literal["virustotal", "malwarebazaar"]
    hashes: List[str]
    api_key: str = ""
    password: str = "infected"
    request_id: str = Field(default="", max_length=64)


class AiChatRequest(BaseModel):
    messages: list = Field(default_factory=list)
    page_context: dict = Field(default_factory=dict)
    operation: str = "chat"


class AiToolRequest(BaseModel):
    tool: str
    arguments: dict = Field(default_factory=dict)
    reason: str = ""
    page: str = ""


class AiAgentStartRequest(BaseModel):
    page_context: dict = Field(default_factory=dict)
    goal: str = ""
    limits: dict = Field(default_factory=dict)


class AiAgentNextRequest(BaseModel):
    agent_run_id: str
    latest_context: dict = Field(default_factory=dict)
    last_status: str = ""
    last_error: str = ""


class AiAgentStopRequest(BaseModel):
    agent_run_id: str
    reason: str = "Analyst requested stop."


class AiCaseSyncRequest(BaseModel):
    case_id: str = ""
    page_context: dict = Field(default_factory=dict)
    note: str = ""
    selected_sources: list = Field(default_factory=list)


class AiCaseStepRequest(BaseModel):
    case_id: str = ""
    page_context: dict = Field(default_factory=dict)
    selected_sources: list = Field(default_factory=list)


class AiCaseRunNextRequest(BaseModel):
    case_id: str = ""
    page_context: dict = Field(default_factory=dict)
    selected_sources: list = Field(default_factory=list)
    keys: dict = Field(default_factory=dict)
    github_repos: list = Field(default_factory=list)
    max_sources: int = 1


class AiCaseAutoRunRequest(BaseModel):
    case_id: str = ""
    page_context: dict = Field(default_factory=dict)
    selected_sources: list = Field(default_factory=list)
    keys: dict = Field(default_factory=dict)
    github_repos: list = Field(default_factory=list)
    max_steps: int = 3


class AiCorrelationRequest(BaseModel):
    correlation_id: str = ""
    entities: list = Field(default_factory=list)


class AiCorrelationMarkRequest(BaseModel):
    correlation_id: str
    evidence_id: str
    mark: str = ""
    note: str = ""


class AiAttributionRequest(BaseModel):
    attribution_id: str = ""
    activity: dict = Field(default_factory=dict)
    candidate_names: list = Field(default_factory=list)
    candidates: list = Field(default_factory=list)
    limit: int = 10


class AiYaraRequest(BaseModel):
    source: str = ""
    validation: dict = Field(default_factory=dict)
    test_result: dict = Field(default_factory=dict)
    max_iterations: int = 5


class TodaysIntelRequest(BaseModel):
    rwlive_key: str = ""
    abusech_key: str = ""
    urlscan_key: str = ""
    github_key: str = ""
    vt_key: str = ""
    greynoise_key: str = ""
    shodan_key: str = ""
    censys_key: str = ""
    otx_key: str = ""
    limit: int = 12
    keyword: str = ""
    range: str = "today"
    source_type: str = ""
    severity: str = ""
    group: str = ""
    country: str = ""
    region: str = ""
    sector: str = ""
    refresh: bool = False
    local_refresh: bool = False
    snapshot: dict = Field(default_factory=dict)


class XMonitorRequest(BaseModel):
    id: str = ""
    username: str = ""
    display_name: str = ""
    notes: str = ""
    tags: list | str = Field(default_factory=list)
    enabled: bool = True
    interval_minutes: int = 60
    delete_posts: bool = False
    twitter_key: str = ""
    x_official_key: str = ""
    provider: str = ""
    q: str = ""
    account: str = ""
    category: str = "all"
    entity: str = ""
    range: str = "7d"
    start_date: str = ""
    end_date: str = ""
    sort: str = "newest"
    page: int = 1
    page_size: int = 36
    max_accounts: int = 12
    accounts_per_batch: int = 0
    mode: str = "monitor"


class TweetFeedRequest(BaseModel):
    value: str = ""
    range: str = "today"
    ioc_type: str = ""
    tag: str = ""
    user: str = ""
    limit: int = 50


def _ai_user_ctx(current_user: Optional[Dict[str, Any]]) -> tuple:
    from ai_providers import storage as _ap_storage
    return _ap_storage.resolve_scope_id(current_user), _ap_storage.is_admin_user(current_user)


def _raise_ai_http_error(exc: Exception, default_prefix: str = "AI operation failed") -> None:
    if isinstance(exc, ai_mod.AISecurityError):
        raise HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, ai_mod.AIAuthError):
        # Not 401: the frontend treats that as an expired MANTIS session and signs the user out.
        raise HTTPException(status_code=502, detail=str(exc))
    if isinstance(exc, ai_mod.AIRateLimitError):
        raise HTTPException(status_code=429, detail=str(exc))
    if isinstance(exc, ai_mod.AITimeoutError) or isinstance(exc, TimeoutError):
        raise HTTPException(status_code=504, detail=str(exc))
    if isinstance(exc, ai_mod.AICancelledError):
        raise HTTPException(status_code=499, detail=str(exc))
    if isinstance(exc, ai_mod.AIUnavailable) or isinstance(exc, ValueError):
        raise HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, ai_mod.AIProviderError):
        raise HTTPException(status_code=502, detail=str(exc))
    raise HTTPException(status_code=500, detail=f"{default_prefix}: {str(exc)}")


@app.get("/api/ai/settings")
def ai_settings_get(current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    return ai_mod.get_settings(mask=True, scope_id=scope_id, is_admin=is_admin)


@app.get("/api/ai/availability")
def ai_availability_get(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Whether AI features can run. Reads saved state only; never contacts the provider."""
    scope_id, is_admin = _ai_user_ctx(current_user)
    return ai_mod.get_availability(scope_id, is_admin=is_admin)


@app.post("/api/ai/settings")
def ai_settings_save(req: dict, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.save_settings(req or {}, scope_id=scope_id, is_admin=is_admin)
    except Exception as e:
        if not isinstance(e, (ValueError, ai_mod.AISecurityError, ai_mod.AIUnavailable)):
            logger.exception("MANTIS AI settings save failed")
        _raise_ai_http_error(e, "MANTIS AI settings save failed")


@app.post("/api/ai/credentials/clear")
def ai_credentials_clear(req: Optional[dict] = None, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    body = req or {}
    provider = str(body.get("provider") or "").strip()
    profile_name = str(body.get("profile") or "mantis_ai").strip()
    if profile_name not in ("mantis_ai", "binary_lab"):
        raise HTTPException(status_code=400, detail="Invalid AI profile name.")
    if not provider:
        raise HTTPException(status_code=400, detail="Provider is required.")
    try:
        return ai_mod.clear_provider_api_key(provider, scope_id=scope_id, is_admin=is_admin, profile_name=profile_name)
    except Exception as e:
        _raise_ai_http_error(e, "Failed to clear credential")


@app.post("/api/ai/models/discover")
def ai_models_discover(req: Optional[dict] = None, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.discover_provider_models(req or {}, scope_id=scope_id, is_admin=is_admin)
    except Exception as e:
        _raise_ai_http_error(e, "Model discovery failed")


@app.post("/api/ai/test")
def ai_test_connection(req: Optional[dict] = None, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.test_connection(req or None, scope_id=scope_id, is_admin=is_admin)
    except Exception as e:
        if not isinstance(e, (ValueError, ai_mod.AIUnavailable, ai_mod.AIAuthError, ai_mod.AIRateLimitError, ai_mod.AISecurityError, ai_mod.AIProviderError, TimeoutError)):
            logger.exception("AI test connection failed")
        _raise_ai_http_error(e, "AI connection test failed")


@app.get("/api/ai/detect-exe")
def ai_detect_exe(
    provider: str = "antigravity",
    path: str = "",
    include_version: bool = False,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    _, is_admin = _ai_user_ctx(current_user)
    if deployment_config.is_server_mode() and not is_admin:
        raise HTTPException(status_code=403, detail="CLI executable detection requires administrator privileges in Team Server mode.")
    res = ai_mod.validate_cli_executable(provider, custom_path=path, include_version=include_version)
    return {
        "found": bool(res.get("executable_found")),
        "executable_found": bool(res.get("executable_found")),
        "path": res.get("path", ""),
        "detected_path": res.get("detected_path", ""),
        "source": res.get("source", ""),
        "version": res.get("version", ""),
        "error": res.get("error", ""),
        "provider": res.get("provider", provider),
    }


def _resolve_oauth_profile(profile: str) -> str:
    p = str(profile or "mantis_ai").strip().lower()
    return "binary_lab" if p == "binary_lab" else "mantis_ai"


@app.get("/api/ai/oauth/status")
@app.get("/api/ai/sso/status")
def ai_sso_status(
    provider: str = "chatgpt_oauth",
    profile: str = "mantis_ai",
    path: str = "",
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    scope_id, is_admin = _ai_user_ctx(current_user)
    canonical = ai_mod.resolve_provider_id(provider or "chatgpt_oauth", strict=False) or provider
    spec = ai_mod.get_provider_spec(canonical, strict=False)
    if spec and spec.requires_executable and deployment_config.is_server_mode() and not is_admin:
        raise HTTPException(status_code=403, detail="CLI status check requires administrator privileges in Team Server mode.")
    return ai_mod.get_sso_status(
        canonical,
        scope_id=scope_id,
        profile_name=_resolve_oauth_profile(profile),
        custom_path=path,
    )


@app.post("/api/ai/oauth/connect")
@app.post("/api/ai/sso/signin")
async def ai_sso_signin(req: Optional[dict] = None, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, _ = _ai_user_ctx(current_user)
    req = req or {}
    canonical = ai_mod.resolve_provider_id(req.get("provider") or "chatgpt_oauth", strict=False)
    profile_name = _resolve_oauth_profile(req.get("profile") or "mantis_ai")
    if canonical == "chatgpt_oauth":
        unsupported = ai_mod.sso_signin_unsupported_reason()
        if unsupported:
            raise HTTPException(status_code=400, detail=unsupported)
        try:
            res = await asyncio.to_thread(
                ai_mod.sign_in_chatgpt,
                180,
                scope_id=scope_id,
                profile_name=profile_name,
            )
            return {"ok": True, "data": res}
        except Exception as e:
            logger.exception("ChatGPT OAuth sign-in failed")
            _raise_ai_http_error(e, "ChatGPT OAuth sign-in failed")
    raise HTTPException(status_code=400, detail=f"Direct OAuth sign-in is not supported for provider '{req.get('provider')}'")


@app.post("/api/ai/oauth/disconnect")
@app.post("/api/ai/sso/signout")
def ai_sso_signout(req: Optional[dict] = None, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, _ = _ai_user_ctx(current_user)
    req = req or {}
    canonical = ai_mod.resolve_provider_id(req.get("provider") or "chatgpt_oauth", strict=False)
    profile_name = _resolve_oauth_profile(req.get("profile") or "mantis_ai")
    if canonical == "chatgpt_oauth":
        return ai_mod.sign_out_chatgpt(scope_id=scope_id, profile_name=profile_name)
    return {"ok": True, "connected": False, "signed_in": False}


def _todays_server_keys() -> Dict[str, str]:
    """Keys that the administrator shares, for the daily briefing of a Team Server. Everybody reads it, so personal keys are never used."""
    shared = intel_query.provider_server_key
    return {
        "rwlive_key": "",  # ransomware_intel asks for the shared key and knows whether its records may be saved
        "abusech_key": shared("abusech", ("ABUSECH_API_KEY",)),
        "github_key": shared("github", ("GITHUB_TOKEN", "GITHUB_API_TOKEN", "GITHUB_API_KEY")),
        "vt_key": shared("vt"),
        "greynoise_key": shared("greynoise", ("GREYNOISE_API_KEY",)),
        "otx_key": shared("otx", ("OTX_API_KEY",)),
    }


def _todays_intelligence_view(req: "TodaysIntelRequest", refresh_local: bool = False):
    """The stored briefing for the requested period and filters. It asks no external intelligence source."""
    return daily_briefing.view(
        {name: getattr(req, name) for name in ("keyword", "range", "source_type", "severity", "group", "country", "region", "sector")},
        limit=max(5, min(int(req.limit or 12), 40)),
        refresh_local=refresh_local,
    )


@app.post("/api/todays-intelligence")
def todays_intelligence(req: TodaysIntelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Answers from the stored briefing. A collection starts in the background when today has none or `refresh` is set."""
    server_mode = deployment_config.is_server_mode()
    if server_mode and req.refresh:
        require_admin_user(current_user)
    keys = _todays_server_keys() if server_mode else {
        name: (getattr(req, name) or "").strip()
        for name in ("rwlive_key", "abusech_key", "github_key", "vt_key", "greynoise_key", "otx_key")
    }
    ransomware_intel_mod.access(keys["rwlive_key"])  # a workstation remembers the key that its browser sent
    try:
        if req.local_refresh and not req.refresh:
            daily_briefing.invalidate_views()
            started = False
        else:
            started = daily_briefing.ensure(keys, force=req.refresh)
        result = _todays_intelligence_view(req, refresh_local=bool(req.local_refresh and not req.refresh))
        return {**(result or {"pending": True}), "briefing": {**daily_briefing.status(), "started": started}}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Today's Intelligence failed")
        raise HTTPException(status_code=500, detail="Today's Intelligence could not be loaded. Details are in the MANTIS log.")


@app.get("/api/todays-intelligence/status")
def todays_intelligence_status(current_user: Dict[str, Any] = Depends(get_current_user)):
    return daily_briefing.status()


def _todays_ai_snapshot(req: "TodaysIntelRequest"):
    """Always ground AI Brief and AI Report on the authorized server-stored briefing, never client-supplied snapshot."""
    snapshot = _todays_intelligence_view(req)
    if not snapshot:
        raise HTTPException(status_code=409, detail="No intelligence has been collected yet. Open Today's Intelligence first.")
    return snapshot


@app.post("/api/todays-intelligence/ai-brief")
def todays_intelligence_ai_brief(req: TodaysIntelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        ai_mod.require_available(ai_mod._settings_raw(scope_id=scope_id), is_admin=is_admin)
        snapshot = _todays_ai_snapshot(req)
        return todays_intel_mod.ai_brief(snapshot, scope_id=scope_id)
    except ai_mod.AIUnavailable as e:
        raise HTTPException(status_code=400, detail=str(e))
    except TimeoutError as e:
        raise HTTPException(status_code=504, detail=str(e))
    except ai_mod.AIProviderError as e:
        raise HTTPException(status_code=502, detail=str(e))
    except HTTPException:
        raise
    except Exception:
        logger.exception("Today's Intelligence AI brief failed")
        raise HTTPException(status_code=500, detail="Today's Intelligence AI brief failed. Check backend logs for diagnostics.")


@app.post("/api/todays-intelligence/ai-report")
def todays_intelligence_ai_report(req: TodaysIntelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        ai_mod.require_available(ai_mod._settings_raw(scope_id=scope_id), is_admin=is_admin)
        snapshot = _todays_ai_snapshot(req)
        return todays_intel_mod.ai_report(snapshot, scope_id=scope_id)
    except ai_mod.AIUnavailable as e:
        raise HTTPException(status_code=400, detail=str(e))
    except TimeoutError as e:
        raise HTTPException(status_code=504, detail=str(e))
    except ai_mod.AIProviderError as e:
        raise HTTPException(status_code=502, detail=str(e))
    except HTTPException:
        raise
    except Exception:
        logger.exception("Today's Intelligence AI report failed")
        raise HTTPException(status_code=500, detail="Today's Intelligence AI report failed. Check backend logs for diagnostics.")


@app.post("/api/tweetfeed/ioc")
def tweetfeed_ioc(req: TweetFeedRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return tweetfeed_mod.ioc_lookup(req.value)
    except Exception:
        logger.exception("TweetFeed IOC lookup failed")
        raise HTTPException(status_code=500, detail="The TweetFeed lookup failed. The server log has the details.")


@app.post("/api/tweetfeed/feed")
def tweetfeed_feed(req: TweetFeedRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return tweetfeed_mod.feed(
            range_mode=req.range,
            ioc_type=req.ioc_type,
            tag=req.tag,
            user=req.user,
            limit=max(1, min(int(req.limit or 50), 500)),
        )
    except Exception:
        logger.exception("TweetFeed feed failed")
        raise HTTPException(status_code=500, detail="The TweetFeed feed failed. The server log has the details.")


@app.get("/api/tweetfeed/status")
def tweetfeed_status(current_user: Dict[str, Any] = Depends(get_current_user)):
    return tweetfeed_mod.status()


@app.get("/api/tweetfeed/counts")
def tweetfeed_counts(current_user: Dict[str, Any] = Depends(get_current_user)):
    return tweetfeed_mod.counts()


@app.get("/api/tweetfeed/trends")
def tweetfeed_trends(current_user: Dict[str, Any] = Depends(get_current_user)):
    return tweetfeed_mod.trends()


@app.get("/api/tweetfeed/contributors")
def tweetfeed_contributors(range: str = "today", limit: int = 8, current_user: Dict[str, Any] = Depends(get_current_user)):
    return tweetfeed_mod.contributors(range_mode=range, limit=max(1, min(int(limit or 8), 50)))


@app.get("/api/tweetfeed/campaigns")
def tweetfeed_campaigns(limit: int = 12, current_user: Dict[str, Any] = Depends(get_current_user)):
    return tweetfeed_mod.campaigns(limit=max(1, min(int(limit or 12), 100)))


def _x_monitor_payload(req: XMonitorRequest) -> dict:
    return {
        "q": req.q,
        "account": req.account,
        "category": req.category,
        "entity": req.entity,
        "range": req.range,
        "start_date": req.start_date,
        "end_date": req.end_date,
        "sort": req.sort,
        "page": req.page,
        "page_size": req.page_size,
    }


@app.post("/api/x-monitor/dashboard")
def x_monitor_dashboard(req: XMonitorRequest):
    try:
        return x_monitor_mod.dashboard(_x_monitor_payload(req))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("X Monitor dashboard failed")
        raise HTTPException(status_code=500, detail="The timeline could not be read. See the server log.")


@app.get("/api/x-monitor/media/{name}")
def x_monitor_media(name: str):
    """A picture from the local media folder. Nothing is loaded from X."""
    return _cached_image(x_monitor_mod.local_image(name))


@app.post("/api/x-monitor/labels")
def x_monitor_update_labels(admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return x_monitor_mod.update_labels()
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Exception:
        logger.exception("X Monitor label update failed")
        raise HTTPException(status_code=500, detail="The labels were not changed. See the server log.")


@app.get("/api/x-monitor/run")
def x_monitor_run():
    """Progress of the running collection. Empty when none is running."""
    return x_monitor_mod.collection_run()


@app.get("/api/x-monitor/accounts")
def x_monitor_accounts():
    try:
        return x_monitor_mod.list_accounts()
    except Exception:
        logger.exception("X Monitor accounts failed")
        raise HTTPException(status_code=500, detail="The accounts could not be read. See the server log.")


@app.post("/api/x-monitor/accounts")
def x_monitor_add_account(req: XMonitorRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return {"account": x_monitor_mod.add_account(req.dict())}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("X Monitor add account failed")
        raise HTTPException(status_code=500, detail="X Monitor add account failed.")


@app.post("/api/x-monitor/accounts/update")
def x_monitor_update_account(req: XMonitorRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    account_id = (req.id or "").strip()
    if not account_id:
        raise HTTPException(status_code=400, detail="Account id is required.")
    try:
        return {"account": x_monitor_mod.update_account(account_id, req.dict())}
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("X Monitor update account failed")
        raise HTTPException(status_code=500, detail="X Monitor update account failed.")


@app.post("/api/x-monitor/accounts/delete")
def x_monitor_delete_account(req: XMonitorRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    account_id = (req.id or "").strip()
    if not account_id:
        raise HTTPException(status_code=400, detail="Account id is required.")
    try:
        return x_monitor_mod.delete_account(account_id, bool(req.delete_posts))
    except Exception:
        logger.exception("X Monitor delete account failed")
        raise HTTPException(status_code=500, detail="X Monitor delete account failed.")


@app.post("/api/x-monitor/refresh")
def x_monitor_refresh(req: XMonitorRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return x_monitor_mod.collect({
            "twitter_key": (req.twitter_key or "").strip(),
            "x_official_key": (req.x_official_key or "").strip(),
            "provider": (req.provider or "").strip(),
            "account_id": (req.id or "").strip(),
            "max_accounts": req.max_accounts,
            "accounts_per_batch": req.accounts_per_batch,
            "mode": req.mode,
            "range": req.range,
            "start_date": req.start_date,
            "end_date": req.end_date,
        })
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("X Monitor refresh failed")
        raise HTTPException(status_code=500, detail="The collection failed. See the server log.")


SAMPLE_HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
SAMPLE_BATCH_LIMIT = 50
SAMPLE_TOTAL_BYTES_LIMIT = 1024 * 1024 * 1024


def _require_sample_hash(file_hash: str) -> str:
    file_hash = (file_hash or "").strip()
    if not SAMPLE_HASH_RE.fullmatch(file_hash):
        raise HTTPException(status_code=400, detail="Invalid sample hash format.")
    return file_hash.lower()


def _require_vt_download_key(vt_key: str) -> str:
    api_key = intel_query._provider_key("vt", vt_key)
    if not api_key:
        raise HTTPException(status_code=401, detail="VirusTotal API key is required to download samples.")
    return api_key


class _VerifiedSample:
    def __init__(self, stream, size: int):
        self.stream = stream
        self.headers = {"Content-Length": str(size)}

    def iter_content(self, chunk_size: int):
        while chunk := self.stream.read(chunk_size):
            yield chunk

    def close(self):
        self.stream.close()


def _verify_vt_sample(response, file_hash: str):
    algorithm = {32: "md5", 40: "sha1", 64: "sha256"}[len(file_hash)]
    digest = hashlib.new(algorithm, usedforsecurity=False)
    stream = None
    verified = False
    size = 0
    try:
        stream = tempfile.TemporaryFile()
        for chunk in response.iter_content(chunk_size=1024 * 1024):
            size += len(chunk)
            if size > SAMPLE_TOTAL_BYTES_LIMIT:
                raise HTTPException(status_code=413, detail="The sample exceeds the 1 GiB safety limit.")
            digest.update(chunk)
            stream.write(chunk)
        if digest.hexdigest() != file_hash.lower():
            raise HTTPException(status_code=422, detail="Sample hash mismatch. Nothing was saved.")
        stream.seek(0)
        verified = True
        return _VerifiedSample(stream, size)
    except requests.exceptions.RequestException as exc:
        raise HTTPException(status_code=502, detail="VirusTotal sample download was interrupted.") from exc
    except OSError as exc:
        raise HTTPException(status_code=507, detail="Temporary sample storage failed.") from exc
    finally:
        response.close()
        if stream is not None and not verified:
            stream.close()


def _open_vt_sample(file_hash: str, api_key: str):
    vt_url = f"https://www.virustotal.com/api/v3/files/{file_hash}/download"
    try:
        resp = requests.get(vt_url, headers={"x-apikey": api_key}, stream=True, timeout=(10, 120))
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="VirusTotal sample download timed out.")
    except requests.exceptions.RequestException:
        logger.exception("VT sample download request failed")
        raise HTTPException(status_code=502, detail="VirusTotal sample download request failed.")

    if resp.status_code == 200:
        return _verify_vt_sample(resp, file_hash)

    resp.close()
    if resp.status_code == 401:
        raise HTTPException(status_code=401, detail="VirusTotal rejected the API key.")
    if resp.status_code == 403:
        raise HTTPException(
            status_code=403,
            detail="VirusTotal sample download requires a VT Premium / Intelligence API key with download privileges."
        )
    if resp.status_code == 404:
        raise HTTPException(status_code=404, detail=f"Sample {file_hash} was not found on VirusTotal.")
    if resp.status_code == 429:
        raise HTTPException(status_code=429, detail="VirusTotal sample download rate limit exceeded.")
    raise HTTPException(status_code=502, detail=f"VirusTotal download failed (HTTP {resp.status_code}).")


def _vt_sample_stream(file_hash: str, vt_key: str):
    file_hash = _require_sample_hash(file_hash)
    return _sample_stream(_open_vt_sample(file_hash, _require_vt_download_key(vt_key)), f"{file_hash}.bin")


def _sample_stream(resp, filename: str):
    def iterfile():
        try:
            for chunk in resp.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    yield chunk
        finally:
            resp.close()

    response_headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
    }
    content_length = resp.headers.get("Content-Length", "")
    if content_length and not resp.headers.get("Content-Encoding"):
        response_headers["Content-Length"] = content_length
    return StreamingResponse(iterfile(), media_type="application/octet-stream", headers=response_headers)


@app.post("/api/vt/download")
def download_vt_sample_post(req: VTSampleDownloadRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.vt_key = _analyst_key(req.vt_key, current_user, "virustotal")
    return _vt_sample_stream(req.file_hash, req.vt_key)


def _encrypted_sample_zip(raw_hashes: List[str], password: str, open_sample,
                          provider_slug: str, failed_header_name: str, success_header_name: str,
                          report=lambda **fields: None, extension: str = "bin"):
    """`report` receives measured progress: the finished samples and the share of the current one."""
    try:
        import pyzipper
    except ImportError:
        raise HTTPException(status_code=500, detail="Encrypted ZIP support is unavailable. Install the pyzipper dependency.")

    if password != "infected":
        raise HTTPException(status_code=400, detail='The sample archive password must be "infected".')

    hashes = []
    seen = set()
    for value in raw_hashes or []:
        file_hash = _require_sample_hash(value)
        if file_hash not in seen:
            hashes.append(file_hash)
            seen.add(file_hash)
    if not hashes:
        raise HTTPException(status_code=400, detail="At least one valid sample hash is required.")
    if len(hashes) > SAMPLE_BATCH_LIMIT:
        raise HTTPException(status_code=400, detail=f"A maximum of {SAMPLE_BATCH_LIMIT} samples can be downloaded per batch.")

    temp_dir = tempfile.mkdtemp(prefix=f"mantis-{provider_slug}-samples-")
    zip_path = os.path.join(temp_dir, f"{provider_slug}_samples.zip")
    failed = []
    succeeded = 0
    total_bytes = 0

    try:
        with pyzipper.AESZipFile(
            zip_path,
            "w",
            compression=pyzipper.ZIP_DEFLATED,
            encryption=pyzipper.WZ_AES,
        ) as archive:
            archive.setpassword(b"infected")
            archive.setencryption(pyzipper.WZ_AES, nbits=256)
            results: Dict[str, int] = {}
            for position, file_hash in enumerate(hashes):
                report(done=position, total=len(hashes), fraction=0.0, current=file_hash, results=dict(results))
                sample_path = os.path.join(temp_dir, f"{file_hash}.bin")
                try:
                    resp = open_sample(file_hash)
                except HTTPException as exc:
                    if exc.status_code in (401, 403, 429):
                        raise
                    failed.append((file_hash, exc.status_code))
                    results[file_hash] = exc.status_code
                    continue

                sample_bytes = 0
                try:
                    try:
                        declared_size = int(resp.headers.get("Content-Length", "0") or 0)
                    except ValueError:
                        declared_size = 0
                    if declared_size and total_bytes + declared_size > SAMPLE_TOTAL_BYTES_LIMIT:
                        raise HTTPException(status_code=413, detail="The sample batch exceeds the 1 GiB safety limit.")
                    with open(sample_path, "wb") as sample_file:
                        for chunk in resp.iter_content(chunk_size=1024 * 1024):
                            if not chunk:
                                continue
                            sample_bytes += len(chunk)
                            if total_bytes + sample_bytes > SAMPLE_TOTAL_BYTES_LIMIT:
                                raise HTTPException(status_code=413, detail="The sample batch exceeds the 1 GiB safety limit.")
                            sample_file.write(chunk)
                            if declared_size:
                                report(done=position, total=len(hashes), fraction=min(1.0, sample_bytes / declared_size),
                                       current=file_hash, results=dict(results))
                    archive.write(sample_path, arcname=f"{file_hash}.{extension}")
                    total_bytes += sample_bytes
                    succeeded += 1
                    results[file_hash] = 200
                except requests.exceptions.RequestException:
                    logger.exception("Sample stream interrupted for %s", file_hash)
                    failed.append((file_hash, 502))
                    results[file_hash] = 502
                finally:
                    resp.close()
                    if os.path.exists(sample_path):
                        os.remove(sample_path)

        if not succeeded:
            mismatched = any(status == 422 for _, status in failed)
            raise HTTPException(
                status_code=422 if mismatched else 404,
                detail={
                    "message": "Sample hash mismatch. Nothing was saved." if mismatched else
                    "No requested samples were available for download.",
                    "failed": failed,
                },
            )

        def iterzip():
            try:
                with open(zip_path, "rb") as archive_file:
                    while True:
                        chunk = archive_file.read(1024 * 1024)
                        if not chunk:
                            break
                        yield chunk
            finally:
                shutil.rmtree(temp_dir, ignore_errors=True)

        failed_header_value = ";".join(f"{file_hash}:{status}" for file_hash, status in failed)
        filename = time.strftime(f"{provider_slug}_samples_%Y%m%d_%H%M%S.zip")
        return StreamingResponse(
            iterzip(),
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                failed_header_name: failed_header_value,
                success_header_name: str(succeeded),
                "Content-Length": str(os.path.getsize(zip_path)),
                "X-Content-Type-Options": "nosniff",
            },
        )
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


_vt_zip_progress: Dict[str, Dict[str, Any]] = {}


@app.get("/api/vt/download/zip/progress/{request_id}")
def vt_zip_progress(request_id: str):
    """Progress of a running archive request. Empty until the first sample starts."""
    return _vt_zip_progress.get(request_id) or {}


@app.post("/api/vt/download/zip")
def download_vt_samples_zip(req: VTSampleZipRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.vt_key = _analyst_key(req.vt_key, current_user, "virustotal")
    api_key = _require_vt_download_key(req.vt_key)
    try:
        return _vt_zip_response(req, api_key)
    finally:
        _vt_zip_progress.pop(req.request_id, None)


def _vt_zip_response(req: VTSampleZipRequest, api_key: str):
    def report(**fields):
        if req.request_id:
            _vt_zip_progress[req.request_id] = fields

    return _encrypted_sample_zip(
        req.hashes,
        req.password,
        lambda file_hash: _open_vt_sample(file_hash, api_key),
        "vt",
        "X-VT-Failed-Samples",
        "X-VT-Succeeded-Count",
        report=report,
    )


# ---- Sample Downloader for every repository. The /api/vt/download routes above stay available. ----
def _repository_key(given: str, user: Dict[str, Any], repository: str) -> str:
    return _analyst_key(given, user, "abusech" if repository == "malwarebazaar" else repository)


@app.post("/api/samples/lookup")
def lookup_sample(req: SampleLookupRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Metadata for one hash. Only the hash is sent to the repository."""
    req.api_key = _repository_key(req.api_key, current_user, req.provider)
    return sample_repositories.lookup(req.provider, _require_sample_hash(req.file_hash), req.api_key)


@app.get("/api/samples/providers")
def sample_providers():
    """Whether the server has a key of its own for each repository."""
    return {"server_keys": sample_repositories.server_keys()}


@app.post("/api/samples/quota")
def sample_quota(req: SampleQuotaRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """The request quota that the repository states for this key. Runs only when the analyst asks for it."""
    req.api_key = _repository_key(req.api_key, current_user, "malshare")
    return sample_repositories.malshare_quota(req.api_key)


@app.post("/api/samples/download")
def download_sample(req: SampleRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.api_key = _repository_key(req.api_key, current_user, req.provider)
    if req.provider == "virustotal":
        return _vt_sample_stream(req.file_hash, req.api_key)
    file_hash = _require_sample_hash(req.file_hash)
    key = sample_repositories.api_key(req.provider, req.api_key)
    return _sample_stream(sample_repositories.open_bazaar_sample(file_hash, key), f"{file_hash}.zip")


@app.get("/api/samples/download/zip/progress/{request_id}")
def sample_zip_progress(request_id: str):
    return _vt_zip_progress.get(request_id) or {}


@app.post("/api/samples/download/zip")
def download_samples_zip(req: SampleZipRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """One protected archive. MalwareBazaar samples stay in their own protected archive inside it."""
    req.api_key = _repository_key(req.api_key, current_user, req.provider)
    bazaar = req.provider == "malwarebazaar"
    key = sample_repositories.api_key(req.provider, req.api_key)

    def report(**fields):
        if req.request_id:
            _vt_zip_progress[req.request_id] = fields

    try:
        return _encrypted_sample_zip(
            req.hashes, req.password,
            (lambda file_hash: sample_repositories.open_bazaar_sample(file_hash, key)) if bazaar else (lambda file_hash: _open_vt_sample(file_hash, key)),
            "malwarebazaar" if bazaar else "vt", "X-Failed-Samples", "X-Succeeded-Count", report=report, extension="zip" if bazaar else "bin",
        )
    finally:
        _vt_zip_progress.pop(req.request_id, None)


@app.post("/api/ai/chat")
def ai_chat(req: AiChatRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.chat(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except Exception as e:
        if not isinstance(e, (ai_mod.AIUnavailable, ai_mod.AIAuthError, ai_mod.AIRateLimitError, ai_mod.AIProviderError, TimeoutError)):
            logger.exception("MANTIS AI chat failed")
        _raise_ai_http_error(e, "MANTIS AI chat failed")


@app.post("/api/ai/tool/execute")
def ai_tool_execute(req: AiToolRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.execute_tool(
            req.dict(),
            scope_id=scope_id,
            is_admin=is_admin,
            actor=str(current_user.get("username") or ""),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI tool execution failed")
        raise HTTPException(status_code=500, detail="MANTIS AI tool execution failed. Check backend logs for diagnostics.")


@app.get("/api/ai/audit")
def ai_audit(limit: int = 100, admin: Dict[str, Any] = Depends(require_admin_user)):
    return ai_mod.audit_recent(limit=limit)


@app.get("/api/ai/case/sources")
def ai_case_sources():
    return ai_case_mod.source_inventory()


@app.get("/api/ai/case/list")
def ai_case_list(limit: int = 30, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.list_cases(limit=limit)
    except Exception:
        logger.exception("MANTIS AI case list failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case list failed. Check backend logs for diagnostics.")


@app.get("/api/ai/case/{case_id}")
def ai_case_get(case_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.get_case(case_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI case get failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case get failed. Check backend logs for diagnostics.")


@app.post("/api/ai/case/sync")
def ai_case_sync(req: AiCaseSyncRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.sync_case_from_context(req.page_context or {}, note=req.note or "Manual case sync.")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI case sync failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case sync failed. Check backend logs for diagnostics.")


@app.post("/api/ai/case/step")
def ai_case_step(req: AiCaseStepRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.case_step(req.dict())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI case step failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case step failed. Check backend logs for diagnostics.")


@app.post("/api/ai/case/run-next")
def ai_case_run_next(req: AiCaseRunNextRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.run_case_next_source(req.dict())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI case source execution failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case source execution failed. Check backend logs for diagnostics.")


@app.post("/api/ai/case/run-auto")
def ai_case_run_auto(req: AiCaseAutoRunRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.run_case_auto(req.dict())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI case auto-run failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case auto-run failed. Check backend logs for diagnostics.")


@app.get("/api/ai/case/{case_id}/related")
def ai_case_related(case_id: str, limit: int = 10, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.related_cases(case_id, limit=limit)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI related case lookup failed")
        raise HTTPException(status_code=500, detail="MANTIS AI related case lookup failed. Check backend logs for diagnostics.")


@app.get("/api/ai/case/{case_id}/report")
def ai_case_report(case_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.draft_case_report(case_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI case report failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case report failed. Check backend logs for diagnostics.")


@app.post("/api/ai/agent/start")
def ai_agent_start(req: AiAgentStartRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.start_agent(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except Exception as e:
        if not isinstance(e, (ai_mod.AIUnavailable, ai_mod.AIProviderError, ValueError, TimeoutError)):
            logger.exception("MANTIS AI agent start failed")
        _raise_ai_http_error(e, "MANTIS AI agent start failed")


@app.post("/api/ai/agent/next")
def ai_agent_next(req: AiAgentNextRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.agent_next(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except TimeoutError as e:
        raise HTTPException(status_code=504, detail=str(e))
    except ai_mod.AIProviderError as e:
        raise HTTPException(status_code=502, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI agent step failed")
        raise HTTPException(status_code=500, detail="MANTIS AI agent step failed. Check backend logs for diagnostics.")


@app.post("/api/ai/agent/stop")
def ai_agent_stop(req: AiAgentStopRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.stop_agent(req.agent_run_id, req.reason, scope_id=scope_id, is_admin=is_admin)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI agent stop failed")
        raise HTTPException(status_code=500, detail="MANTIS AI agent stop failed. Check backend logs for diagnostics.")


@app.get("/api/ai/agent/{agent_run_id}")
def ai_agent_status(agent_run_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    run = ai_mod.AGENT_RUNS.get(agent_run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Unknown agent run.")
    try:
        ai_mod._assert_agent_run_access(run, scope_id, is_admin)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    return ai_mod._public_agent_state(run)


@app.post("/api/ai/correlation/compare")
def ai_correlation_compare(req: AiCorrelationRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.compare_correlation(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI correlation compare failed")
        raise HTTPException(status_code=500, detail="MANTIS AI correlation compare failed. Check backend logs for diagnostics.")


@app.post("/api/ai/correlation/mark")
def ai_correlation_mark(req: AiCorrelationMarkRequest):
    try:
        return ai_mod.mark_correlation_evidence(req.dict())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI correlation mark failed")
        raise HTTPException(status_code=500, detail="MANTIS AI correlation mark failed. Check backend logs for diagnostics.")


@app.post("/api/ai/attribution/assess")
def ai_attribution_assess(req: AiAttributionRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.assess_attribution(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI attribution assessment failed")
        raise HTTPException(status_code=500, detail="MANTIS AI attribution assessment failed. Check backend logs for diagnostics.")


@app.post("/api/ai/yara/explain")
def ai_yara_explain(req: AiYaraRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.yara_explain(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI YARA explain failed")
        raise HTTPException(status_code=500, detail="MANTIS AI YARA explain failed. Check backend logs for diagnostics.")


@app.post("/api/ai/yara/analyze-error")
def ai_yara_analyze_error(req: AiYaraRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.yara_analyze_error(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI YARA error analysis failed")
        raise HTTPException(status_code=500, detail="MANTIS AI YARA error analysis failed. Check backend logs for diagnostics.")


@app.post("/api/ai/yara/suggest-fix")
def ai_yara_suggest_fix(req: AiYaraRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.yara_suggest_fix(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI YARA suggest fix failed")
        raise HTTPException(status_code=500, detail="MANTIS AI YARA suggest fix failed. Check backend logs for diagnostics.")


@app.post("/api/ai/yara/auto-fix")
def ai_yara_auto_fix(req: AiYaraRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.yara_auto_fix(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI YARA auto-fix failed")
        raise HTTPException(status_code=500, detail="MANTIS AI YARA auto-fix failed. Check backend logs for diagnostics.")


@app.post("/api/ai/yara/analyze-test")
def ai_yara_analyze_test(req: AiYaraRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.yara_analyze_test(req.dict(), scope_id=scope_id, is_admin=is_admin)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI YARA test analysis failed")
        raise HTTPException(status_code=500, detail="MANTIS AI YARA test analysis failed. Check backend logs for diagnostics.")

@app.post("/api/query/domain")
def query_domain(req: IntelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req = _populate_user_keys(req, current_user["id"])
    import ioc_text
    domain = normalize_domain(ioc_text.refang_ioc(req.indicator))
    if not is_domain(domain):
        raise HTTPException(status_code=400, detail="Invalid domain format.")
    return _lookup(req, current_user, _intel_or_500("domain", do_domain_intel, domain, req.vt_key, req.abusech_key, req.otx_key, tip_key=req.tip_key, rwlive_key=req.rwlive_key, triage_key=req.triage_key, ha_key=req.ha_key, silentpush_key=req.silentpush_key, driftnet_key=req.driftnet_key, urlscan_key=req.urlscan_key, shodan_key=req.shodan_key, censys_key=req.censys_key, etugen_key=req.etugen_key, pulsedive_key=req.pulsedive_key, fofa_key=req.fofa_key, validin_key=req.validin_key, netlas_key=req.netlas_key, zoomeye_key=req.zoomeye_key, github_key=req.github_key, dnsdumpster_key=req.dnsdumpster_key, leakix_key=req.leakix_key, phishstats_key=req.phishstats_key, misp_url=req.misp_url, misp_key=req.misp_key, misp_verify_ssl=req.misp_verify_ssl, sources=req.sources, threatcluster_key=req.threatcluster_key, netapi_key=req.netapi_key))

@app.post("/api/query/ip")
def query_ip(req: IntelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req = _populate_user_keys(req, current_user["id"])
    import ioc_text
    ip = normalize_ip(ioc_text.refang_ioc(req.indicator))
    if not is_ip(ip):
        raise HTTPException(status_code=400, detail="Invalid IP address format. Must be IPv4 or IPv6.")
    return _lookup(req, current_user, _intel_or_500("ip", do_ip_intel, ip, req.vt_key, req.abusech_key, req.otx_key, tip_key=req.tip_key, threatbook_key=req.threatbook_key, triage_key=req.triage_key, ha_key=req.ha_key, silentpush_key=req.silentpush_key, driftnet_key=req.driftnet_key, urlscan_key=req.urlscan_key, shodan_key=req.shodan_key, censys_key=req.censys_key, etugen_key=req.etugen_key, pulsedive_key=req.pulsedive_key, fofa_key=req.fofa_key, validin_key=req.validin_key, netlas_key=req.netlas_key, zoomeye_key=req.zoomeye_key, github_key=req.github_key, abuseipdb_key=req.abuseipdb_key, greynoise_key=req.greynoise_key, leakix_key=req.leakix_key, phishstats_key=req.phishstats_key, misp_url=req.misp_url, misp_key=req.misp_key, misp_verify_ssl=req.misp_verify_ssl, sources=req.sources, threatcluster_key=req.threatcluster_key, netapi_key=req.netapi_key))

@app.post("/api/query/url")
def query_url(req: IntelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req = _populate_user_keys(req, current_user["id"])
    import ioc_text
    url = normalize_url(ioc_text.refang_ioc(req.indicator))
    if not is_url(url):
        raise HTTPException(status_code=400, detail="Invalid URL format. Include http:// or https:// and preserve the full URL.")
    return _lookup(req, current_user, _intel_or_500("url", do_url_intel, url, req.vt_key, req.abusech_key, req.otx_key, tip_key=req.tip_key, triage_key=req.triage_key, ha_key=req.ha_key, silentpush_key=req.silentpush_key, urlscan_key=req.urlscan_key, pulsedive_key=req.pulsedive_key, github_key=req.github_key, phishstats_key=req.phishstats_key, misp_url=req.misp_url, misp_key=req.misp_key, misp_verify_ssl=req.misp_verify_ssl, sources=req.sources, netapi_key=req.netapi_key))

@app.post("/api/query/infra")
def query_infra(req: IntelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req = _populate_user_keys(req, current_user["id"])
    import ioc_text
    indicator = ioc_text.refang_ioc(req.indicator).strip()
    if not indicator:
        raise HTTPException(status_code=400, detail="Infra search query cannot be empty.")
    return _lookup(req, current_user, _intel_or_500("infra", do_infra_intel, indicator, silentpush_key=req.silentpush_key, driftnet_key=req.driftnet_key, shodan_key=req.shodan_key, censys_key=req.censys_key, etugen_key=req.etugen_key, pulsedive_key=req.pulsedive_key, fofa_key=req.fofa_key, validin_key=req.validin_key, ha_key=req.ha_key, abuseipdb_key=req.abuseipdb_key, urlscan_key=req.urlscan_key, dnsdumpster_key=req.dnsdumpster_key, greynoise_key=req.greynoise_key, netlas_key=req.netlas_key, vt_key=req.vt_key, sources=req.sources, netapi_key=req.netapi_key))


class InfraHuntRequest(IntelRequest):
    name: str = ""
    description: str = ""
    enabled: bool = True
    interval_minutes: int = 1440
    providers: list = Field(default_factory=list)
    source_ids: list = Field(default_factory=list)
    max_signals: int = 3


class InfraHuntMutationRequest(BaseModel):
    name: str = ""
    seed: str = ""
    description: str = ""
    enabled: bool = True
    interval_minutes: int = 1440
    providers: list = Field(default_factory=list)
    source_ids: list = Field(default_factory=list)


class InfraInvestigationRequest(BaseModel):
    title: str = Field(default="", max_length=160)
    notes: str = Field(default="", max_length=5000)


class InfraCaseItem(BaseModel):
    list: str
    value: str = Field(max_length=5000)
    kind: str = ""


class InfraCaseRequest(BaseModel):
    case_id: Optional[int] = None
    name: str = Field(default="", max_length=200)
    description: str = Field(default="", max_length=5000)
    note: str = Field(default="", max_length=5000)
    items: List[InfraCaseItem] = Field(min_length=1, max_length=50)


class InfraSignatureRequest(BaseModel):
    slug: str = ""
    name: str = ""
    family: str = ""
    description: str = ""
    signals: dict = Field(default_factory=dict)
    minimum_matches: int = 2
    false_positive_notes: str = ""
    enabled: bool = True


class ExposureRefreshRequest(BaseModel):
    tool_id: str
    shodan_pages: int = Field(default=1, ge=1, le=100)
    shodan_key: str = ""
    fofa_key: str = ""
    censys_key: str = ""
    zoomeye_key: str = ""
    validin_key: str = ""


class ExposureQueryRequest(BaseModel):
    provider: str
    query: str


class CatalogQueryRequest(BaseModel):
    family: str
    engine: str
    query: str
    category: str = ""
    technique: str = ""
    notes: str = ""


def _infra_hunt_keys(req: IntelRequest, user: Dict[str, Any]) -> dict:
    """The key of the request, else the saved key of this analyst, else a key of the server that analysts may use."""
    req = _populate_user_keys(req, user["id"])
    shared = infra_hunt_mod.environment_keys()
    return {field: (getattr(req, field) or "").strip() or shared.get(field, "") for field in (
        "silentpush_key", "driftnet_key", "urlscan_key", "ha_key", "shodan_key", "censys_key", "etugen_key", "zoomeye_key", "pulsedive_key",
        "fofa_key", "validin_key", "netlas_key", "abuseipdb_key", "dnsdumpster_key", "greynoise_key", "vt_key")}


def _infra_failure(what: str, exc: Exception) -> HTTPException:
    """The text of an exception can quote an address with a key. Only its type and the place in the code are logged."""
    logger.error("%s: %s\n%s", what, type(exc).__name__, "".join(traceback.format_tb(exc.__traceback__)))
    return HTTPException(status_code=500, detail=f"{what}.")


def _with_open_directories(result: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    """Adds what the same analyst already has in OpenDir Hunt about the seed. Read again for each answer and never saved with the investigation, so the rules of OpenDir Hunt always apply."""
    overview = result.get("seed_overview") or {}
    found = {"items": [], "total": 0, "restricted": 0, "status": "not_applicable"}
    if overview.get("type") in {"ip", "domain"}:
        try:
            import opendir_routes
            found = {**opendir_routes.references_for_host(overview.get("value") or "", user), "status": "complete"}
        except Exception as exc:
            logger.warning("OpenDir references: %s", type(exc).__name__)
            found["status"] = "error"
    return {**result, "local_open_directories": found}


def _infra_hunt_answer(what: str, hunt, req: InfraHuntRequest, user: Dict[str, Any]) -> Dict[str, Any]:
    try:
        res = hunt(req.indicator, keys=_infra_hunt_keys(req, user), providers=req.providers,
                   source_ids=req.source_ids or req.sources, max_signals=req.max_signals)
        try:
            import c2_hunting_catalog
            res["c2_matches"] = c2_hunting_catalog.match_seed_c2(res.get("features", {}))
        except Exception:
            res["c2_matches"] = []
        return _with_open_directories(res, user)
    except infra_hunt_mod.HuntInputError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise _infra_failure(what, exc) from None


@app.post("/api/infra-hunts/run")
def infra_hunt_run(req: InfraHuntRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # The run is saved for this analyst, so that Infra History can open it again.
    return _infra_hunt_answer("Infrastructure hunt failed", lambda seed, **options: infra_hunt_mod.run_hunt(seed, owner=current_user["id"], **options), req, current_user)


INVESTIGATION_GONE = "This investigation does not exist any more, or it belongs to another analyst."


@app.get("/api/infra-hunts/investigations")
def infra_investigations(q: str = "", saved: bool = False, type: str = "", limit: int = 25, offset: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    return infra_hunt_mod.list_investigations(current_user, q, saved, type, limit, offset)


@app.get("/api/infra-hunts/investigations/{run_id}")
def infra_investigation(run_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    result = infra_hunt_mod.get_investigation(run_id, current_user)
    if not result:
        raise HTTPException(status_code=404, detail=INVESTIGATION_GONE)
    return _with_open_directories(result, current_user)


@app.patch("/api/infra-hunts/investigations/{run_id}")
def infra_investigation_save(run_id: int, req: InfraInvestigationRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    saved = infra_hunt_mod.save_investigation(run_id, req.title, req.notes, current_user)
    if not saved:
        raise HTTPException(status_code=404, detail=INVESTIGATION_GONE)
    return saved


@app.delete("/api/infra-hunts/investigations/{run_id}")
def infra_investigation_delete(run_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    if not infra_hunt_mod.delete_investigation(run_id, current_user):
        raise HTTPException(status_code=404, detail=INVESTIGATION_GONE)
    return {"deleted": True, "id": run_id}


@app.post("/api/infra-hunts/investigations/{run_id}/case")
def infra_investigation_to_case(run_id: int, req: InfraCaseRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    import ti_cases
    is_admin = (not deployment_config.is_server_mode()) or (current_user.get("role") == "admin")
    try:
        evidence = infra_hunt_mod.case_evidence(run_id, [item.model_dump() for item in req.items], current_user)
        if evidence is None:
            raise HTTPException(status_code=404, detail=INVESTIGATION_GONE)
        return ti_cases.add_to_case(
            {"case_id": req.case_id, "name": req.name, "description": req.description},
            current_user["username"],
            req.note,
            evidence=evidence,
            is_admin=is_admin,
        )
    except ti_cases.AccessDeniedError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except infra_hunt_mod.HuntInputError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc).strip("'"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/infra-hunts/preview")
def infra_hunt_preview(req: InfraHuntRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _infra_hunt_answer("Infrastructure hunt preview failed", lambda seed, **options: infra_hunt_mod.preview_hunt(seed, owner=current_user["id"], **options), req, current_user)


@app.get("/api/infra-hunts/playbooks")
def infra_hunt_playbooks(q: str = "", engine: str = "", family: str = "", category: str = "", limit: int = 150, offset: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        import c2_hunting_catalog
        return c2_hunting_catalog.query_playbooks(q=q, engine=engine, family=family, category=category, limit=max(1, min(limit, 500)), offset=max(0, offset))
    except Exception as exc:
        raise _infra_failure("The hunting catalog could not be read", exc) from None


@app.get("/api/infra-hunts/playbooks/frameworks")
def infra_hunt_frameworks(current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        import c2_framework_profiles
        return c2_framework_profiles.list_frameworks()
    except Exception as exc:
        raise _infra_failure("The framework profiles could not be read", exc) from None


@app.get("/api/infra-hunts/playbooks/frameworks/{slug}")
def infra_hunt_framework(slug: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        import c2_framework_profiles
        profile = c2_framework_profiles.get_framework(slug)
    except Exception as exc:
        raise _infra_failure("The framework profiles could not be read", exc) from None
    if profile is None:
        raise HTTPException(status_code=404, detail="Framework profile not found")
    return profile


@app.post("/api/infra-hunts/playbooks")
def create_hunting_query(req: CatalogQueryRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    import c2_hunting_catalog
    try:
        return c2_hunting_catalog.save_query(req.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.put("/api/infra-hunts/playbooks/{query_id}")
def update_hunting_query(query_id: str, req: CatalogQueryRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    import c2_hunting_catalog
    try:
        return c2_hunting_catalog.save_query(req.model_dump(), query_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/infra-hunts/playbooks/{query_id}")
def delete_hunting_query(query_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    import c2_hunting_catalog
    try:
        return c2_hunting_catalog.delete_query(query_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/exposure-monitor")
def exposure_monitor_catalog():
    import exposure_monitor
    return exposure_monitor.catalog()


@app.post("/api/exposure-monitor/{tool_id}/queries")
def create_exposure_query(tool_id: str, req: ExposureQueryRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    import exposure_monitor
    try:
        return exposure_monitor.save_query(tool_id, req.provider, req.query)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.put("/api/exposure-monitor/{tool_id}/queries/{query_id}")
def update_exposure_query(tool_id: str, query_id: str, req: ExposureQueryRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    import exposure_monitor
    try:
        return exposure_monitor.save_query(tool_id, req.provider, req.query, query_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/exposure-monitor/{tool_id}/queries/{query_id}")
def delete_exposure_query(tool_id: str, query_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    import exposure_monitor
    try:
        return exposure_monitor.delete_query(tool_id, query_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/exposure-monitor/refresh")
def exposure_monitor_refresh(req: ExposureRefreshRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    import exposure_monitor
    try:
        return exposure_monitor.refresh(req.tool_id, {**req.model_dump(), **{f"{name}_key": _analyst_key(getattr(req, f"{name}_key"), current_user, name) for name in ("shodan", "fofa", "censys", "zoomeye", "validin")}})
    except exposure_monitor.CheckRunning as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/exposure-monitor/{tool_id}")
def exposure_monitor_detail(tool_id: str):
    import exposure_monitor
    try:
        return exposure_monitor.detail(tool_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/infra-hunts/etugen-templates")
def infra_hunt_etugen_templates(current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        import os, json
        rules_path = os.path.join(os.path.dirname(__file__), "data", "c2_hunting_rules", "etugen_rules.json")
        rules = []
        if os.path.isfile(rules_path):
            with open(rules_path, "r", encoding="utf-8") as f:
                rules = json.load(f)
        example_searches = [r for r in rules if not r.get("etugen_label")]
        labels = [r for r in rules if r.get("etugen_label")]
        return {
            "total": len(rules),
            "example_searches": example_searches,
            "labels": labels,
            "raw_labels": [r.get("etugen_label") for r in labels if r.get("etugen_label")]
        }
    except Exception as exc:
        raise _infra_failure("The Etugen templates could not be read", exc) from None


@app.get("/api/infra-hunts/providers")
def infra_hunt_providers(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Which engines this analyst can use, with an own saved key or a shared key of the server. No key is returned."""
    return infra_hunt_mod.provider_readiness(_infra_hunt_keys(InfraHuntRequest(indicator=""), current_user))


@app.get("/api/infra-hunts")
def infra_hunts_list(current_user: Dict[str, Any] = Depends(get_current_user)):
    return {"hunts": infra_hunt_mod.list_hunts(current_user), "scheduling": "disabled"}


@app.get("/api/infra-hunts/signatures")
def infra_hunt_signatures():
    return {"signatures": infra_hunt_mod.list_signature_packs()}


@app.post("/api/infra-hunts/signatures")
def infra_hunt_signature_create(req: InfraSignatureRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return {"signature": infra_hunt_mod.save_signature_pack(req.dict())}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.put("/api/infra-hunts/signatures/{pack_id}")
def infra_hunt_signature_update(pack_id: int, req: InfraSignatureRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return {"signature": infra_hunt_mod.save_signature_pack(req.dict(), pack_id=pack_id)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/infra-hunts/signatures/{pack_id}")
def infra_hunt_signature_delete(pack_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
    return infra_hunt_mod.delete_signature_pack(pack_id)


@app.post("/api/infra-hunts")
def infra_hunt_create(req: InfraHuntMutationRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return {"hunt": infra_hunt_mod.save_hunt(req.dict(), owner=current_user["id"])}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/infra-hunts/{hunt_id}")
def infra_hunt_get(hunt_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    hunt = infra_hunt_mod.get_hunt(hunt_id, current_user)
    if not hunt:
        raise HTTPException(status_code=404, detail="Infrastructure hunt not found")
    return {"hunt": hunt}


@app.put("/api/infra-hunts/{hunt_id}")
def infra_hunt_update(hunt_id: int, req: InfraHuntMutationRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    if not infra_hunt_mod.get_hunt(hunt_id, current_user):
        raise HTTPException(status_code=404, detail="Infrastructure hunt not found")
    try:
        hunt = infra_hunt_mod.save_hunt(req.dict(), hunt_id=hunt_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"hunt": hunt}


@app.delete("/api/infra-hunts/{hunt_id}")
def infra_hunt_delete(hunt_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    return infra_hunt_mod.delete_hunt(hunt_id, current_user)


@app.post("/api/infra-hunts/{hunt_id}/run")
def infra_saved_hunt_run(hunt_id: int, req: InfraHuntRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    hunt = infra_hunt_mod.get_hunt(hunt_id, current_user)
    if not hunt:
        raise HTTPException(status_code=404, detail="Infrastructure hunt not found")
    try:
        return infra_hunt_mod.run_hunt(
            hunt["seed"],
            keys=_infra_hunt_keys(req, current_user),
            providers=hunt["providers"] or req.providers,
            source_ids=hunt["source_ids"] or req.source_ids or req.sources,
            hunt_id=hunt_id,
            max_signals=req.max_signals,
            owner=current_user["id"],
        )
    except Exception as exc:
        raise _infra_failure("Infrastructure hunt failed", exc) from None


@app.get("/api/infra-hunts/runs/{run_id}")
def infra_hunt_run_get(run_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    run = infra_hunt_mod.get_run(run_id, current_user)
    if not run:
        raise HTTPException(status_code=404, detail="Infrastructure hunt run not found")
    return {"run": run}


@app.post("/api/infra-hunts/run-due")
def infra_hunts_run_due(admin: Dict[str, Any] = Depends(require_admin_user)):
    raise HTTPException(status_code=409, detail="Scheduled hunts are switched off until they have been reviewed. Run a saved hunt by hand.")


@app.post("/api/query/hash")
def query_hash(req: IntelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req = _populate_user_keys(req, current_user["id"])
    import ioc_text
    file_hash = ioc_text.refang_ioc(req.indicator).strip()
    if not is_hash(file_hash):
        raise HTTPException(status_code=400, detail="Invalid hash format. Must be MD5, SHA-1, SHA-256, SHA-512, or SHA3-384 hex.")
    return _lookup(req, current_user, _intel_or_500("hash", do_hash_intel, file_hash, req.vt_key, req.abusech_key, req.otx_key, triage_key=req.triage_key, tip_key=req.tip_key, ha_key=req.ha_key, malshare_key=req.malshare_key, silentpush_key=req.silentpush_key, driftnet_key=req.driftnet_key, pulsedive_key=req.pulsedive_key, fofa_key=req.fofa_key, validin_key=req.validin_key, urlscan_key=req.urlscan_key, github_key=req.github_key, misp_url=req.misp_url, misp_key=req.misp_key, misp_verify_ssl=req.misp_verify_ssl, sources=req.sources, github_repos=req.github_repos, threatcluster_key=req.threatcluster_key))





class VTRelationRequest(BaseModel):
    indicator: str
    type: str
    relation: str
    cursor: str = Field("", max_length=4096)
    vt_key: str = ""

class ThreatFoxDetailRequest(BaseModel):
    ioc_id: str
    abusech_key: str = ""

class AbuseIPDBReportsRequest(BaseModel):
    ip: str = ""
    abuseipdb_key: str = ""
    max_age: int = 90
    page: int = 1
    per_page: int = 25

class MalShareLimitRequest(BaseModel):
    malshare_key: str = ""

class MalShareFeedRequest(BaseModel):
    feed: str = "list"
    malshare_key: str = ""

class MalShareDownloadRequest(BaseModel):
    file_hash: str = ""
    malshare_key: str = ""
    protected: bool = False

class DNSDumpsterMoreRequest(BaseModel):
    domain: str = ""
    dnsdumpster_key: str = ""
    page: int = 2

class DNSDumpsterMapRequest(BaseModel):
    domain: str = ""
    dnsdumpster_key: str = ""

class OrklIdRequest(BaseModel):
    id: str = ""
    limit: int = 20
    offset: int = 0

class OrklSearchRequest(BaseModel):
    query: str = ""
    mode: str = "keyword"
    limit: int = 20
    offset: int = 0

@app.post("/api/vt-relation")
def vt_relation(req: VTRelationRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.vt_key = _analyst_key(req.vt_key, current_user, "virustotal")
    indicator = (req.indicator or "").strip()
    rel_type = (req.type or "").strip()
    relation = (req.relation or "").strip()
    if not indicator or not rel_type or not relation:
        raise HTTPException(status_code=400, detail="Missing indicator, type, or relation")
    for field in (indicator, rel_type, relation):
        if "\n" in field or "\r" in field:
            raise HTTPException(status_code=400, detail="Invalid vt-relation field.")
    res = query_vt_relation(indicator, rel_type, relation, req.vt_key, cursor=req.cursor)
    return res


# ============================================================================
# VIRUSTOTAL LIVEHUNT & RETROHUNT MONITORING
# ============================================================================

class VTLivehuntRulesetCreate(BaseModel):
    name: str = ""
    rules: str = ""
    enabled: bool = True
    notification_emails: list = []
    vt_key: str = ""

class VTLivehuntRulesetUpdate(BaseModel):
    name: Optional[str] = None
    rules: Optional[str] = None
    enabled: Optional[bool] = None
    notification_emails: Optional[list] = None
    vt_key: str = ""

class VTRetrohuntJobCreate(BaseModel):
    rules: str = ""
    corpus: str = "main"
    notification_emails: list = []
    vt_key: str = ""

class VTBatchDeleteRequest(BaseModel):
    ids: list = []
    vt_key: str = ""

@app.get("/api/vt/hunting/status")
def vt_hunting_status(vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.get_hunting_status(key)

@app.get("/api/vt/hunting/rulesets")
def vt_hunting_rulesets_list(limit: int = 40, cursor: Optional[str] = None, filter: Optional[str] = None, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.list_rulesets(key, limit=limit, cursor=cursor, filter_str=filter)

@app.post("/api/vt/hunting/rulesets")
def vt_hunting_ruleset_create(req: VTLivehuntRulesetCreate, x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or req.vt_key, current_user, "virustotal")
    return vt_hunting_mod.create_ruleset(key, req.name, req.rules, enabled=req.enabled, notification_emails=req.notification_emails)

@app.get("/api/vt/hunting/rulesets/{ruleset_id}")
def vt_hunting_ruleset_get(ruleset_id: str, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.get_ruleset(key, ruleset_id)

@app.patch("/api/vt/hunting/rulesets/{ruleset_id}")
def vt_hunting_ruleset_update(ruleset_id: str, req: VTLivehuntRulesetUpdate, x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or req.vt_key, current_user, "virustotal")
    return vt_hunting_mod.update_ruleset(key, ruleset_id, name=req.name, rules=req.rules, enabled=req.enabled, notification_emails=req.notification_emails)

@app.delete("/api/vt/hunting/rulesets/{ruleset_id}", tags=["Hunting & Detection"])
def vt_hunting_ruleset_delete(ruleset_id: str, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    if not key:
        raise HTTPException(status_code=400, detail="VirusTotal API key is required.")
    return vt_hunting_mod.delete_ruleset(key, ruleset_id)

@app.get("/api/vt/hunting/notifications")
def vt_hunting_notifications_list(limit: int = 40, cursor: Optional[str] = None, filter: Optional[str] = None, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.list_notifications(key, limit=limit, cursor=cursor, filter_str=filter)

@app.delete("/api/vt/hunting/notifications/{notification_id}", tags=["Hunting & Detection"])
def vt_hunting_notification_delete(notification_id: str, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    if not key:
        raise HTTPException(status_code=400, detail="VirusTotal API key is required.")
    return vt_hunting_mod.delete_notification(key, notification_id)

@app.post("/api/vt/hunting/notifications/delete-batch")
def vt_hunting_notifications_delete_batch(req: VTBatchDeleteRequest, x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or req.vt_key, current_user, "virustotal")
    return vt_hunting_mod.delete_notifications_batch(key, req.ids)

@app.get("/api/vt/hunting/notifications/{notification_id}/files")
def vt_hunting_notification_files(notification_id: str, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.get_notification_files(key, notification_id)

@app.get("/api/vt/retrohunt/jobs")
def vt_retrohunt_jobs_list(limit: int = 20, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.list_retrohunt_jobs(key, limit=limit)

@app.post("/api/vt/retrohunt/jobs")
def vt_retrohunt_job_create(req: VTRetrohuntJobCreate, x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or req.vt_key, current_user, "virustotal")
    return vt_hunting_mod.create_retrohunt_job(key, req.rules, corpus=req.corpus, notification_emails=req.notification_emails)

@app.get("/api/vt/retrohunt/jobs/{job_id}")
def vt_retrohunt_job_get(job_id: str, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.get_retrohunt_job(key, job_id)

@app.post("/api/vt/retrohunt/jobs/{job_id}/abort")
def vt_retrohunt_job_abort(job_id: str, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.abort_retrohunt_job(key, job_id)

@app.delete("/api/vt/retrohunt/jobs/{job_id}", tags=["Hunting & Detection"])
def vt_retrohunt_job_delete(job_id: str, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    if not key:
        raise HTTPException(status_code=400, detail="VirusTotal API key is required.")
    return vt_hunting_mod.delete_retrohunt_job(key, job_id)

@app.get("/api/vt/retrohunt/jobs/{job_id}/matches")
def vt_retrohunt_job_matches(job_id: str, limit: int = 40, cursor: Optional[str] = None, vt_key: str = "", x_vt_key: Optional[str] = Header(None), current_user: Dict[str, Any] = Depends(get_current_user)):
    key = _analyst_key(x_vt_key or vt_key, current_user, "virustotal")
    return vt_hunting_mod.get_retrohunt_matches(key, job_id, limit=limit, cursor=cursor)

@app.post("/api/threatfox-ioc-detail")
def threatfox_ioc_detail(req: ThreatFoxDetailRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.abusech_key = _analyst_key(req.abusech_key, current_user, "abusech")
    ioc_id = _require_id(req.ioc_id, "ThreatFox IOC ID", _SAFE_ID_RE)
    return query_threatfox_ioc(ioc_id, req.abusech_key)

@app.post("/api/abuseipdb-check")
def abuseipdb_check(req: AbuseIPDBReportsRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """One check for a reporting period that the analyst selected."""
    req.abuseipdb_key = _analyst_key(req.abuseipdb_key, current_user, "abuseipdb")
    if not is_ip((req.ip or "").strip()):
        raise HTTPException(status_code=400, detail="Invalid AbuseIPDB IP.")
    return query_abuseipdb(req.ip.strip(), req.abuseipdb_key, max_age=req.max_age)

@app.post("/api/abuseipdb-reports")
def abuseipdb_reports(req: AbuseIPDBReportsRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.abuseipdb_key = _analyst_key(req.abuseipdb_key, current_user, "abuseipdb")
    # Lazy report history with documented pagination. Read-only; the backend
    # helper only allowlists passive AbuseIPDB endpoints.
    ip = (req.ip or "").strip()
    if not ip or "\n" in ip or "\r" in ip or len(ip) > 64 or not re.match(r"^[A-Za-z0-9.:]+$", ip):
        raise HTTPException(status_code=400, detail="Invalid AbuseIPDB IP.")
    return query_abuseipdb_reports(ip, req.abuseipdb_key, max_age=req.max_age, page=req.page, per_page=req.per_page)

@app.post("/api/malshare-limit")
def malshare_limit(req: MalShareLimitRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.malshare_key = _analyst_key(req.malshare_key, current_user, "malshare")
    # Quota awareness only; never cached, never logged.
    return query_malshare_limit(req.malshare_key)

@app.post("/api/malshare-feed")
def malshare_feed(req: MalShareFeedRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.malshare_key = _analyst_key(req.malshare_key, current_user, "malshare")
    # Backend-ready recent-24h feed (list/sources/filenames). Manual use only,
    # never called during normal lookups.
    feed = (req.feed or "").strip().lower()
    if feed not in {"list", "sources", "filenames"}:
        raise HTTPException(status_code=400, detail="Invalid MalShare feed (list/sources/filenames).")
    return query_malshare_feed(feed, req.malshare_key)

@app.post("/api/malshare/download")
def malshare_download(req: MalShareDownloadRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """One sample. With `protected`, it is delivered in the same encrypted archive as in the Sample Downloader."""
    req.malshare_key = _analyst_key(req.malshare_key, current_user, "malshare")
    file_hash = _require_sample_hash(req.file_hash.strip())
    api_key = req.malshare_key.strip()
    if not api_key:
        raise HTTPException(status_code=400, detail="Configure a MalShare API key in API Keys settings.")
    if req.protected:
        return _encrypted_sample_zip([file_hash], "infected", lambda value: _open_malshare_sample(value, api_key), "malshare", "X-Failed-Samples", "X-Succeeded-Count")
    return _sample_stream(_open_malshare_sample(file_hash, api_key), f"{file_hash}.bin")


def _open_malshare_sample(file_hash: str, api_key: str):
    try:
        response = requests.get("https://malshare.com/api.php", params={
            "api_key": api_key, "action": "getfile", "hash": file_hash,
        }, stream=True, timeout=(10, 120))
    except requests.Timeout:
        raise HTTPException(status_code=504, detail="MalShare sample download timed out.") from None
    except requests.RequestException:
        raise HTTPException(status_code=502, detail="MalShare sample download failed.") from None
    content_type = response.headers.get("Content-Type", "").lower()
    if response.status_code == 200 and "text/" not in content_type and "application/json" not in content_type:
        return response
    try:  # an answer in text is a message, not a sample. It is not passed on, because it can repeat the request.
        detail = response.raw.read(512).decode("utf-8", errors="replace")
    except Exception:
        detail = ""
    status = response.status_code
    response.close()
    problem = _malshare_problem(status, detail)
    if problem.get("lookup_status"):
        raise HTTPException(status_code=404, detail="MalShare does not have this sample.")
    raise HTTPException(status_code=problem["http_status"], detail=problem["error"] if status != 200 or problem["http_status"] != 502 else "MalShare did not return a sample.")

@app.post("/api/dnsdumpster-more")
def dnsdumpster_more(req: DNSDumpsterMoreRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Lazy Plus pagination (?page=N). Read-only; never fetched by default.
    raw_domain = (req.domain or "").strip()
    if not raw_domain or "\n" in raw_domain or "\r" in raw_domain or len(raw_domain) > 253:
        raise HTTPException(status_code=400, detail="Invalid DNSDumpster domain.")
    domain = normalize_domain(raw_domain)
    if not is_domain(domain):
        raise HTTPException(status_code=400, detail="Invalid DNSDumpster domain.")
    try:
        page = max(2, int(req.page or 2))
    except (TypeError, ValueError):
        page = 2
    return query_dnsdumpster(domain, _analyst_key(req.dnsdumpster_key, current_user, "dnsdumpster"), page=page)

@app.post("/api/dnsdumpster-map")
def dnsdumpster_map(req: DNSDumpsterMapRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Lazy Plus domain map (?map=1, base64). Never fetched by default.
    raw_domain = (req.domain or "").strip()
    if not raw_domain or "\n" in raw_domain or "\r" in raw_domain or len(raw_domain) > 253:
        raise HTTPException(status_code=400, detail="Invalid DNSDumpster domain.")
    domain = normalize_domain(raw_domain)
    if not is_domain(domain):
        raise HTTPException(status_code=400, detail="Invalid DNSDumpster domain.")
    return query_dnsdumpster_map(domain, _analyst_key(req.dnsdumpster_key, current_user, "dnsdumpster"))

class ValidinLazyRequest(BaseModel):
    kind: str = ""
    indicator: str = ""
    value: str = ""
    query_type: str = ""
    limit: int = 1000
    validin_key: str = ""

class ValidinFingerprintRequest(BaseModel):
    kind: str = "fingerprint"
    value: str = ""
    validin_key: str = ""
    limit: int = 100

class ValidinThreatRequest(BaseModel):
    kind: str = ""
    value: str = ""
    validin_key: str = ""

_VALIDIN_LAZY_KINDS = {"dns-history", "dns-extra", "subdomains", "certificates",
                       "pivots", "crawl-history", "osint-history", "ptr",
                       "registration-history", "advanced"}
_VALIDIN_FP_KINDS = {"fingerprint", "cert_hash", "jarm", "header_hash"}
_VALIDIN_THREAT_KINDS = {"names", "group", "indicators"}
_VALIDIN_INFRA_QUERY = re.compile(r"^(validin_)?(ip|domain|cidr|wildcard|fingerprint|cert_hash|jarm|header_hash)$")

@app.post("/api/validin-lazy")
def validin_lazy(req: ValidinLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Passive history-heavy retrieval only. Kind allowlist mirrors the
    # backend; Enterprise-only kinds fail closed with a plan message.
    kind = (req.kind or "").strip().lower()
    if kind not in _VALIDIN_LAZY_KINDS:
        raise HTTPException(status_code=400, detail=f"Unknown Validin lookup kind: {req.kind}")
    indicator = (req.indicator or "").strip()
    if not indicator or "\n" in indicator or "\r" in indicator or len(indicator) > 500:
        raise HTTPException(status_code=400, detail="Invalid Validin lookup value.")
    try:
        limit = max(1, min(int(req.limit or 1000), 20000))
    except (TypeError, ValueError):
        limit = 1000
    return query_validin_lazy(kind, indicator, _analyst_key(req.validin_key, current_user, "validin"),
                              value=(req.value or "").strip()[:500],
                              limit=limit, query_type=(req.query_type or "").strip()[:64])

@app.post("/api/validin-fingerprint")
def validin_fingerprint(req: ValidinFingerprintRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Infrastructure fingerprint pivots only (cert/JARM/header hashes).
    # Never reachable from malware Hash Lookup; Infra Search only.
    kind = (req.kind or "fingerprint").strip().lower()
    if kind not in _VALIDIN_FP_KINDS:
        raise HTTPException(status_code=400, detail=f"Unknown Validin fingerprint kind: {req.kind}")
    value = (req.value or "").strip()
    if not value or "\n" in value or "\r" in value or len(value) > 256:
        raise HTTPException(status_code=400, detail="Invalid Validin fingerprint value.")
    try:
        limit = max(1, min(int(req.limit or 100), 1000))
    except (TypeError, ValueError):
        limit = 100
    out = query_validin_fingerprint(value, kind, _analyst_key(req.validin_key, current_user, "validin"), limit=limit)
    if out.get("error") and "Unknown Validin fingerprint kind" in out["error"]:
        raise HTTPException(status_code=400, detail=out["error"])
    return out

@app.post("/api/validin-threat")
def validin_threat(req: ValidinThreatRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Verified /api/threat/* paths only (names, group summary, indicators).
    kind = (req.kind or "").strip().lower()
    if kind not in _VALIDIN_THREAT_KINDS:
        raise HTTPException(status_code=400, detail=f"Unknown Validin threat lookup: {req.kind}")
    value = (req.value or "").strip()
    if len(value) > 128 or "\n" in value or "\r" in value:
        raise HTTPException(status_code=400, detail="Invalid Validin threat key.")
    return query_validin_threat(kind, value, _analyst_key(req.validin_key, current_user, "validin"))

@app.post("/api/validin-infra")
def validin_infra(req: ValidinLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Typed Infra Search dispatcher (explicit types only, no generic proxy).
    qtype = (req.query_type or req.kind or "").strip().lower()
    if not _VALIDIN_INFRA_QUERY.match(qtype or ""):
        raise HTTPException(status_code=400, detail=f"Unknown Validin Infra Search type: {req.query_type or req.kind}")
    value = (req.indicator or req.value or "").strip()
    if not value or "\n" in value or "\r" in value or len(value) > 500:
        raise HTTPException(status_code=400, detail="Invalid Validin Infra Search value.")
    if qtype in ("cidr", "validin_cidr"):
        try:
            net = ipaddress.ip_network(value, strict=False)
            if "/" not in value or not 8 <= net.prefixlen <= 128:
                raise ValueError("bad prefix")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid CIDR for Validin Infra Search (e.g. 192.0.2.0/24).")
    return query_validin_infra(value, qtype, _analyst_key(req.validin_key, current_user, "validin"))

@app.get("/api/shodan/access")
def shodan_access(shodan_key: str = Header("", alias="x-shodan-key"), current_user: Dict[str, Any] = Depends(get_current_user)):
    """The last successful check of this key. Sends no request to Shodan."""
    return intel_query.saved_shodan_access(_analyst_key(shodan_key, current_user, "shodan"))


@app.post("/api/shodan/access")
def shodan_access_check(shodan_key: str = Header("", alias="x-shodan-key"), current_user: Dict[str, Any] = Depends(get_current_user)):
    """Plan and credits of the key. One request without credits."""
    return intel_query.check_shodan_access(_analyst_key(shodan_key, current_user, "shodan"))


@app.get("/api/provider-access/{provider}")
def provider_access(provider: Literal["fofa", "zoomeye", "netlas", "censys", "driftnet", "urlscan", "validin", "threatcluster"], key: str = Header("", alias="x-provider-key"), current_user: Dict[str, Any] = Depends(get_current_user)):
    """The last successful account check of this key. Sends no request to the provider."""
    return intel_query.saved_provider_access(provider, _analyst_key(key, current_user, provider))


@app.post("/api/provider-access/{provider}")
def provider_access_check(provider: Literal["fofa", "zoomeye", "netlas", "censys", "driftnet", "urlscan", "validin"], key: str = Header("", alias="x-provider-key"), current_user: Dict[str, Any] = Depends(get_current_user)):
    """Plan and remaining quota of the key. One request, for Netlas two."""
    return intel_query.check_provider_access(provider, _analyst_key(key, current_user, provider))


class MispAccessRequest(BaseModel):
    misp_url: str = Field(default="", max_length=2048)
    misp_key: str = Field(default="", max_length=500)
    misp_verify_ssl: bool = True
    check: bool = True


@app.post("/api/misp/access")
def misp_access(req: MispAccessRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Version and TLS state of the MISP instance. One request, or none with check=false, which returns the last result."""
    from misp_query import misp_access as access
    key = _analyst_key(req.misp_key, current_user, "misp") if req.misp_url.strip() else req.misp_key
    return access(req.misp_url, key, req.misp_verify_ssl, req.check)


class ShodanLazyRequest(BaseModel):
    kind: str = ""
    ip: str = ""
    query: str = ""
    query_type: str = "shodan_query"
    page: int = 2
    shodan_key: str = ""

@app.post("/api/shodan-lazy")
def shodan_lazy(req: ShodanLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.shodan_key = _analyst_key(req.shodan_key, current_user, "shodan")
    # Passive Shodan only. No scan/rescan, alert, monitor or notifier paths are
    # exposed here; helpers use a fixed read-only allowlist.
    kind = (req.kind or "").strip().lower()
    if kind == "history":
        ip = normalize_ip(req.ip)
        if not is_ip(ip):
            raise HTTPException(status_code=400, detail="Invalid Shodan IP.")
        return query_shodan_host_history(ip, req.shodan_key)
    if kind == "search-page":
        query = (req.query or "").strip()
        if not query or "\n" in query or "\r" in query or len(query) > 500:
            raise HTTPException(status_code=400, detail="Invalid Shodan query.")
        try:
            page = max(2, min(int(req.page or 2), 100))
        except (TypeError, ValueError):
            page = 2
        return query_shodan_search(query, req.shodan_key, page=page, query_type=req.query_type or "shodan_query")
    if kind in {"domain", "domain-dns"}:
        domain = normalize_domain(req.query or req.ip)
        if not is_domain(domain):
            raise HTTPException(status_code=400, detail="Invalid Shodan domain.")
        return query_shodan_domain(domain, req.shodan_key)
    raise HTTPException(status_code=400, detail=f"Unknown Shodan lookup kind: {req.kind}")

class CensysLazyRequest(BaseModel):
    kind: str = ""
    ip: str = ""
    query: str = ""
    query_type: str = "censys_query"
    page_token: str = ""
    field: str = "ports"
    asset_id: str = ""
    fingerprint: str = ""
    days: int = 31
    censys_key: str = ""

@app.post("/api/censys-lazy")
def censys_lazy(req: CensysLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Passive Censys Platform only. POST search/aggregate are read-only; Live
    # Rescan, collections, tags, accounts and other write paths are not exposed.
    kind = (req.kind or "").strip().lower()
    key = _analyst_key(req.censys_key, current_user, "censys")
    if kind == "history":
        ip = normalize_ip(req.ip)
        if not is_ip(ip):
            raise HTTPException(status_code=400, detail="Invalid Censys IP.")
        return query_censys_host_timeline(ip, key, days=req.days)
    if kind == "search-page":
        query = (req.query or "").strip()
        token = (req.page_token or "").strip()
        if not query or "\n" in query or "\r" in query or len(query) > 800 or len(token) > 500:
            raise HTTPException(status_code=400, detail="Invalid Censys query.")
        return query_censys_search(query, key, query_type=req.query_type or "censys_query", page_token=token)
    if kind == "aggregate":
        query = (req.query or "").strip()
        if not query or "\n" in query or "\r" in query or len(query) > 800:
            raise HTTPException(status_code=400, detail="Invalid Censys aggregate query.")
        return query_censys_aggregate(query, req.field or "ports", key, query_type=req.query_type or "censys_query")
    if kind == "certificate":
        return query_censys_certificate(req.fingerprint or req.asset_id or req.query, key)
    if kind == "web-property":
        asset = (req.asset_id or req.query or "").strip()
        if not asset or "\n" in asset or "\r" in asset or len(asset) > 300:
            raise HTTPException(status_code=400, detail="Invalid Censys web property.")
        return query_censys_webproperty(asset, key)
    raise HTTPException(status_code=400, detail=f"Unknown Censys lookup kind: {req.kind}")

class SilentPushLazyRequest(BaseModel):
    kind: str = ""
    indicator: str = ""
    query: str = ""
    query_type: str = ""
    record: str = "ANY"
    direction: str = ""
    limit: int = 100
    silentpush_key: str = ""

@app.post("/api/silentpush-lazy")
def silentpush_lazy(req: SilentPushLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Passive Silent Push retrieval only. This route is intentionally narrow:
    # no Live Scan, screenshot-on-demand, feed edits, tags, monitors or generic
    # API proxy behavior is exposed.
    kind = (req.kind or "").strip().lower()
    value = (req.indicator or req.query or "").strip()
    if not value or "\n" in value or "\r" in value or len(value) > 1000:
        raise HTTPException(status_code=400, detail="Invalid Silent Push lookup value.")
    try:
        limit = max(1, min(int(req.limit or 100), 1000))
    except (TypeError, ValueError):
        limit = 100
    key = _analyst_key(req.silentpush_key, current_user, "silentpush")
    if kind in {"padns", "padns-forward", "padns-reverse"}:
        direction = (req.direction or ("reverse" if kind == "padns-reverse" else "forward")).strip().lower()
        record = (req.record or "ANY").strip().upper()
        return query_silent_push_padns(value, key, direction=direction, record=record, limit=limit)
    if kind == "domain-search":
        return query_silent_push_domain_search(value, key, limit=min(limit, 250))
    if kind in {"scan-data", "spql"}:
        query_type = (req.query_type or ("spql" if kind == "spql" else "auto")).strip().lower()
        return query_silent_push_scan_data(value, key, limit=min(limit, 250), query_type=query_type)
    raise HTTPException(status_code=400, detail=f"Unknown Silent Push lookup kind: {req.kind}")

class DriftnetLazyRequest(BaseModel):
    kind: str = ""
    dataset: str = "protocols"
    indicator: str = ""
    query: str = ""
    query_type: str = "auto"
    page: int = 0
    most_recent: bool = True
    summarize: str = ""
    from_date: str = ""
    to_date: str = ""
    filter: str = ""
    driftnet_key: str = ""

_DRIFTNET_LAZY_DATASETS = {
    "protocols", "protocol_body", "body", "ports", "ipports", "domains", "domain_scans",
    "fdns", "mx", "txt", "rdns", "domain_whois", "domain_reverse", "ip_whois",
    "ip_pocs", "ip_pwhois", "bgp", "rwhois", "routes", "ip_rdns", "ip_reverse",
    "ct", "favicons", "ja4", "ja4t", "jarm",
}
_DRIFTNET_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

@app.post("/api/driftnet-lazy")
def driftnet_lazy(req: DriftnetLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Passive Driftnet retrieval only. This route accepts dataset names and
    # search expressions, never provider paths, and the backend client enforces
    # an additional passive endpoint allowlist.
    kind = (req.kind or "dataset").strip().lower()
    if any(marker in kind for marker in ("prioritize", "scan-on-demand", "live-scan", "submit", "monitor")):
        raise HTTPException(status_code=400, detail="Driftnet active collection endpoints are not available.")
    key = _analyst_key(req.driftnet_key, current_user, "driftnet")
    if kind == "quota":
        return intel_query.check_provider_access("driftnet", key)
    dataset = (req.dataset or "protocols").strip().lower()
    if dataset not in _DRIFTNET_LAZY_DATASETS:
        raise HTTPException(status_code=400, detail="Invalid Driftnet dataset.")
    value = (req.indicator or req.query or "").strip()
    if not value or "\n" in value or "\r" in value or len(value) > 1000:
        raise HTTPException(status_code=400, detail="Invalid Driftnet lookup value.")
    for text in (value, req.query_type or "", req.summarize or "", req.filter or ""):
        if any(marker in text.lower() for marker in ("prioritize", "scan-on-demand", "live-scan", "/submit", "/monitor")):
            raise HTTPException(status_code=400, detail="Driftnet active collection terms are not available.")
    if req.from_date and not _DRIFTNET_DATE_RE.match(req.from_date):
        raise HTTPException(status_code=400, detail="Invalid Driftnet from date.")
    if req.to_date and not _DRIFTNET_DATE_RE.match(req.to_date):
        raise HTTPException(status_code=400, detail="Invalid Driftnet to date.")
    try:
        page = max(0, min(int(req.page or 0), 99))
    except (TypeError, ValueError):
        page = 0
    if kind in {"dataset", "page", "search", "body-search"}:
        if kind == "body-search":
            dataset = "body"
        return query_driftnet_search(
            value,
            key,
            dataset=dataset,
            query_type=req.query_type or "auto",
            page=page,
            most_recent=bool(req.most_recent),
            summarize=(req.summarize or "").strip(),
            from_date=(req.from_date or "").strip(),
            to_date=(req.to_date or "").strip(),
            filter_value=(req.filter or "").strip(),
        )
    raise HTTPException(status_code=400, detail=f"Unknown Driftnet lookup kind: {req.kind}")

@app.post("/api/orkl/report")
def orkl_report(req: OrklIdRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    report_id = _require_id(req.id, "ORKL report ID", _SAFE_ID_RE)
    return query_orkl_library_entry(report_id)

@app.post("/api/orkl/search")
def orkl_search(req: OrklSearchRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    query = (req.query or "").strip()
    if not query or "\n" in query or "\r" in query or len(query) > 500:
        raise HTTPException(status_code=400, detail="Invalid ORKL search query.")
    if req.mode not in ("keyword", "exact"):
        raise HTTPException(status_code=400, detail="Unknown ORKL search mode.")
    return query_orkl(query, limit=max(1, min(req.limit, 200)), offset=max(0, req.offset), mode=req.mode)

@app.post("/api/orkl/report-sha1")
def orkl_report_sha1(req: OrklIdRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    sha1 = _require_id(req.id, "ORKL report SHA-1", re.compile(r"^[A-Fa-f0-9]{40}$"))
    return query_orkl_report_sha1(sha1)

@app.post("/api/orkl/actor")
def orkl_actor(req: OrklIdRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    actor_id = _require_id(req.id, "ORKL threat actor ID", _SAFE_ID_RE)
    return query_orkl_threat_actor(actor_id)

@app.get("/api/orkl/actors")
def orkl_actors(limit: int = 50, offset: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    return query_orkl_threat_actors(limit=max(1, min(limit, 100)), offset=max(0, offset))

@app.post("/api/orkl/source")
def orkl_source(req: OrklIdRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    source_id = _require_id(req.id, "ORKL source ID", _SAFE_ID_RE)
    return query_orkl_source(source_id)

@app.get("/api/orkl/sources")
def orkl_sources(limit: int = 50, offset: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    return query_orkl_sources(limit=max(1, min(limit, 100)), offset=max(0, offset))

@app.get("/api/orkl/news")
def orkl_news(limit: int = 20, offset: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    return query_orkl_news(limit=max(1, min(limit, 100)), offset=max(0, offset))

class URLScanDownloadedFileRequest(BaseModel):
    sha256: str
    urlscan_key: str = ""

class OSVQueryRequest(BaseModel):
    package_name: str = ""
    ecosystem: str = ""
    version: str = ""
    commit: str = ""
    purl: str = ""
    force_refresh: bool = False

class OtxPulseIndicatorsRequest(BaseModel):
    pulse_id: str = ""
    otx_key: str = ""
    limit: int = 100

class TriageReportRequest(BaseModel):
    sample_id: str = ""
    task_id: str = ""
    report: str = "overview"
    triage_key: str = ""
    compact: bool = False
    query: str = Field(default="", max_length=2000)

class TriageSearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    offset: str = Field(min_length=1, max_length=500)
    triage_key: str = ""

class TriageDownloadRequest(BaseModel):
    sample_id: str = ""
    task_id: str = ""
    kind: str = "sample"
    triage_key: str = ""

@app.post("/api/otx-pulse-indicators")
def otx_pulse_indicators(req: OtxPulseIndicatorsRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.otx_key = _analyst_key(req.otx_key, current_user, "otx")
    pid = _require_id(req.pulse_id, "Pulse ID", _HEX_ID_RE)
    return query_otx_pulse_indicators(pid, req.otx_key, req.limit)

# Official Triage download endpoints (verified against tria.ge API docs):
#   sample -> GET /samples/{sampleID}/sample
#   pcap   -> GET /samples/{sampleID}/{taskID}/dump.pcap
#   pcapng -> GET /samples/{sampleID}/{taskID}/dump.pcapng
TRIAGE_DOWNLOADS = {
    "sample": {"path": lambda sid, tid: f"/samples/{sid}/sample", "media": "application/octet-stream", "ext": "bin", "needs_task": False},
    "pcap": {"path": lambda sid, tid: f"/samples/{sid}/{tid}/dump.pcap", "media": "application/octet-stream", "ext": "pcap", "needs_task": True},
    "pcapng": {"path": lambda sid, tid: f"/samples/{sid}/{tid}/dump.pcapng", "media": "application/octet-stream", "ext": "pcapng", "needs_task": True},
}

@app.post("/api/triage-report")
def triage_report(req: TriageReportRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.triage_key = _analyst_key(req.triage_key, current_user, "triage")
    sid = _require_id(req.sample_id, "Triage sample ID", _SAFE_ID_RE)
    kind = (req.report or "overview").strip().lower()
    if req.compact and kind == "overview":
        return query_triage_report(sid, req.triage_key, req.query)
    if kind == "overview":
        return query_triage_overview(sid, req.triage_key)
    if kind == "summary":
        return query_triage_summary(sid, req.triage_key)
    if kind == "static":
        report = query_triage_static(sid, req.triage_key)
        return normalize_triage_static(report) if req.compact else report
    if kind in {"behavioral", "dynamic", "triage"}:
        tid = _require_id(req.task_id, "Triage task ID", _SAFE_ID_RE)
        report = query_triage_behavioral(sid, tid, req.triage_key)
        return normalize_triage_behavioral(report) if req.compact else report
    raise HTTPException(status_code=400, detail=f"Unknown Triage report type: {req.report}")

@app.post("/api/triage-search")
def triage_search(req: TriageSearchRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """The next page of a search. No reports are loaded with it."""
    req.triage_key = _analyst_key(req.triage_key, current_user, "triage")
    return query_triage(req.query, req.triage_key, max_overviews=0, offset=req.offset)

@app.post("/api/triage-download")
def triage_download(req: TriageDownloadRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.triage_key = _analyst_key(req.triage_key, current_user, "triage")
    import requests as _rq
    sid = _require_id(req.sample_id, "Triage sample ID", _SAFE_ID_RE)
    if not req.triage_key:
        raise HTTPException(status_code=400, detail="Missing Triage API key")
    kind = (req.kind or "sample").strip().lower()
    spec = TRIAGE_DOWNLOADS.get(kind)
    if spec is None:
        raise HTTPException(status_code=400, detail=f"Unknown Triage download kind: {req.kind}")
    tid = ""
    if spec["needs_task"]:
        tid = _require_id(req.task_id, "Triage task ID", _SAFE_ID_RE)
    headers = {"Authorization": f"Bearer {req.triage_key}"}
    # IDs are validated above; never follow arbitrary user-controlled URLs.
    url = f"https://tria.ge/api/v0{spec['path'](sid, tid)}"
    filename = f"triage_{sid}_{tid + '_' if tid else ''}{kind}.{spec['ext']}"
    media = spec["media"]
    # Stream with a byte cap: samples/pcaps can be huge and must never be
    # fully buffered in worker RAM.
    cap = YARA_MAX_TEST_BYTES
    try:
        resp = _rq.get(url, headers=headers, timeout=60, stream=True)
        if resp.status_code != 200:
            resp.close()
            raise HTTPException(status_code=resp.status_code, detail=f"Triage download failed: HTTP {resp.status_code}")
        try:
            known = int(resp.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            known = 0
        if known > cap:
            resp.close()
            raise HTTPException(status_code=413, detail=f"Triage download exceeds {cap} bytes")
        from fastapi.responses import StreamingResponse

        def _chunks():
            total = 0
            try:
                for chunk in resp.iter_content(1024 * 256):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > cap:
                        break  # truncate; known-size case was rejected above
                    yield chunk
            finally:
                resp.close()

        return StreamingResponse(_chunks(), media_type=media,
                                 headers={"Content-Disposition": f'attachment; filename="{filename}"'})
    except HTTPException:
        raise
    except Exception as e:
        logger.warning("Triage download failed: %s", type(e).__name__)
        raise HTTPException(status_code=502, detail="Triage could not be reached.")

class HaReportRequest(BaseModel):
    report_id: str = ""
    ha_key: str = ""

_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9-]{1,39}$")
_GITHUB_SHA_RE = re.compile(r"^[A-Fa-f0-9]{7,40}$")

class GitHubLazyRequest(BaseModel):
    kind: str = ""
    query: str = ""
    query_type: str = "keyword"
    repo: str = ""
    username: str = ""
    org: str = ""
    sha: str = ""
    path: str = ""
    author: str = ""
    committer: str = ""
    since: str = ""
    until: str = ""
    state: str = "all"
    issue_number: int = 0
    page: int = 1
    per_page: int = 10
    github_repos: list = Field(default_factory=list)
    github_key: str = ""

def _require_github_repo(value: str) -> str:
    repo = (value or "").strip()
    if not _GITHUB_REPO_RE.match(repo):
        raise HTTPException(status_code=400, detail="Invalid GitHub repository. Expected owner/repo.")
    return repo

def _require_github_login(value: str, label: str) -> str:
    login = (value or "").strip().lstrip("@")
    if not _GITHUB_LOGIN_RE.match(login):
        raise HTTPException(status_code=400, detail=f"Invalid GitHub {label}.")
    return login

def _github_page(value: int) -> int:
    try:
        return max(1, min(int(value or 1), 100))
    except (TypeError, ValueError):
        return 1

def _github_per_page(value: int, default: int = 10) -> int:
    try:
        return max(1, min(int(value or default), 100))
    except (TypeError, ValueError):
        return default

@app.post("/api/github-lazy")
def github_lazy(req: GitHubLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.github_key = _analyst_key(req.github_key, current_user, "github")
    # Passive GitHub CTI only. This is an allowlisted dispatcher to local
    # GET-only helpers, not a generic GitHub API proxy.
    kind = (req.kind or "").strip().lower()
    if kind == "search":
        query = (req.query or "").strip()
        if not query or "\n" in query or "\r" in query or len(query) > 500:
            raise HTTPException(status_code=400, detail="Invalid GitHub search query.")
        return query_github_search(query, req.query_type or "keyword", req.github_key,
                                   per_page=_github_per_page(req.per_page),
                                   page=_github_page(req.page))
    if kind == "repo-search":
        query = (req.query or "").strip()
        if not query or "\n" in query or "\r" in query or len(query) > 500:
            raise HTTPException(status_code=400, detail="Invalid GitHub repository search query.")
        return query_github_search(query, "repository", req.github_key,
                                   per_page=_github_per_page(req.per_page),
                                   page=_github_page(req.page))
    if kind in {"curated-search", "check-repos"}:
        repos = [str(entry)[:200] for entry in req.github_repos[:200]]
        if kind == "check-repos":
            return check_github_repos(repos, req.github_key)
        query = (req.query or "").strip()
        if not query or "\n" in query or "\r" in query or len(query) > 500:
            raise HTTPException(status_code=400, detail="Invalid GitHub search query.")
        return query_github_specific_repos(query, req.github_key, repos, per_page=_github_per_page(req.per_page), page=_github_page(req.page))
    if kind == "repo":
        return query_github_repo(_require_github_repo(req.repo), req.github_key)
    if kind == "commits":
        repo = _require_github_repo(req.repo)
        path = (req.path or "").strip()
        if path and ("\n" in path or "\r" in path or len(path) > 500):
            raise HTTPException(status_code=400, detail="Invalid GitHub path filter.")
        return query_github_commits(repo, req.github_key, path=path, author=req.author,
                                    since=req.since, until=req.until, page=_github_page(req.page))
    if kind == "commit":
        repo = _require_github_repo(req.repo)
        sha = (req.sha or "").strip()
        if not _GITHUB_SHA_RE.match(sha):
            raise HTTPException(status_code=400, detail="Invalid GitHub commit SHA.")
        return query_github_commit_detail(repo, sha, req.github_key)
    if kind == "readme":
        return query_github_readme(_require_github_repo(req.repo), req.github_key)
    if kind == "issues":
        repo = _require_github_repo(req.repo)
        state = (req.state or "all").strip().lower()
        if state not in {"open", "closed", "all"}:
            state = "all"
        return query_github_issues(repo, req.github_key, state=state, page=_github_page(req.page))
    if kind == "issue-comments":
        repo = _require_github_repo(req.repo)
        if req.issue_number <= 0:
            raise HTTPException(status_code=400, detail="Invalid GitHub issue number.")
        return query_github_issue_comments(repo, req.issue_number, req.github_key)
    if kind == "user":
        return query_github_user(_require_github_login(req.username or req.query, "username"), req.github_key)
    if kind == "user-repos":
        return query_github_user_repos(_require_github_login(req.username or req.query, "username"),
                                       req.github_key, page=_github_page(req.page))
    if kind == "org":
        return query_github_org(_require_github_login(req.org or req.query, "organization"), req.github_key)
    raise HTTPException(status_code=400, detail=f"Unknown GitHub lookup kind: {req.kind}")

class MalwareNewsTopicRequest(BaseModel):
    topic_id: int = 0
    slug: str = ""

@app.post("/api/malware-news-topic")
def malware_news_topic(req: MalwareNewsTopicRequest):
    # Lazy topic enrichment (existing content only). Read-only Discourse GET.
    if not isinstance(req.topic_id, int) or req.topic_id <= 0:
        raise HTTPException(status_code=400, detail="Invalid Malware.News topic ID.")
    slug = (req.slug or "").strip()
    if len(slug) > 200:
        raise HTTPException(status_code=400, detail="Invalid Malware.News topic slug.")
    return query_malware_news_topic(req.topic_id, slug)

@app.post("/api/ha-report")
def ha_report(req: HaReportRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.ha_key = _analyst_key(req.ha_key, current_user, "hybrid_analysis")
    # Lazy retrieval of ONE existing report. Read-only; the backend helper
    # only allowlists passive report endpoints (no submit/scan/rescan).
    report_id = (req.report_id or "").strip()
    if not report_id or "\n" in report_id or "\r" in report_id or "/" in report_id or len(report_id) > 128:
        raise HTTPException(status_code=400, detail="Invalid Hybrid Analysis report ID.")
    return query_ha_report(report_id, req.ha_key)

class RansomLookGroupRequest(BaseModel):
    group: str = ""

class RansomLookActorRequest(BaseModel):
    actor: str = ""

class RansomLookPostsRequest(BaseModel):
    days: int = 7

class RansomLookExportRequest(BaseModel):
    db: int = 0
    ransomlook_key: str = ""

class RansomwareLiveRequest(BaseModel):
    query: str = ""
    group: str = ""
    victim_id: str = ""
    note_name: str = ""
    chat_id: str = ""
    ioc_type: str = ""
    country: str = ""
    sector: str = ""
    year: str = ""
    month: str = ""
    date: str = ""
    rwlive_key: str = ""
    limit: int = 50
    offset: int = 0

class RansomwareMonitorRequest(BaseModel):
    id: str = ""
    watch_type: str = ""
    value: str = ""
    label: str = ""
    enabled: bool = True
    rwlive_key: str = ""
    q: str = ""
    group: str = ""
    region: str = ""
    country: str = ""
    sector: str = ""
    source: str = ""
    status: str = ""
    type: str = ""
    ioc_type: str = ""
    ticker: str = ""
    cik: str = ""
    year: str = ""
    month: str = ""
    item105: bool | None = None
    item801: bool | None = None
    date_range: str = ""
    date_from: str = ""
    date_to: str = ""
    evidence: str = ""
    currency: str = ""
    sort: str = ""
    days: int = 30
    page: int = 1
    page_size: int = 50
    limit: int = 100
    force_refresh: bool = False
    rebuild_snapshot: bool = False

def _monitor_payload(req: RansomwareMonitorRequest) -> dict:
    return {
        "rwlive_key": req.rwlive_key,
        "q": req.q,
        "group": req.group,
        "region": req.region,
        "country": req.country,
        "sector": req.sector,
        "source": req.source,
        "status": req.status,
        "type": req.type,
        "ioc_type": req.ioc_type,
        "ticker": req.ticker,
        "cik": req.cik,
        "year": req.year,
        "month": req.month,
        "item105": req.item105,
        "item801": req.item801,
        "date_range": req.date_range,
        "date_from": req.date_from,
        "date_to": req.date_to,
        "evidence": req.evidence,
        "currency": req.currency,
        "id": req.id,
        "sort": req.sort,
        "days": req.days,
        "page": req.page,
        "page_size": req.page_size,
        "limit": req.limit,
        "force_refresh": req.force_refresh,
        "rebuild_snapshot": req.rebuild_snapshot,
    }

def _ransomware_access(given: str, user: Dict[str, Any]):
    """The Ransomware.live access of this analyst: the key of the request, the saved key, or the key that the administrator shares."""
    key = _analyst_key(given, user, "ransomware_live")
    if not key:
        ransomware_monitor_mod.remember_key("")  # a key that was removed in Settings is not used any more
    return ransomware_intel_mod.access(key)

def _stored_ransomware_access(user: Dict[str, Any]):
    """The same access for pages that only read claims from this computer. Their requests carry no key, which says nothing about a removed one."""
    return ransomware_intel_mod.access(_analyst_key("", user, "ransomware_live"))

def _serve_ransomware_monitor(page_name: str, req: RansomwareMonitorRequest, user: Dict[str, Any]):
    try:
        return ransomware_monitor_mod.serve_page(
            page_name, {**_monitor_payload(req), "rwlive_key": _ransomware_access(req.rwlive_key, user)}, req.force_refresh, req.rebuild_snapshot
        )
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e.args[0]) if e.args else "Record not found.")

@app.post("/api/ransomlook-group")
def ransomlook_group(req: RansomLookGroupRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    group = (req.group or "").strip()
    if not group or "\n" in group or "\r" in group or len(group) > 200:
        raise HTTPException(status_code=400, detail="Invalid RansomLook group.")
    return query_ransomlook_group_or_search(group)

@app.post("/api/ransomlook-actor")
def ransomlook_actor(req: RansomLookActorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    actor = (req.actor or "").strip()
    if not actor or "\n" in actor or "\r" in actor or len(actor) > 200:
        raise HTTPException(status_code=400, detail="Invalid RansomLook actor.")
    return query_ransomlook_actor_or_search(actor)

@app.post("/api/ransomlook-posts")
def ransomlook_posts(req: RansomLookPostsRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        days = max(1, min(int(req.days or 7), 90))
    except (TypeError, ValueError):
        days = 7
    return query_ransomlook_posts(days)

@app.post("/api/ransomlook-export")
def ransomlook_export(req: RansomLookExportRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    # Writes a dataset that everybody on the server uses, so only an administrator may start it.
    return query_ransomlook_export(req.db, _analyst_key(req.ransomlook_key, admin, "ransomlook"))

@app.post("/api/ransomware-monitor/overview")
def ransomware_monitor_overview(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("overview", req, current_user)

class IntelReportRequest(BaseModel):
    days: int = 30
    reclassify: bool = False

class CountryLandscapeRequest(BaseModel):
    days: int = 30
    sources: List[str] = []
    roles: List[str] = []
    industry: str = ""
    query: str = ""
    include_cases: bool = False
    page: int = 1
    page_size: int = 25

def _report_days(days: int) -> int:
    return max(1, min(int(days or 30), 366))

def _landscape_days(days: int) -> int:
    if days is None:
        return 30
    d = int(days)
    return 0 if d <= 0 else min(d, 3650)

@app.get("/api/intel-reports/status")
def intel_reports_status(recheck: bool = False, current_user: Dict[str, Any] = Depends(get_current_user)):
    if recheck:
        intel_reports_mod.clear_error()
    return {**intel_reports_mod.ai_status(), "untagged": intel_reports_mod.untagged_count(30)}

@app.post("/api/intel-reports/tag")
def intel_reports_tag(req: IntelReportRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return intel_reports_mod.tag_pending(_report_days(req.days), limit=24, reclassify=req.reclassify)

@app.post("/api/intel-reports/countries")
def intel_reports_countries(req: IntelReportRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return intel_reports_mod.list_countries(_report_days(req.days))

@app.post("/api/intel-reports/industries")
def intel_reports_industries(req: IntelReportRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return intel_reports_mod.list_industries(_report_days(req.days))

@app.post("/api/intel-reports/country/{code}")
def intel_reports_country(code: str, req: IntelReportRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    code = (code or "").strip()
    if not re.match(r"^[A-Za-z]{2}$", code):
        raise HTTPException(status_code=400, detail="Country report requires an ISO-2 country code.")
    try:
        return intel_reports_mod.country_detail(code, _report_days(req.days))
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))

@app.post("/api/intel-reports/industry")
def intel_reports_industry(req: IntelReportRequest, name: str = "", current_user: Dict[str, Any] = Depends(get_current_user)):
    name = (name or "").strip()
    if not name or len(name) > 200 or "\n" in name or "\r" in name:
        raise HTTPException(status_code=400, detail="Invalid industry name.")
    try:
        return intel_reports_mod.industry_detail(name, _report_days(req.days))
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))

@app.post("/api/intel-reports/brief")
def intel_reports_brief(req: IntelReportRequest, kind: str = "", value: str = "", current_user: Dict[str, Any] = Depends(get_current_user)):
    if kind not in ("country", "industry") or not value or len(value) > 200:
        raise HTTPException(status_code=400, detail="Invalid brief request.")
    try:
        return intel_reports_mod.ai_brief(kind, value, _report_days(req.days))
    except ai_mod.AIUnavailable as e:
        raise HTTPException(status_code=400, detail=str(e))
    except TimeoutError as e:
        raise HTTPException(status_code=504, detail=str(e))
    except ai_mod.AIProviderError as e:
        raise HTTPException(status_code=502, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))

@app.get("/api/intel-reports/landscape")
def intel_reports_landscape_list_get(days: int = 30, current_user: Dict[str, Any] = Depends(get_current_user)):
    import country_landscape as ctl_mod
    return ctl_mod.list_countries(_landscape_days(days), _stored_ransomware_access(current_user))

@app.post("/api/intel-reports/landscape")
def intel_reports_landscape_list_post(req: CountryLandscapeRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    import country_landscape as ctl_mod
    return ctl_mod.list_countries(_landscape_days(req.days), _stored_ransomware_access(current_user))

@app.get("/api/intel-reports/landscape/{code}")
def intel_reports_landscape_detail_get(
    code: str,
    days: int = 30,
    sources: str = "",
    roles: str = "",
    industry: str = "",
    query: str = "",
    include_cases: bool = False,
    page: int = 1,
    page_size: int = 25,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    import country_landscape as ctl_mod
    actor = str(current_user.get("username") or current_user.get("id") or "")
    is_admin = current_user.get("role") == "admin" or current_user.get("id") == "workstation_user"
    try:
        return ctl_mod.country_landscape(
            code,
            days=_landscape_days(days),
            sources=[s for s in sources.split(",") if s.strip()],
            roles=[r for r in roles.split(",") if r.strip()],
            industry=industry,
            query=query,
            include_cases=include_cases,
            actor=actor,
            is_admin=is_admin,
            page=page,
            page_size=page_size,
            ransomware_access=_stored_ransomware_access(current_user),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/intel-reports/landscape/{code}")
def intel_reports_landscape_detail_post(
    code: str,
    req: CountryLandscapeRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    import country_landscape as ctl_mod
    actor = str(current_user.get("username") or current_user.get("id") or "")
    is_admin = current_user.get("role") == "admin" or current_user.get("id") == "workstation_user"
    try:
        return ctl_mod.country_landscape(
            code,
            days=_landscape_days(req.days),
            sources=req.sources,
            roles=req.roles,
            industry=req.industry,
            query=req.query,
            include_cases=req.include_cases,
            actor=actor,
            is_admin=is_admin,
            page=req.page,
            page_size=req.page_size,
            ransomware_access=_stored_ransomware_access(current_user),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/ransomware-monitor/victims")
def ransomware_monitor_victims(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("victims", req, current_user)

@app.post("/api/ransomware-monitor/groups")
def ransomware_monitor_groups(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("groups", req, current_user)

@app.post("/api/ransomware-monitor/group-profile")
def ransomware_monitor_group_profile(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    group = (req.group or req.q or "").strip()
    if not group or "\n" in group or "\r" in group or len(group) > 200:
        raise HTTPException(status_code=400, detail="Invalid ransomware group.")
    payload = {**_monitor_payload(req), "group": group, "rwlive_key": _ransomware_access(req.rwlive_key, current_user)}
    try:
        return ransomware_monitor_mod.serve_page("group-profile", payload, req.force_refresh, req.rebuild_snapshot)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e.args[0]) if e.args else "Record not found.")

@app.post("/api/ransomware-monitor/trends")
def ransomware_monitor_trends(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("trends", req, current_user)

@app.post("/api/ransomware-monitor/regions")
def ransomware_monitor_regions(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("regions", req, current_user)

@app.post("/api/ransomware-monitor/infrastructure")
def ransomware_monitor_infrastructure(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("infrastructure", req, current_user)

@app.post("/api/ransomware-monitor/ransom-notes")
def ransomware_monitor_ransom_notes(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("ransom-notes", req, current_user)

class CustomRansomNotePayload(BaseModel):
    id: str = ""
    group_name: str = ""
    group: str = ""
    family: str = ""
    filename: str = ""
    extension: str = ".txt"
    note_content: str = ""
    note: str = ""
    snippet: str = ""
    contact_email: str = ""
    contact_onion: str = ""
    contact_matrix: str = ""
    ransom_amount: str = ""
    crypto_wallet: str = ""
    analyst_notes: str = ""
    tags: Any = []
    discovered_at: str = ""

@app.get("/api/ransomware-monitor/custom-notes")
def get_custom_ransom_notes(
    q: str = Query("", description="Search query"),
    group: str = Query("", description="Group filter"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100)
):
    if not ransom_notes_db_mod:
        raise HTTPException(status_code=503, detail="Custom notes DB module not available")
    return ransom_notes_db_mod.list_custom_notes(q=q, group=group, page=page, page_size=page_size)

@app.post("/api/ransomware-monitor/custom-notes")
def create_custom_ransom_note(req: CustomRansomNotePayload, current_user: Dict[str, Any] = Depends(get_current_user)):
    if not ransom_notes_db_mod:
        raise HTTPException(status_code=503, detail="Custom notes DB module not available")
    try:
        data = req.dict() if hasattr(req, "dict") else dict(req)
        note = ransom_notes_db_mod.create_custom_note(data, author=str(current_user.get("username") or "local_analyst"))
        return {"status": "success", "note": note}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("Custom ransom note could not be saved")
        raise HTTPException(status_code=500, detail="The note could not be saved.")

def _own_ransom_note(note_id: str, user: Dict[str, Any]) -> None:
    """Every analyst reads the notes. Only the author and administrators change or delete one."""
    note = ransom_notes_db_mod.get_custom_note(note_id)
    if note and user.get("role") != "admin" and note.get("author") != user.get("username"):
        raise HTTPException(status_code=403, detail=f"Only {note.get('author') or 'its author'} or an administrator can change this note.")


@app.get("/api/ransomware-monitor/custom-notes/{note_id}")
def get_custom_ransom_note(note_id: str):
    if not ransom_notes_db_mod:
        raise HTTPException(status_code=503, detail="Custom notes DB module not available")
    note = ransom_notes_db_mod.get_custom_note(note_id)
    if not note:
        raise HTTPException(status_code=404, detail="Custom ransom note not found")
    return note

@app.put("/api/ransomware-monitor/custom-notes/{note_id}")
def update_custom_ransom_note(note_id: str, req: CustomRansomNotePayload, current_user: Dict[str, Any] = Depends(get_current_user)):
    if not ransom_notes_db_mod:
        raise HTTPException(status_code=503, detail="Custom notes DB module not available")
    _own_ransom_note(note_id, current_user)
    try:
        data = req.dict() if hasattr(req, "dict") else dict(req)
        updated = ransom_notes_db_mod.update_custom_note(note_id, data)
        if not updated:
            raise HTTPException(status_code=404, detail="Custom ransom note not found")
        return {"status": "success", "note": updated}
    except HTTPException:
        raise  # 404 "not found" was being rewritten into a 500
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("Custom ransom note could not be saved")
        raise HTTPException(status_code=500, detail="The note could not be saved.")

@app.delete("/api/ransomware-monitor/custom-notes/{note_id}")
def delete_custom_ransom_note(note_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    if not ransom_notes_db_mod:
        raise HTTPException(status_code=503, detail="Custom notes DB module not available")
    _own_ransom_note(note_id, current_user)
    success = ransom_notes_db_mod.delete_custom_note(note_id)
    if not success:
        raise HTTPException(status_code=404, detail="Custom ransom note not found")
    return {"status": "success", "deleted_id": note_id}

@app.post("/api/ransomware-monitor/crypto")
def ransomware_monitor_crypto(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("crypto", req, current_user)

# Legacy documented watchlist routes kept deprecated for backwards compatibility (no UI).
@app.post("/api/ransomware-monitor/watchlist", deprecated=True)
def ransomware_monitor_watchlist(req: RansomwareMonitorRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _serve_ransomware_monitor("watchlist", req, current_user)

@app.post("/api/ransomware-monitor/watchlist/add", deprecated=True)
def ransomware_monitor_watchlist_add(req: RansomwareMonitorRequest):
    try:
        return {"entry": ransomware_monitor_mod.watchlist_add(req.watch_type or req.type, req.value, req.label, req.enabled)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/ransomware-monitor/watchlist/delete", deprecated=True)
def ransomware_monitor_watchlist_delete(req: RansomwareMonitorRequest):
    return ransomware_monitor_mod.watchlist_delete(req.id)

@app.post("/api/rwlive/group-victims")
def rwlive_group_victims(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    group = (req.group or req.query or "").strip()
    if not group or "\n" in group or "\r" in group or len(group) > 200:
        raise HTTPException(status_code=400, detail="Invalid ransomware.live group.")
    if req.year and not re.match(r"^\d{4}$", str(req.year).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live year filter.")
    if req.month and not re.match(r"^(0?[1-9]|1[0-2])$", str(req.month).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live month filter.")
    if req.date and not re.match(r"^\d{4}-\d{2}-\d{2}$", str(req.date).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live date filter.")
    return intel_query._rwlive_permitted(query_ransomware_live_group_victims(group, _analyst_key(req.rwlive_key, current_user, "ransomware_live"), limit=req.limit, offset=req.offset, year=req.year, month=req.month, date=req.date))

@app.post("/api/rwlive/recent-victims")
def rwlive_recent_victims(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return intel_query._rwlive_permitted(query_ransomware_live_recent_victims(_analyst_key(req.rwlive_key, current_user, "ransomware_live"), limit=req.limit, offset=req.offset))

@app.post("/api/rwlive/country-victims")
def rwlive_country_victims(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    country = (req.country or req.query or "").strip().upper()
    if not re.match(r"^[A-Z]{2}$", country):
        raise HTTPException(status_code=400, detail="ransomware.live country lookup requires an ISO-2 country code.")
    if req.year and not re.match(r"^\d{4}$", str(req.year).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live year filter.")
    if req.month and not re.match(r"^(0?[1-9]|1[0-2])$", str(req.month).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live month filter.")
    if req.date and not re.match(r"^\d{4}-\d{2}-\d{2}$", str(req.date).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live date filter.")
    return intel_query._rwlive_permitted(query_ransomware_live_country(country, _analyst_key(req.rwlive_key, current_user, "ransomware_live"), limit=req.limit, offset=req.offset, year=req.year, month=req.month, date=req.date))

@app.post("/api/rwlive/sector-victims")
def rwlive_sector_victims(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    sector = (req.sector or req.query or "").strip()
    if not sector or "\n" in sector or "\r" in sector or len(sector) > 200:
        raise HTTPException(status_code=400, detail="Invalid ransomware.live sector.")
    if req.year and not re.match(r"^\d{4}$", str(req.year).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live year filter.")
    if req.month and not re.match(r"^(0?[1-9]|1[0-2])$", str(req.month).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live month filter.")
    if req.date and not re.match(r"^\d{4}-\d{2}-\d{2}$", str(req.date).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live date filter.")
    return intel_query._rwlive_permitted(query_ransomware_live_sector(sector, _analyst_key(req.rwlive_key, current_user, "ransomware_live"), country_code=req.country, limit=req.limit, offset=req.offset, year=req.year, month=req.month, date=req.date))

@app.post("/api/rwlive/cyberattacks")
def rwlive_cyberattacks(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    country = (req.country or "").strip().upper()
    if country and not re.match(r"^[A-Z]{2}$", country):
        raise HTTPException(status_code=400, detail="ransomware.live country filter requires an ISO-2 country code.")
    if req.year and not re.match(r"^\d{4}$", str(req.year).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live year filter.")
    if req.month and not re.match(r"^(0?[1-9]|1[0-2])$", str(req.month).strip()):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live month filter.")
    return intel_query._rwlive_permitted(query_ransomware_live_cyberattacks(_analyst_key(req.rwlive_key, current_user, "ransomware_live"), recent=not bool(req.year or req.month), limit=req.limit, offset=req.offset, country=country, year=req.year, month=req.month))

@app.post("/api/rwlive/yara")
def rwlive_yara(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    group = (req.group or req.query or "").strip()
    if not group or "\n" in group or "\r" in group or len(group) > 200:
        raise HTTPException(status_code=400, detail="Invalid ransomware.live group.")
    return intel_query._rwlive_permitted(query_ransomware_live_yara(group, _analyst_key(req.rwlive_key, current_user, "ransomware_live")))

@app.post("/api/rwlive/victim-detail")
def rwlive_victim_detail(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    victim_id = _require_id(req.victim_id or req.query, "ransomware.live victim ID", _RWLIVE_VICTIM_ID_RE)
    return intel_query._rwlive_permitted(query_ransomware_live_victim_detail(victim_id, _analyst_key(req.rwlive_key, current_user, "ransomware_live")))

@app.post("/api/rwlive/iocs")
def rwlive_iocs(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    group = (req.group or req.query or "").strip()
    if group and ("\n" in group or "\r" in group or len(group) > 200):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live group.")
    ioc_type = (req.ioc_type or "").strip().lower()
    if not _RWLIVE_IOC_TYPE_RE.match(ioc_type):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live IOC type.")
    return intel_query._rwlive_permitted(query_ransomware_live_iocs(group, _analyst_key(req.rwlive_key, current_user, "ransomware_live"), ioc_type=ioc_type, limit=req.limit, offset=req.offset))

@app.post("/api/rwlive/ransom-notes")
def rwlive_ransom_notes(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    group = (req.group or req.query or "").strip()
    if not group or "\n" in group or "\r" in group or len(group) > 200:
        raise HTTPException(status_code=400, detail="Invalid ransomware.live group.")
    note_name = (req.note_name or "").strip()
    if note_name and not _SAFE_ID_RE.match(note_name):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live ransom note identifier.")
    return intel_query._rwlive_permitted(query_ransomware_live_ransom_notes(group, _analyst_key(req.rwlive_key, current_user, "ransomware_live"), note_name=note_name, limit=req.limit, offset=req.offset))

@app.post("/api/rwlive/negotiations")
def rwlive_negotiations(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    group = (req.group or req.query or "").strip()
    if group and ("\n" in group or "\r" in group or len(group) > 200):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live group.")
    chat_id = (req.chat_id or "").strip()
    if chat_id and not _SAFE_ID_RE.match(chat_id):
        raise HTTPException(status_code=400, detail="Invalid ransomware.live negotiation identifier.")
    return intel_query._rwlive_permitted(query_ransomware_live_negotiations(group, _analyst_key(req.rwlive_key, current_user, "ransomware_live"), chat_id=chat_id, limit=req.limit, offset=req.offset))

@app.post("/api/rwlive/stats")
def rwlive_stats(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return intel_query._rwlive_permitted(query_ransomware_live_stats(_analyst_key(req.rwlive_key, current_user, "ransomware_live")))

@app.post("/api/rwlive/sectors")
def rwlive_sectors(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return intel_query._rwlive_permitted(query_ransomware_live_sectors(_analyst_key(req.rwlive_key, current_user, "ransomware_live")))

@app.post("/api/rwlive/validate")
def rwlive_validate(req: RansomwareLiveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return query_ransomware_live_validate(_analyst_key(req.rwlive_key, current_user, "ransomware_live"))

@app.post("/api/urlscan-downloaded-file")
def urlscan_downloaded_file(req: URLScanDownloadedFileRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    file_hash = req.sha256.strip().lower()
    if not is_hash(file_hash) or len(file_hash) != 64:
        raise HTTPException(status_code=400, detail="URLScan downloaded-file pivot requires a SHA-256 hash.")
    return query_urlscan_hash(file_hash, _analyst_key(req.urlscan_key, current_user, "urlscan"))

class URLScanResultRequest(BaseModel):
    uuid: str = ""
    urlscan_key: str = ""

class URLScanMoreRequest(BaseModel):
    kind: str = ""
    value: str = ""
    urlscan_key: str = ""
    size: int = 25

@app.post("/api/urlscan-result")
def urlscan_result(req: URLScanResultRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Lazy retrieval of ONE existing scan. Read-only; never submits/rescans.
    uuid = (req.uuid or "").strip().lower()
    if not re.match(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$", uuid):
        raise HTTPException(status_code=400, detail="Invalid URLScan result UUID.")
    return query_urlscan_result(uuid, _analyst_key(req.urlscan_key, current_user, "urlscan"))

@app.post("/api/urlscan-more")
def urlscan_more(req: URLScanMoreRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # Pagination for historical searches: larger size window, same passive query.
    kind = (req.kind or "").strip().lower()
    value = (req.value or "").strip()
    if not value or "\n" in value or "\r" in value or len(value) > 2000:
        raise HTTPException(status_code=400, detail="Invalid URLScan search value.")
    try:
        size = max(1, min(int(req.size or 25), 100))
    except (TypeError, ValueError):
        size = 25
    key = _analyst_key(req.urlscan_key, current_user, "urlscan")
    if kind in {"domain", "ip", "url"}:
        return query_urlscan(value, kind, key, size=size)
    if kind == "hash":
        return query_urlscan_hash(value, key, size=size)
    if kind == "keyword":
        return query_urlscan_keyword(value, key, size=size)
    if kind == "infra":
        return query_urlscan_infra(value, key, size=size)
    raise HTTPException(status_code=400, detail=f"Unknown URLScan search kind: {req.kind}")

class ArchiveLazyRequest(BaseModel):
    indicator: str = Field("", max_length=300)
    more: str = Field("", max_length=64)


@app.post("/api/archive-lazy")
def archive_lazy(req: ArchiveLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # The next archived addresses of a domain, metadata only. Archived pages are never requested.
    if not is_domain(normalize_domain(req.indicator)):
        raise HTTPException(status_code=400, detail="Invalid Internet Archive domain.")
    return query_archive_historical_urls(req.indicator, req.more)

class PulsediveLazyRequest(BaseModel):
    kind: str = ""
    indicator: str = ""
    iid: str = ""
    tid: str = ""
    fid: str = ""
    feed: str = ""
    organization: str = ""
    query: str = ""
    query_type: str = "auto"
    mode: str = "indicators"
    page: int = 0
    limit: int = 50
    historical: bool = False
    pulsedive_key: str = ""

def _pulsedive_clean_text(value: str, label: str, max_len: int = 500, required: bool = True) -> str:
    text = (value or "").strip()
    if required and not text:
        raise HTTPException(status_code=400, detail=f"Invalid Pulsedive {label}.")
    if "\n" in text or "\r" in text or len(text) > max_len:
        raise HTTPException(status_code=400, detail=f"Invalid Pulsedive {label}.")
    lowered = text.lower()
    if any(marker in lowered for marker in ("analyze", "probe=", "submit=", "qid=", "queue")):
        raise HTTPException(status_code=400, detail="Pulsedive active/submission workflows are blocked.")
    return text

@app.post("/api/pulsedive-lazy")
def pulsedive_lazy(req: PulsediveLazyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req.pulsedive_key = _analyst_key(req.pulsedive_key, current_user, "pulsedive")
    # Passive Pulsedive intelligence only. This is not a generic Pulsedive
    # proxy: analyze.php, probe, submit, queue and QID workflows are unreachable.
    kind = (req.kind or "").strip().lower()
    if kind in {"indicator-properties", "properties"}:
        iid = _require_id(req.iid, "Pulsedive indicator ID", _SAFE_ID_RE)
        return query_pulsedive_indicator_properties(iid, req.pulsedive_key, historical=False)
    if kind in {"indicator-history", "history", "historical-properties"}:
        iid = _require_id(req.iid, "Pulsedive indicator ID", _SAFE_ID_RE)
        return query_pulsedive_indicator_properties(iid, req.pulsedive_key, historical=True)
    if kind in {"indicator-links", "links", "relationships"}:
        iid = _require_id(req.iid, "Pulsedive indicator ID", _SAFE_ID_RE)
        indicator = _pulsedive_clean_text(req.indicator, "indicator", required=False)
        return query_pulsedive_indicator_links(iid, req.pulsedive_key, indicator=indicator)
    if kind == "explore":
        query = _pulsedive_clean_text(req.query or req.indicator, "Explore query", max_len=1000)
        mode = (req.mode or "indicators").strip().lower()
        if mode not in {"indicators", "threats"}:
            raise HTTPException(status_code=400, detail="Invalid Pulsedive Explore mode.")
        try:
            limit = max(1, min(int(req.limit or 50), 250))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid Pulsedive result limit.")
        return query_pulsedive_explore(query, req.pulsedive_key, query_type=req.query_type or "auto", mode=mode, limit=limit)
    if kind == "threat":
        threat = _pulsedive_clean_text(req.query or req.indicator, "threat")
        return query_pulsedive_threat(threat, req.pulsedive_key)
    if kind in {"threat-links", "threat-indicators"}:
        tid = _require_id(req.tid, "Pulsedive threat ID", _SAFE_ID_RE)
        try:
            page = max(0, min(int(req.page or 0), 10))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid Pulsedive page.")
        return query_pulsedive_threat_links(tid, req.pulsedive_key, page=page, summary=False)
    if kind == "feed":
        fid = _require_id(req.fid, "Pulsedive feed ID", _SAFE_ID_RE) if (req.fid or "").strip() else ""
        feed = _pulsedive_clean_text(req.feed, "feed name", required=False)
        org = _pulsedive_clean_text(req.organization, "organization", required=False)
        if not fid and not (feed and org):
            raise HTTPException(status_code=400, detail="Pulsedive feed lookup requires fid or feed plus organization.")
        return query_pulsedive_feed(fid=fid, feed=feed, organization=org, api_key=req.pulsedive_key)
    if kind in {"feed-links", "feed-indicators"}:
        fid = _require_id(req.fid, "Pulsedive feed ID", _SAFE_ID_RE)
        try:
            page = max(0, min(int(req.page or 0), 10))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid Pulsedive page.")
        return query_pulsedive_feed_links(fid, req.pulsedive_key, page=page, summary=False)
    raise HTTPException(status_code=400, detail=f"Unknown Pulsedive lookup kind: {req.kind}")

class KeywordRequest(BaseModel):
    keyword: str
    query_type: str
    abusech_key: str = ""
    otx_key: str = ""
    triage_key: str = ""
    tip_key: str = ""
    malshare_key: str = ""
    rwlive_key: str = ""
    ransomlook_key: str = ""
    ha_key: str = ""
    urlscan_key: str = ""
    silentpush_key: str = ""
    driftnet_key: str = ""
    shodan_key: str = ""
    censys_key: str = ""
    etugen_key: str = ""
    pulsedive_key: str = ""
    fofa_key: str = ""
    validin_key: str = ""
    github_key: str = ""
    dnsdumpster_key: str = ""
    netapi_key: str = ""
    sources: list = Field(default_factory=list)
    github_repos: list = Field(default_factory=list)

    selected_sources: Optional[List[str]] = None

@app.post("/api/query/keyword")
def query_keyword(req: KeywordRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    req = _populate_user_keys(req, current_user["id"])
    kw = req.keyword.strip()
    if not kw:
        raise HTTPException(status_code=400, detail="Keyword cannot be empty.")
    allowed_query_types = {
        "all", "tag", "signature", "malware_family", "yara", "clamav", "imphash", "tlsh",
        "telfhash", "gimphash", "icon_dhash", "file_type",
        "cert_subject", "cert_issuer", "cert_serial",
        "otx_pulse", "sigma", "campaign", "tool", "certificate",
        "domain", "ip", "url", "hash", "repository", "github_user", "github_org",
        "triage_family", "triage_tag", "triage_c2", "triage_botnet",
        "triage_wallet", "triage_domain", "triage_ip", "triage_url",
        "triage_hash",
        "threat_actor", "cve",
        "ransomware_group", "ransomware_victim", "ransomware_country", "ransomware_sector",
        "filename", "malshare_search",
    }
    query_type = (req.query_type or "all").strip() or "all"
    if query_type not in allowed_query_types:
        raise HTTPException(status_code=400, detail=f"Invalid keyword query type: {query_type}")
    return _lookup(req, current_user, do_keyword_intel(kw, query_type, req.abusech_key, req.otx_key, req.triage_key, tip_key=req.tip_key, malshare_key=req.malshare_key, rwlive_key=req.rwlive_key, ha_key=req.ha_key, urlscan_key=req.urlscan_key, silentpush_key=req.silentpush_key, driftnet_key=req.driftnet_key, shodan_key=req.shodan_key, censys_key=req.censys_key, etugen_key=req.etugen_key, pulsedive_key=req.pulsedive_key, fofa_key=req.fofa_key, validin_key=req.validin_key, github_key=req.github_key, dnsdumpster_key=req.dnsdumpster_key, sources=req.sources, github_repos=req.github_repos, selected_sources=req.selected_sources, netapi_key=req.netapi_key))

import requests




class GalaxyRefreshRequest(BaseModel):
    category: str = ""


@app.get("/api/misp-galaxy/categories")
def misp_galaxy_categories(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Allowed search categories/scopes for the Galaxy browser UI."""
    return {
        "categories": {
            key: {"label": spec["label"], "short": spec["short"],
                  "group": spec["group"], "entity": spec["entity"],
                  "file": spec["file"]}
            for key, spec in MISP_GALAXY_CATEGORIES.items()
        },
        "scopes": dict(GALAXY_GROUP_SCOPES),
    }


@app.get("/api/misp-galaxy/search")
def misp_galaxy_search(category: str = "all", q: str = "", limit: int = 100, offset: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Reusable Galaxy search. ``category`` must be a known category key or a
    virtual All-scope (all / all-threat-actors / all-malware-tools); anything
    else is rejected so callers can never reach arbitrary files or paths."""
    scope = (category or "all").strip().lower()
    if categories_for_scope(scope) is None:
        raise HTTPException(status_code=400, detail=f"Unknown galaxy category: {category}")
    try:
        limit = max(1, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        limit = 100
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        offset = 0
    result = search_scope(scope, q or "", limit=limit, offset=offset)
    if result.get("status") == 502:
        raise HTTPException(status_code=502, detail=result["error"])
    return result


@app.get("/api/knowledge/{section}")
def knowledge_browse(section: str, q: str = "", source: str = "", type: str = "", platform: str = "", country: str = "",
                     sector: str = "", region: str = "", limit: int = 24, offset: int = 0,
                     tip_key: str = Depends(_tip_key)):
    """Threat Actors ("threat-actor") and Malware & Tools ("malware-tools") with independent filters.

    Kaspersky records need a TIP key. They are fetched only when that source is selected; other views use the stored snapshot.
    """
    if section not in knowledge_base_mod.SECTIONS:
        raise HTTPException(status_code=404, detail="Unknown knowledge section.")
    actors: List[Dict[str, Any]] = []
    if section == "threat-actor" and tip_key.strip():
        actors = ktip_actor_snapshots_mod.stored_actors(tip_key)
        if source == knowledge_base_mod.KASPERSKY and not actors:
            actors = _ktip_or_raise(ktip_actor_snapshots_mod.actors(tip_key)).get("items") or []
    return knowledge_base_mod.browse(section, q, source, type, platform, country, sector, region, limit, offset, actors)


@app.get("/api/knowledge-entity")
def knowledge_entity(key: str):
    record = knowledge_base_mod.entity(key)
    if record is None:
        raise HTTPException(status_code=404, detail="This record is no longer in the knowledge base.")
    return record


@app.post("/api/misp-galaxy/refresh")
def misp_galaxy_refresh(req: GalaxyRefreshRequest, admin_user: Dict[str, Any] = Depends(require_admin_user)):
    category = (req.category or "").strip().lower()
    if category not in MISP_GALAXY_CATEGORIES:
        raise HTTPException(status_code=400, detail=f"Unknown galaxy category: {req.category}")
    ok = refresh_galaxy(category)
    if not ok:
        raise HTTPException(status_code=502, detail=f"Galaxy refresh failed for: {req.category}")
    return {"category": category, "refreshed": True}


# ---------------------------------------------------------------------------
# YARA section (local-only engine: Rule Explorer / Sample Scanner / Workbench)
# ---------------------------------------------------------------------------
class YaraValidateRequest(BaseModel):
    source: str = ""


class YaraSaveRequest(BaseModel):
    repo: str = ""
    filename: str = ""
    source: str = ""
    overwrite: bool = False


class YaraRuleSaveRequest(BaseModel):
    repo: str = ""
    rule: str = ""
    file: str = ""
    source: str = ""
    is_new: bool = False
    overwrite: bool = True


class YaraRuleDeleteRequest(BaseModel):
    repo: str = ""
    rule: str = ""
    file: str = ""


class YaraRepositorySelection(BaseModel):
    repos: List[str] = []


class YaraCorpusRequest(BaseModel):
    source: str = ""
    corpus_id: str = ""
    negative_id: str = ""
    max_files: int = 0
    per_file_timeout: int = 0


class YaraTestPathRequest(BaseModel):
    source: str = ""
    path: str = ""
    max_files: int = 0
    per_file_timeout: int = 0


@app.get("/api/yara/status")
def yara_status(scope: str = ""):
    explorer_only = (scope or "").strip().lower() == "explorer"
    return {**yara_engine_status(explorer_only=explorer_only), "limits": yara_scan_limits()}


@app.get("/api/yara/repos")
def yara_repos(scope: str = ""):
    repos = yara_discover_explorer_repos() if (scope or "").strip().lower() == "explorer" else yara_discover_repos()
    return {"repos": [{"id": r["id"], "label": r["label"]}
                      for r in repos]}


@app.get("/api/yara/rules/search")
def yara_rules_search(q: str = "", repo: str = "", repos: str = "", limit: int = 100,
                      offset: int = 0, status: str = "all", regex: bool = False,
                      allow_partial: bool = False):
    try:
        limit = max(1, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        limit = 100
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        offset = 0
    return yara_search_rules(q or "", repo_id=(repo or "").strip(),
                             repos=[r.strip() for r in (repos or "").split(",") if r.strip()] or None,
                             limit=limit, offset=offset, status=status,
                             use_regex=bool(regex), allow_partial=bool(allow_partial))


@app.get("/api/yara/rule", tags=["Hunting & Detection"])
def yara_rule(repo: str = Query(..., min_length=1), name: str = Query(..., min_length=1), namespace: str = ""):
    repo = (repo or "").strip()
    name = (name or "").strip()
    if not repo or not name:
        raise HTTPException(status_code=400, detail="repo and name are required")
    out = yara_get_rule_source(repo, name, (namespace or "").strip())
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out


@app.post("/api/yara/rules/export-valid")
def yara_rules_export_valid(req: YaraRepositorySelection):
    from fastapi.responses import FileResponse
    from starlette.background import BackgroundTask

    if not req.repos:
        raise HTTPException(status_code=400, detail="Select at least one repository")
    try:
        path, count, withheld = yara_export_valid_rules(req.repos)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except (OSError, RuntimeError) as e:
        raise HTTPException(status_code=500, detail=str(e)) from e
    return FileResponse(path, media_type="application/zip", filename="mantis-valid-yara-rules.zip",
                        headers={"X-YARA-Rule-Count": str(count), "X-YARA-Rules-Withheld": str(withheld)},
                        background=BackgroundTask(os.unlink, path))


@app.post("/api/yara/rules/delete-invalid")
def yara_rules_delete_invalid(req: YaraRepositorySelection, admin: Dict[str, Any] = Depends(require_admin_user)):
    if not req.repos:
        raise HTTPException(status_code=400, detail="Select at least one repository")
    try:
        return yara_delete_invalid_rules(req.repos)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except (OSError, RuntimeError) as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.post("/api/yara/scan")
async def yara_scan(file: UploadFile = File(...), repos: str = Form("")):
    # Local-only: the upload is scanned in memory and never written to disk.
    data = bytearray()
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        data += chunk
        if len(data) > YARA_MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413,
                                detail=f"Sample exceeds {YARA_MAX_UPLOAD_BYTES} bytes")
    if not data:
        raise HTTPException(status_code=400, detail="Cannot scan an empty file")
    repo_ids = [r.strip() for r in (repos or "").split(",") if r.strip()]
    if not repo_ids:
        raise HTTPException(status_code=400, detail="At least one repository must be selected")
    try:
        # CPU-bound scan (incl. semaphore wait) must not run on the event loop.
        out = await asyncio.to_thread(yara_scan_upload, bytes(data),
                                      file.filename or "upload", repo_ids)
    finally:
        del data
    if "error" in out:
        raise HTTPException(status_code=out.pop("status", 400), detail=out["error"])
    return out


@app.post("/api/yara/validate")
def yara_validate(req: YaraValidateRequest):
    # Temporary isolated compilation; never touches repositories or cache.
    return yara_workbench_validate(req.source or "")


@app.get("/api/yara/workbench/repos")
def yara_workbench_repos():
    return {"repos": yara_writable_repos()}


def _only_admin_replaces(replaces: bool, user: Dict[str, Any]) -> None:
    """Analysts of a Team Server can add rules. The rule files are shared, so only an administrator replaces one."""
    if replaces and user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Only an administrator can replace a shared rule. Save it under a new name.")


@app.post("/api/yara/workbench/save")
def yara_workbench_save_route(req: YaraSaveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    _only_admin_replaces(bool(req.overwrite), current_user)
    out = yara_workbench_save((req.repo or "").strip(), (req.filename or "").strip(),
                              req.source or "", bool(req.overwrite))
    if "error" in out:
        raise HTTPException(status_code=out.pop("status", 400), detail=out["error"])
    return out


@app.post("/api/yara/rule/save")
def yara_rule_save_route(req: YaraRuleSaveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    _only_admin_replaces(bool(req.overwrite) or not req.is_new, current_user)
    out = yara_save_rule_in_repo(
        repo_id=(req.repo or "").strip(),
        file_rel=(req.file or "").strip(),
        source=req.source or "",
        rule_name=(req.rule or "").strip(),
        is_new=bool(req.is_new),
        overwrite=bool(req.overwrite),
    )
    if "error" in out:
        raise HTTPException(status_code=out.pop("status", 400), detail=out["error"])
    return out


@app.delete("/api/yara/rule")
@app.post("/api/yara/rule/delete")
def yara_rule_delete_route(req: YaraRuleDeleteRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    repo = (req.repo or "").strip()
    rule = (req.rule or "").strip()
    if not repo or not rule:
        raise HTTPException(status_code=400, detail="repo and rule name are required for deletion")
    out = yara_delete_rule(repo_id=repo, rule_name=rule, file_rel=(req.file or "").strip())
    if "error" in out:
        raise HTTPException(status_code=out.pop("status", 400), detail=out["error"])
    return out


@app.get("/api/yara/corpus/dirs")
def yara_corpus_dirs():
    # Only directory ids/labels are exposed, never absolute paths.
    return {"dirs": [{"id": d["id"], "label": d["label"]} for d in yara_corpus_roots()]}


@app.post("/api/yara/corpus/test")
def yara_corpus_test_route(req: YaraCorpusRequest):
    try:
        max_files = max(0, int(req.max_files or 0))
    except (TypeError, ValueError):
        max_files = 0
    try:
        per_file_timeout = max(0, int(req.per_file_timeout or 0))
    except (TypeError, ValueError):
        per_file_timeout = 0
    out = yara_corpus_test(req.source or "", (req.corpus_id or "").strip(),
                           (req.negative_id or "").strip(),
                           max_files=max_files, per_file_timeout=per_file_timeout)
    if "error" in out:
        raise HTTPException(status_code=out.pop("status", 400), detail=out["error"])
    return out


def _approved_sample_path(path: str) -> Optional[str]:
    """The real path below an approved sample folder (MANTIS_YARA_CORPUS_DIRS). A workstation has no such limit."""
    raw = (path or "").strip().strip('"').strip("'")
    if not deployment_config.is_server_mode() or not raw:
        return None
    real = os.path.realpath(os.path.abspath(os.path.expanduser(raw)))
    for root in yara_corpus_roots():
        try:
            if os.path.commonpath([os.path.normcase(root["path"]), os.path.normcase(real)]) == os.path.normcase(root["path"]):
                return real
        except ValueError:  # another drive
            continue
    raise HTTPException(status_code=403, detail="On a Team Server only the sample folders approved by the administrator are available.")


@app.post("/api/yara/workbench/test-path")
def yara_workbench_test_path(req: YaraTestPathRequest):
    # Test the Workbench rule against a server-local file or folder.
    # A Team Server reads only below the sample folders that its administrator approved.
    _approved_sample_path(req.path)
    # Plain JSON (no multipart): files are read straight from the given path
    # and scanned in memory, never written anywhere or submitted externally.
    try:
        max_files = max(0, int(req.max_files or 0))
    except (TypeError, ValueError):
        max_files = 0
    try:
        per_file_timeout = max(0, int(req.per_file_timeout or 0))
    except (TypeError, ValueError):
        per_file_timeout = 0
    out = yara_test_path_sources(req.source or "", (req.path or "").strip(),
                                 max_files=max_files, per_file_timeout=per_file_timeout)
    if "error" in out:
        raise HTTPException(status_code=out.pop("status", 400), detail=out["error"])
    return out


@app.get("/api/yara/browse-path")
def yara_browse_path(path: str = ""):
    # Read-only server filesystem browser for picking test targets.
    # Returns names only (never file contents); local-only deployment.
    import string as _string
    raw = (path or "").strip().strip('"').strip("'")
    approved = _approved_sample_path(raw)
    if not raw and deployment_config.is_server_mode():
        return {"path": "", "parent": None, "truncated": False,
                "entries": [{"name": root["label"], "path": root["path"], "is_dir": True} for root in yara_corpus_roots()]}
    if not raw:
        if os.name == "nt":
            drives = [f"{d}:\\" for d in _string.ascii_uppercase
                      if os.path.exists(f"{d}:\\")]
            return {"path": "", "parent": None,
                    "entries": [{"name": d, "path": d, "is_dir": True} for d in drives],
                    "truncated": False}
        raw = "/"
    abs_path = os.path.abspath(os.path.expanduser(raw))
    if not os.path.exists(abs_path):
        raise HTTPException(status_code=400, detail="Path does not exist")
    if os.path.isfile(abs_path) and not os.path.islink(abs_path):
        return {"path": abs_path, "parent": os.path.dirname(abs_path) or None,
                "entries": [], "is_file": True, "truncated": False}
    if not os.path.isdir(abs_path):
        raise HTTPException(status_code=400, detail="Path is not a folder")
    try:
        names = sorted(os.listdir(abs_path))
    except OSError as e:
        raise HTTPException(status_code=400, detail=f"Cannot list folder: {e}")
    entries = []
    truncated = False
    for name in names:
        full = os.path.join(abs_path, name)
        try:
            is_dir = os.path.isdir(full) and not os.path.islink(full)
            is_file = os.path.isfile(full) and not os.path.islink(full)
        except OSError:
            continue
        if not is_dir and not is_file:
            continue
        entries.append({"name": name, "path": full, "is_dir": is_dir})
        if len(entries) >= 500:
            truncated = True
            break
    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    parent = os.path.dirname(abs_path.rstrip("\\/")) or None
    if parent == abs_path:
        parent = None
    if approved and any(os.path.normcase(root["path"]) == os.path.normcase(os.path.realpath(abs_path)) for root in yara_corpus_roots()):
        parent = ""  # back to the list of approved folders
    return {"path": abs_path, "parent": parent, "entries": entries,
            "truncated": truncated}


@app.post("/api/yara/workbench/test-upload")
async def yara_workbench_test_upload(source: str = Form(""), files: List[UploadFile] = File(default=[])):
    # Test the Workbench rule against analyst-uploaded samples. Everything
    # stays in memory; nothing is written to disk or submitted anywhere.
    uploads = []
    total = 0
    for f in files or []:
        data = bytearray()
        while True:
            chunk = await f.read(1024 * 1024)
            if not chunk:
                break
            data += chunk
            if len(data) > YARA_MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413,
                                    detail=f"Sample {(f.filename or 'upload')} exceeds {YARA_MAX_UPLOAD_BYTES} bytes")
        total += len(data)
        if total > YARA_MAX_TEST_BYTES:
            raise HTTPException(status_code=413,
                                detail=f"Upload batch exceeds {YARA_MAX_TEST_BYTES} bytes")
        uploads.append(((f.filename or "upload"), bytes(data)))
        del data
        if len(uploads) >= YARA_MAX_TEST_FILES:
            break
    if not uploads:
        raise HTTPException(status_code=400, detail="No sample files provided")
    try:
        # CPU-bound scan must not run on the event loop.
        out = await asyncio.to_thread(yara_test_upload_sources, source or "", uploads)
    finally:
        del uploads
    if "error" in out:
        raise HTTPException(status_code=out.pop("status", 400), detail=out["error"])
    return out


# -------------------------------------------------------------
# SIGMA RULES SUITE API ENDPOINTS
# -------------------------------------------------------------
class SigmaRuleSaveRequest(BaseModel):
    repo: str
    filename: str
    content: str
    overwrite: bool = True

class SigmaRuleCreateRequest(BaseModel):
    content: str
    repo: str = "custom"
    filename: Optional[str] = None
    overwrite: bool = False

class SigmaRuleDeleteRequest(BaseModel):
    repo: str
    filename: str

class SigmaValidateRequest(BaseModel):
    content: str

class SigmaConvertRequest(BaseModel):
    content: str
    target: str = "all"
    pipeline: Optional[str] = None
    mode: str = "standard"  # standard, ai, ai_repair
    provider: Optional[str] = None
    model: Optional[str] = None

class SigmaSyncRepoRequest(BaseModel):
    repo: str

@app.get("/api/sigma/repos")
def get_sigma_repos():
    return sigma_repos.get_repositories()

@app.get("/api/sigma/stats")
def get_sigma_stats():
    return sigma_repos.get_stats()

@app.get("/api/sigma/rules")
def search_sigma_rules(
    q: str = "",
    repos: str = "",
    level: str = "",
    status: str = "",
    product: str = "",
    category: str = "",
    author: str = "",
    mitre: str = "",
    tag: str = "",
    cve: str = "",
    page: int = 1,
    page_size: int = 24
):
    repo_list = [r.strip() for r in repos.split(",") if r.strip()] if repos else None
    return sigma_repos.search_rules(
        query=q,
        repos=repo_list,
        level=level or None,
        status=status or None,
        logsource_product=product or None,
        logsource_category=category or None,
        author=author or None,
        mitre_id=mitre or None,
        tag=tag or None,
        cve=cve or None,
        page=page,
        page_size=page_size
    )

@app.get("/api/sigma/rule")
def get_sigma_rule(repo: str, path: str):
    rule_data = sigma_repos.get_rule(repo_id=repo, filename_or_id=path)
    if not rule_data:
        raise HTTPException(status_code=404, detail=f"Rule '{path}' not found in repository '{repo}'")
    return rule_data

@app.post("/api/sigma/rule/save")
def save_sigma_rule(req: SigmaRuleSaveRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    target = sigma_repos._safe_target(req.repo, req.filename)
    replaces = bool(target and target.exists()) or req.repo != "custom"
    _only_admin_replaces(replaces, current_user)
    overwrite = req.overwrite and (replaces or not deployment_config.is_server_mode() or current_user.get("role") == "admin")
    res = sigma_repos.save_rule(repo_id=req.repo, filename=req.filename, yaml_content=req.content, overwrite=overwrite)
    if not res.get("success"):
        status = 409 if res.get("conflict") else 400
        raise HTTPException(status_code=status, detail=res.get("message", "Validation/save failed"))
    return res

@app.post("/api/sigma/rule/create")
def create_sigma_rule(req: SigmaRuleCreateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    repo = req.repo or "custom"
    if repo != "custom" or req.overwrite:
        _only_admin_replaces(True, current_user)
    res = sigma_repos.create_rule(yaml_content=req.content, repo_id=repo, filename=req.filename, overwrite=req.overwrite)
    if not res.get("success"):
        status = 409 if res.get("conflict") else 400
        raise HTTPException(status_code=status, detail=res.get("message", "Creation failed"))
    return res

@app.delete("/api/sigma/rule")
def delete_sigma_rule_delete(repo: str, filename: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    return sigma_repos.delete_rule(repo_id=repo, filename=filename)

@app.post("/api/sigma/rule/delete")
def delete_sigma_rule_post(req: SigmaRuleDeleteRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    return sigma_repos.delete_rule(repo_id=req.repo, filename=req.filename)

@app.get("/api/sigma/emerging")
def get_sigma_emerging(category: str = "all", q: str = "", limit: int = 60, offset: int = 0):
    return sigma_repos.get_emerging_threats(category=category, search=q, limit=limit, offset=offset)

@app.get("/api/sigma/mitre")
def get_sigma_mitre():
    return sigma_repos.get_mitre_matrix()

@app.post("/api/sigma/validate")
def validate_sigma_content(req: SigmaValidateRequest):
    return sigma_engine.validate_sigma_rule(req.content)

@app.post("/api/sigma/convert")
def convert_sigma_query(req: SigmaConvertRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    if req.mode != "standard" and sigma_repos.is_restricted_sigma_yaml(req.content):
        raise HTTPException(status_code=403, detail="This Sigma rule has sharing restrictions (TLP) and cannot be sent to an AI provider.")
    if req.target == "all" and req.mode == "standard":
        return sigma_converter.convert_all_targets(req.content, pipeline=req.pipeline)
    else:
        return sigma_converter.convert_sigma_rule(
            req.content,
            target=req.target if req.target != "all" else "splunk",
            pipeline=req.pipeline,
            mode=req.mode,
            provider=req.provider,
            model=req.model,
            scope_id=_ai_user_ctx(current_user)[0] if req.mode != "standard" else None,
        )

@app.post("/api/sigma/repos/sync")
def sync_sigma_repository(req: SigmaSyncRepoRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    res = sigma_updater.sync_repository(req.repo)
    sigma_repos.index_rules(force=True)
    return res

@app.post("/api/sigma/repos/sync-all")
def sync_all_sigma_repositories(admin: Dict[str, Any] = Depends(require_admin_user)):
    res = sigma_updater.download_all_repositories(force=True)
    sigma_repos.index_rules(force=True)
    return {"success": True, "results": res}


class SigmaCloneRequest(BaseModel):
    repo: str
    filename: str
    new_title: Optional[str] = None


class SigmaSourceRequest(BaseModel):
    url: str
    name: Optional[str] = ""
    branch: Optional[str] = ""
    subpath: Optional[str] = ""
    description: Optional[str] = ""
    sync: bool = True


class SigmaSourceUpdateRequest(BaseModel):
    id: str
    name: Optional[str] = None
    branch: Optional[str] = None
    subpath: Optional[str] = None
    description: Optional[str] = None


class SigmaSourceDeleteRequest(BaseModel):
    id: str
    delete_rules: bool = True


@app.post("/api/sigma/sources/add")
def add_sigma_source(req: SigmaSourceRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    """Register an extra GitHub repository as a Sigma rule source (optionally syncing it right away)."""
    res = sigma_updater.add_source(req.url, req.name or "", req.branch or "", req.subpath or "", req.description or "")
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("message", "Could not add source"))
    if req.sync:
        res["sync"] = sigma_updater.sync_repository(res["id"])
    sigma_repos.index_rules(force=True)
    return res


@app.post("/api/sigma/sources/update")
def update_sigma_source(req: SigmaSourceUpdateRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    res = sigma_updater.update_source(req.id, req.name, req.branch, req.subpath, req.description)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("message", "Could not update source"))
    sigma_repos.index_rules(force=True)
    return res


@app.post("/api/sigma/sources/delete")
def delete_sigma_source(req: SigmaSourceDeleteRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    res = sigma_updater.remove_source(req.id, delete_rules=req.delete_rules)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("message", "Could not remove source"))
    sigma_repos.index_rules(force=True)
    return res


@app.get("/api/sigma/custom/rules")
def get_custom_sigma_rules():
    """Return all user-authored custom Sigma rules."""
    return sigma_repos.get_custom_rules()


@app.get("/api/sigma/templates")
def get_sigma_templates():
    """Return all curated starter templates for Sigma rules."""
    return sigma_repos.get_rule_templates()


@app.get("/api/sigma/rule/uuid")
def get_sigma_new_uuid():
    """Generate a standard lowercase UUIDv4 for new Sigma rule authoring."""
    return {"uuid": sigma_repos.generate_uuid()}


@app.post("/api/sigma/rule/clone")
def clone_sigma_rule(req: SigmaCloneRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Clone an existing Sigma rule into a user-customizable custom rule."""
    return sigma_repos.clone_rule(repo_id=req.repo, filename_or_id=req.filename, new_title=req.new_title)


@app.get("/api/sigma/custom/export")
def export_custom_sigma_rules(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Export custom rules whose recorded terms allow redistribution."""
    custom_rules = sigma_repos.get_custom_rules()
    parts = []
    for r in custom_rules:
        detail = sigma_repos.get_rule("custom", r["filename"])
        if detail and detail.get("raw_yaml"):
            raw = detail["raw_yaml"]
            rights = (detail.get("metadata") or {}).get("rights") or {}
            if (rights.get("license") and not rights.get("restricted")
                    and not {"read_license", "license_not_stated", "no_commercial"}.intersection(rights.get("terms") or [])
                    and not sigma_repos.is_restricted_sigma_yaml(raw)):
                parts.append(raw.strip())

    combined = "\n---\n".join(parts) if parts else "# No custom Sigma rules eligible for export.\n"
    from fastapi.responses import Response
    return Response(
        content=combined,
        media_type="text/yaml",
        headers={"Content-Disposition": "attachment; filename=mantis_custom_sigma_rules.yml"}
    )


@app.get("/api/meta/sources")
def get_meta_sources():
    return get_source_metadata()

@app.get("/api/meta/tags")
def get_meta_tags(x_provider_key: str = Header(default=""), current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        headers = {"Content-Type": "application/json"}
        key = _analyst_key(x_provider_key, current_user, "abusech")
        if key:
            headers["Auth-Key"] = key
        resp = requests.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "tag_list"}, headers=headers, timeout=10)
        data = resp.json()
        tags = data.get("data", []) if isinstance(data, dict) else []
        if isinstance(tags, dict):  # keyed by tag name
            tags = list(tags)
        return [t for t in tags if isinstance(t, str)][:500] if isinstance(tags, list) else []
    except Exception:
        return []

@app.get("/api/meta/malware")
def get_meta_malware(x_provider_key: str = Header(default=""), current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        headers = {"Content-Type": "application/json"}
        key = _analyst_key(x_provider_key, current_user, "abusech")
        if key:
            headers["Auth-Key"] = key
        resp = requests.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "malware_list"}, headers=headers, timeout=10)
        data = resp.json()
        return data.get("data", {}) if isinstance(data, dict) else {}
    except Exception:
        return {}

def _tip_feature_call(fn, *args):
    from ktip_features import TipError
    try:
        return fn(*args)
    except TipError as exc:
        # A 401 would sign the analyst out of a MANTIS server, but only the Kaspersky token was refused.
        raise HTTPException(status_code=424 if exc.status == 401 else exc.status, detail=str(exc)) from exc


class TipLookupRequest(BaseModel):
    kind: str
    value: str
    action: str = "quick"


@app.post("/api/ktip/lookup")
def ktip_lookup(req: TipLookupRequest, tip_key: str = Depends(_tip_key), current_user: Dict[str, Any] = Depends(get_current_user)):
    import ktip_features as tip
    from intel_query import query_tip
    value = req.value.strip()
    if req.kind not in {"hash", "ip", "domain", "url"} or not value or len(value) > 4096:
        raise HTTPException(status_code=400, detail="Enter a hash, IP, domain, or URL.")
    if req.kind == "hash" and not re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value):
        raise HTTPException(status_code=400, detail="Enter an MD5, SHA-1, or SHA-256 hash.")
    if req.kind == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Enter a valid IP address.") from exc
    if req.kind == "domain" and not re.fullmatch(r"[\w.-]+", value):
        raise HTTPException(status_code=400, detail="Enter a valid domain.")
    if req.kind == "url" and not value.lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Enter an HTTP or HTTPS URL.")
    tip_key = _analyst_key(tip_key, current_user, "tip")
    if req.action == "quick":
        return _tip_feature_call(tip.quick_lookup, req.kind, value, tip_key)
    if req.action == "detail":
        return _ktip_or_raise(query_tip(req.kind, value, tip_key.strip()))
    if req.action == "similar" and req.kind in tip.SIMILAR_SECTIONS:
        return _tip_feature_call(tip.similar, req.kind, value, tip_key)
    if req.action == "infrastructure" and req.kind == "ip":
        return _tip_feature_call(tip.infrastructure, value, tip_key)
    raise HTTPException(status_code=400, detail="Unsupported Kaspersky lookup action.")


@app.get("/api/ktip/access")
def ktip_access(tip_key: str = Depends(_tip_key)):
    """Last known token, license and quota state. Sends no request to Kaspersky."""
    from ktip_features import infrastructure_ready, saved_access
    return {**saved_access(tip_key), "campaign_infrastructure": infrastructure_ready()} if tip_key.strip() else {}


@app.post("/api/ktip/access")
def ktip_access_check(tip_key: str = Depends(_tip_key)):
    """Reads token, agreement and license state from Kaspersky. Changes nothing there."""
    from ktip_features import check_access, infrastructure_ready
    return {**_tip_feature_call(check_access, tip_key), "campaign_infrastructure": infrastructure_ready()}


@app.get("/api/ktip/reports/search")
def ktip_reports_search(q: str, skip: int = 0, tip_key: str = Depends(_tip_key)):
    from ktip_features import report_search
    if not q.strip() or len(q) > 500 or not 0 <= skip <= 10000:
        raise HTTPException(status_code=400, detail="Enter a report search term.")
    return _tip_feature_call(report_search, q.strip(), tip_key, skip)


class TipReportFileRequest(BaseModel):
    kind: str
    language: str = ""


@app.get("/api/ktip/reports")
def ktip_report_library(start: date, end: date, response: Response, refresh: bool = False, tip_key: str = Depends(_tip_key)):
    """Reports published between two days. Kaspersky is asked only when no list in memory covers them."""
    from ktip_features import report_list
    if end < start or start.year < 2000 or end.year > 2100:
        raise HTTPException(status_code=400, detail="The first day must be before the last day.")
    response.headers["Cache-Control"] = "no-store"
    return _tip_feature_call(report_list, start, end, tip_key, refresh)


@app.get("/api/ktip/reports/{report_id}")
def ktip_report_details(report_id: str, response: Response, tip_key: str = Depends(_tip_key)):
    from ktip_features import report_details
    response.headers["Cache-Control"] = "no-store"
    return _tip_feature_call(report_details, _require_id(report_id, "Kaspersky report ID", _SAFE_ID_RE), tip_key)


@app.post("/api/ktip/reports/{report_id}/file")
def ktip_report_file(report_id: str, req: TipReportFileRequest, tip_key: str = Depends(_tip_key)):
    """Hands one report file to the analyst who asked for it. MANTIS keeps no copy."""
    from ktip_features import REPORT_FILES, report_file
    report_id = _require_id(report_id, "Kaspersky report ID", _SAFE_ID_RE)
    if req.kind not in REPORT_FILES or not re.fullmatch(r"(?:[A-Za-z]{2}(?:-[A-Za-z]{2})?)?", req.language):
        raise HTTPException(status_code=400, detail="Unsupported report file.")
    content, ending, media = _tip_feature_call(report_file, report_id, req.kind, req.language, tip_key)
    return Response(content, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="kaspersky-{report_id}{ending}"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    })


@app.get("/api/ktip/sandbox/{task_id}/{kind}/{md5}")
def ktip_sample_archive(task_id: UUID, kind: str, md5: str, tip_key: str = Depends(_tip_key)):
    from ktip_features import download_sample
    data = _tip_feature_call(download_sample, str(task_id), kind, md5, tip_key)
    return StreamingResponse(iter([data]), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{md5}.zip"', "Cache-Control": "no-store",
    })


def _own_tip_key(tip_key: str) -> str:
    """The snapshot module falls back to the last used token. A request without a token must not get data through it."""
    if not tip_key.strip():
        raise HTTPException(status_code=400, detail="Missing Kaspersky TIP API key")
    return tip_key.strip()


@app.get("/api/ktip/actors")
def get_ktip_actors(force: bool = False, tip_key: str = Depends(_tip_key)):
    return _ktip_or_raise(ktip_actor_snapshots_mod.actors(_own_tip_key(tip_key), force_refresh=force))

@app.get("/api/ktip/actors/{actor_id}")
def get_ktip_actor_profile(actor_id: str, force: bool = False, tip_key: str = Depends(_tip_key)):
    actor_id = _require_id(actor_id, "Kaspersky actor ID", _SAFE_ID_RE)
    profile = _ktip_or_raise(ktip_actor_snapshots_mod.profile(actor_id, _own_tip_key(tip_key), force_refresh=force))
    return {**profile, "display": knowledge_base_mod.kaspersky_display(profile)}

@app.get("/api/ktip/actors/{actor_id}/samples")
def get_ktip_actor_samples(actor_id: str, force: bool = False, tip_key: str = Depends(_tip_key)):
    actor_id = _require_id(actor_id, "Kaspersky actor ID", _SAFE_ID_RE)
    return _ktip_or_raise(ktip_actor_snapshots_mod.samples(actor_id, _own_tip_key(tip_key), force_refresh=force))


def _ktip_or_raise(res):
    """Map Kaspersky TIP backend errors to HTTP statuses: missing key is a
    client error (400, like the other key checks), upstream failures are 500."""
    if "error" not in res:
        return res
    if res["error"] == "No API Key provided":
        raise HTTPException(status_code=400, detail="Missing Kaspersky TIP API key")
    raise HTTPException(status_code=500, detail=res["error"])

# ---------------------------------------------------------------------------
# CTI Articles (local collection: recent feed, details, sources, sync)
# ---------------------------------------------------------------------------
def _cti_call_or_rebuild(label: str, fn):
    try:
        return fn()
    except Exception as e:
        if not cti_db_mod.is_corruption_error(e):
            raise HTTPException(status_code=500, detail=f"{label} failed: {e}")
        logger.warning("%s hit a malformed CTI database; rebuilding local cache", label)
        try:
            # Replaces the database only when the integrity check confirms the damage; readable rows are carried over.
            cti_db_mod.ensure_healthy(repair=True)
            try:
                cti_collect_mod.ensure_registry()
            except Exception as registry_error:
                logger.warning("CTI registry rebuild after cache repair failed: %s", registry_error)
            return fn()
        except Exception as retry_error:
            raise HTTPException(
                status_code=500,
                detail=f"{label} failed after CTI cache rebuild: {retry_error}",
            )


@app.get("/api/cti/articles")
def cti_articles(source: str = "", hours: int = 0, limit: int = 50,
                 offset: int = 0, category: str = "", exclude: str = "",
                 exclude_ids: str = "", source_ids: str = "", include_other: bool = False,
                 has_iocs: bool = False, has_cves: bool = False,
                 has_attack: bool = False, saved_only: bool = False,
                 current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        limit = max(1, min(int(limit or 50), 200))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        offset = 0
    try:
        hours = max(0, int(hours or 0))
    except (TypeError, ValueError):
        hours = 0
    owner = str((current_user or {}).get("id") or (current_user or {}).get("username") or "workstation")
    return _cti_call_or_rebuild(
        "CTI feed",
        lambda: cti_query_mod.recent(source_id=(source or "").strip(),
                                     hours=hours, limit=limit, offset=offset,
                                     category=(category or "").strip(),
                                     exclude_domain=(exclude or "").strip(),
                                     exclude_source_ids=[x.strip() for x in (exclude_ids or "").split(",") if x.strip()][:500],
                                     source_ids=[x for x in source_ids.split(",") if x][:500], include_other=include_other,
                                     has_iocs=has_iocs, has_cves=has_cves, has_attack=has_attack,
                                     saved_only=saved_only, owner_id=owner),
    )


@app.get("/api/cti/search")
def cti_articles_search(q: str = "", limit: int = 50, category: str = "", offset: int = 0, hours: int = 0,
                        source_ids: str = "", include_other: bool = False,
                        has_iocs: bool = False, has_cves: bool = False,
                        has_attack: bool = False, saved_only: bool = False,
                        current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        limit = max(1, min(int(limit or 50), 200))
    except (TypeError, ValueError):
        limit = 50
    owner = str((current_user or {}).get("id") or (current_user or {}).get("username") or "workstation")
    return _cti_call_or_rebuild(
        "CTI search",
        lambda: cti_query_mod.query_cti_articles((q or "").strip(), limit=limit,
                                                 category=(category or "").strip(), include_other=include_other, offset=max(0, offset),
                                                 source_ids=[x for x in source_ids.split(",") if x][:500],
                                                 since=time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - hours * 3600)) if hours > 0 else "",
                                                 has_iocs=has_iocs, has_cves=has_cves, has_attack=has_attack,
                                                 saved_only=saved_only, owner_id=owner),
    )


@app.get("/api/cti/article/{article_id}/image")
def cti_article_image(article_id: int):
    return _cached_image(cti_images_mod.article_image(article_id))


@app.get("/api/cti/logo/{domain}")
def cti_publisher_logo(domain: str):
    return _cached_image(cti_images_mod.publisher_logo(domain))


def _cached_image(found):
    if not found:
        return Response(status_code=404, headers={"Cache-Control": "private, max-age=3600"})
    path, media_type = found
    with open(path, "rb") as handle:
        return Response(handle.read(), media_type=media_type, headers={
            "Cache-Control": "private, max-age=604800", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; sandbox"})


@app.get("/api/cti/article/{article_id}")
def cti_article(article_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        aid = int(article_id)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid article id")
    owner = str((current_user or {}).get("id") or (current_user or {}).get("username") or "workstation")
    out = _cti_call_or_rebuild("CTI article", lambda: cti_query_mod.details(aid, owner_id=owner))
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out


@app.post("/api/cti/article/{article_id}/bookmark")
def cti_article_bookmark_add(article_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner = str((current_user or {}).get("id") or (current_user or {}).get("username") or "workstation")
    ok = _cti_call_or_rebuild("CTI bookmark", lambda: cti_db_mod.set_bookmark(owner, int(article_id), True))
    if not ok:
        raise HTTPException(status_code=404, detail="Article not found")
    return {"article_id": int(article_id), "bookmarked": True}


@app.delete("/api/cti/article/{article_id}/bookmark")
def cti_article_bookmark_remove(article_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner = str((current_user or {}).get("id") or (current_user or {}).get("username") or "workstation")
    _cti_call_or_rebuild("CTI bookmark", lambda: cti_db_mod.set_bookmark(owner, int(article_id), False))
    return {"article_id": int(article_id), "bookmarked": False}


@app.post("/api/cti/article/{article_id}/ai-summary")
def cti_article_ai_summary(article_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.summarize_cti_article(int(article_id), scope_id=scope_id, is_admin=is_admin)
    except Exception as e:
        if not isinstance(e, (TypeError, ValueError, ai_mod.AIUnavailable, ai_mod.AIProviderError, TimeoutError)):
            logger.exception("CTI article AI summary failed")
        _raise_ai_http_error(e, "CTI article AI summary failed")


@app.post("/api/cti/article/{article_id}/ai-iocs")
def cti_article_ai_iocs(article_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return ai_mod.extract_cti_article_iocs(int(article_id), scope_id=scope_id, is_admin=is_admin)
    except Exception as e:
        if not isinstance(e, (TypeError, ValueError, ai_mod.AIUnavailable, ai_mod.AIProviderError, TimeoutError)):
            logger.exception("CTI article AI IOC extraction failed")
        _raise_ai_http_error(e, "CTI article IOC extraction failed")


class CtiExtractionRequest(BaseModel):
    mode: str = Field(default="auto", max_length=30)
    force: bool = False


class CtiReviewEntityRequest(BaseModel):
    expected_version: int
    review_status: Optional[str] = None
    normalized_name: Optional[str] = Field(default=None, max_length=200)
    role: Optional[str] = None
    claim_type: Optional[str] = None
    confidence: Optional[str] = None
    kb_record_id: Optional[str] = Field(default=None, max_length=300)
    aliases: Optional[List[str]] = Field(default=None, max_length=8)


class CtiReviewRelRequest(BaseModel):
    expected_version: int
    review_status: Optional[str] = None
    claim_type: Optional[str] = None
    confidence: Optional[str] = None
    activity_date: Optional[str] = Field(default=None, max_length=10)


class CtiClaimRef(BaseModel):
    kind: str = Field(pattern="^(entity|relationship)$")
    id: int
    version: int


class CtiBulkReviewRequest(BaseModel):
    decision: str
    items: List[CtiClaimRef] = Field(min_length=1, max_length=200)


class CtiPromoteRequest(BaseModel):
    case_id: Optional[int] = None
    name: str = Field(default="", max_length=200)
    description: str = Field(default="", max_length=10000)
    note: str = Field(default="", max_length=5000)
    items: List[CtiClaimRef] = Field(min_length=1, max_length=50)


class CtiKbOverlayRequest(BaseModel):
    overlay_type: str
    source_entity_id: int
    target_kb_id: str = Field(default="", max_length=300)
    canonical_name: str = Field(default="", max_length=200)
    alias_value: str = Field(default="", max_length=200)
    description: str = Field(default="", max_length=600)
    publish: bool = False


class CtiKbOverlayReviewRequest(BaseModel):
    status: str


def _cte_caller(current_user: Dict[str, Any]) -> Dict[str, Any]:
    """Owner scope, name and role of the caller, in the same form as for the AI settings."""
    scope_id, is_admin = _ai_user_ctx(current_user)
    return {"scope_id": scope_id, "actor": str(current_user.get("username") or current_user.get("id") or ""), "is_admin": is_admin}


def _cte_call(work):
    """Run one structured-intelligence request. Unexpected errors are logged and not described to the browser."""
    import cti_intel_extract as cte_mod
    import ti_cases as ti_cases_store
    try:
        return work(cte_mod)
    except (PermissionError, ti_cases_store.AccessDeniedError) as e:
        raise HTTPException(status_code=403, detail=str(e))
    except (cte_mod.ConflictError, ti_cases_store.ConflictError) as e:
        raise HTTPException(status_code=409, detail=str(e))
    except cte_mod.NotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e).strip("'"))
    except ai_mod.AISecurityError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except (ai_mod.AIUnavailable, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("Structured CTI intelligence request failed")
        raise HTTPException(status_code=500, detail="Structured intelligence is not available right now. The server log has the details.")


@app.get("/api/cti/article/{article_id}/extraction")
def cti_article_get_extraction(article_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _cte_call(lambda cte: cte.get_extraction(article_id, **_cte_caller(current_user)))


@app.post("/api/cti/article/{article_id}/extraction")
def cti_article_run_extraction(article_id: int, req: CtiExtractionRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _cte_call(lambda cte: cte.extract_article(article_id, mode=req.mode, force=req.force, **_cte_caller(current_user)))


@app.post("/api/cti/article/{article_id}/promote")
def cti_article_promote(article_id: int, req: CtiPromoteRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Add selected approved claims to a case that the caller may edit, or to a new one."""
    caller = _cte_caller(current_user)
    import ti_cases
    return _cte_call(lambda cte: ti_cases.add_to_case(
        {"case_id": req.case_id, "name": req.name, "description": req.description}, caller["actor"], req.note,
        evidence=cte.case_evidence(article_id, [i.model_dump() for i in req.items]), is_admin=caller["is_admin"]))


@app.patch("/api/cti/extraction/{extraction_id}/entity/{entity_id}")
def cti_extraction_review_entity(extraction_id: int, entity_id: int, req: CtiReviewEntityRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    updates = req.model_dump(exclude_none=True, exclude={"expected_version"})
    return _cte_call(lambda cte: cte.review_entity(extraction_id, entity_id, updates, expected_version=req.expected_version, **_cte_caller(current_user)))


@app.patch("/api/cti/extraction/{extraction_id}/relationship/{rel_id}")
def cti_extraction_review_rel(extraction_id: int, rel_id: int, req: CtiReviewRelRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    updates = req.model_dump(exclude_none=True, exclude={"expected_version"})
    return _cte_call(lambda cte: cte.review_relationship(extraction_id, rel_id, updates, expected_version=req.expected_version, **_cte_caller(current_user)))


@app.post("/api/cti/extraction/{extraction_id}/bulk-review")
def cti_extraction_bulk_review(extraction_id: int, req: CtiBulkReviewRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _cte_call(lambda cte: cte.bulk_review(extraction_id, req.decision, [i.model_dump() for i in req.items], **_cte_caller(current_user)))


@app.get("/api/cti/extraction/{extraction_id}/{kind}/{row_id}/history")
def cti_extraction_row_history(extraction_id: int, kind: str, row_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _cte_call(lambda cte: {"events": cte.row_history(extraction_id, kind, row_id, **_cte_caller(current_user))})


@app.get("/api/cti/kb-candidates")
def cti_kb_candidates(entity_type: str, q: str = "", current_user: Dict[str, Any] = Depends(get_current_user)):
    return _cte_call(lambda cte: {"candidates": cte.kb_candidates(entity_type, q[:200])})


@app.post("/api/cti/kb-overlays")
def cti_kb_overlay_create(req: CtiKbOverlayRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    return _cte_call(lambda cte: cte.create_kb_overlay(req.model_dump(), **_cte_caller(current_user)))


@app.patch("/api/cti/kb-overlays/{overlay_id}")
def cti_kb_overlay_review(overlay_id: int, req: CtiKbOverlayReviewRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    caller = _cte_caller(current_user)
    return _cte_call(lambda cte: cte.review_kb_overlay(overlay_id, req.status, actor=caller["actor"], is_admin=caller["is_admin"]))


@app.get("/api/cti/approved-intel")
def cti_approved_intel(
    entity_type: str = "",
    kb_record_id: str = "",
    canonical_name: str = "",
    country_code: str = "",
    relation_type: str = "",
    cve: str = "",
    limit: int = 100,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    return _cte_call(lambda cte: cte.query_approved_intel(
        entity_type=entity_type, kb_record_id=kb_record_id, canonical_name=canonical_name, country_code=country_code,
        relation_type=relation_type, cve=cve, limit=max(1, min(int(limit), 250))))


@app.get("/api/cti/sources")
def cti_sources():
    def _load_sources():
        out = cti_query_mod.sources_status()
        conn = cti_db_mod.connect()
        try:
            out["articles_total"] = conn.execute(
                "SELECT COUNT(*) FROM articles").fetchone()[0]
            state = cti_db_mod.collection_state(conn)
            out["last_collected"] = state.get("fetched_at") or ""
        finally:
            conn.close()
        out["failed_sources"] = sum(1 for s in out.get("sources", []) if s.get("needs_attention"))
        out["restricted_sources"] = sum(1 for s in out.get("sources", []) if s.get("restricted"))
        return out

    return _cti_call_or_rebuild("CTI sources", _load_sources)


class CtiSourceToggleRequest(BaseModel):
    enabled: bool = True


class CtiSourceAddRequest(BaseModel):
    name: str = ""
    category: str = ""
    feed_url: str = ""


class CtiSourceFeedRequest(BaseModel):
    feed_url: str = ""


class CtiCategoryAddRequest(BaseModel):
    name: str = ""


class CtiCategoryRenameRequest(BaseModel):
    old_name: str = ""
    new_name: str = ""


class CtiCategoryDeleteRequest(BaseModel):
    name: str = ""


class CtiSourceEditRequest(BaseModel):
    name: str = None
    category: str = None
    feed_url: str = None


@app.get("/api/cti/categories")
def cti_categories_list():
    try:
        cats = cti_db_mod.get_categories()
        return {"categories": cats}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch categories: {e}")


@app.post("/api/cti/categories")
def cti_category_add(req: CtiCategoryAddRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    name = (req.name or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="Category name is required")
    cti_db_mod.add_category(name)
    return {"name": name, "created": True}


@app.post("/api/cti/categories/rename")
def cti_category_rename(req: CtiCategoryRenameRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    old_name = (req.old_name or "").strip()
    new_name = (req.new_name or "").strip()
    if not old_name or not new_name:
        raise HTTPException(status_code=400, detail="old_name and new_name are required")
    updated = cti_db_mod.rename_category(old_name, new_name)
    return {"old_name": old_name, "new_name": new_name, "updated_sources": updated}


@app.post("/api/cti/categories/delete")
def cti_category_delete_post(req: CtiCategoryDeleteRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    cat = (req.name or "").strip()
    if not cat:
        raise HTTPException(status_code=400, detail="Category name is required")
    updated = cti_db_mod.delete_category(cat)
    return {"name": cat, "deleted": True, "updated_sources": updated}


@app.delete("/api/cti/categories/{category_name:path}")
def cti_category_delete(category_name: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    cat = (category_name or "").strip()
    if not cat:
        raise HTTPException(status_code=400, detail="Category name is required")
    updated = cti_db_mod.delete_category(cat)
    return {"name": cat, "deleted": True, "updated_sources": updated}


@app.post("/api/cti/sources")
def cti_source_add(req: CtiSourceAddRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    """Manually add a feed URL (operator-pinned, discovery="manual")."""
    url = cti_db_mod._validate_feed_url(req.feed_url)
    if not url:
        raise HTTPException(status_code=400,
                            detail="A valid http(s) feed URL is required")
    host = cti_catalog_mod.feed_host(url) or url
    name = (req.name or "").strip()[:200] or host
    cat = (req.category or "").strip()
    sid = cti_db_mod.source_id_for(url, host)
    # The same feed with another spelling of its address would be collected twice.
    key = cti_collect_mod.feed_key(url)
    exists = next((s for s in cti_db_mod.get_sources() if s["id"] == sid or cti_collect_mod.feed_key(s["feed_url"]) == key), None)
    if exists and exists["id"] != sid:
        return {"id": exists["id"], "created": False}
    cti_db_mod.upsert_source({"feed_url": url, "title": name, "feed_type": "",
                              "category": cat, "description": "", "domain": host,
                              "discovery": "manual"}, keep_name=bool(exists))
    return {"id": sid, "created": not bool(exists)}


@app.delete("/api/cti/sources/{source_id}")
def cti_source_delete(source_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    sid = (source_id or "").strip()
    if not sid:
        raise HTTPException(status_code=400, detail="source id is required")
    if not cti_db_mod.delete_source(sid):
        raise HTTPException(status_code=404, detail="Source not found")
    return {"id": sid, "deleted": True}


@app.post("/api/cti/sources/{source_id}/edit")
def cti_source_edit(source_id: str, req: CtiSourceEditRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    sid = (source_id or "").strip()
    if not sid:
        raise HTTPException(status_code=400, detail="source id is required")
    if not cti_db_mod.edit_source_details(sid, name=req.name, category=req.category, feed_url=req.feed_url):
        raise HTTPException(status_code=404, detail="Source not found or invalid data")
    return {"id": sid, "updated": True}


@app.post("/api/cti/sources/{source_id}/feed")
def cti_source_set_feed(source_id: str, req: CtiSourceFeedRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    """Replace a source's feed URL in place (articles stay linked)."""
    sid = (source_id or "").strip()
    if not sid:
        raise HTTPException(status_code=400, detail="source id is required")
    if not cti_db_mod._validate_feed_url(req.feed_url):
        raise HTTPException(status_code=400,
                            detail="A valid http(s) feed URL is required")
    if not cti_db_mod.set_source_feed(sid, req.feed_url):
        raise HTTPException(status_code=404, detail="Unknown CTI source")
    return {"id": sid, "feed_url": req.feed_url.strip()}


@app.post("/api/cti/sources/{source_id}/toggle")
def cti_source_toggle(source_id: str, req: CtiSourceToggleRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    sid = (source_id or "").strip()
    if not sid:
        raise HTTPException(status_code=400, detail="source id is required")
    if not cti_db_mod.set_source_enabled(sid, bool(req.enabled)):
        raise HTTPException(status_code=404, detail="Unknown CTI source")
    return {"id": sid, "enabled": bool(req.enabled)}


_cti_sync_running = False


@app.get("/api/cti/sync-status")
def cti_sync_status():
    """Progress of the running article collection, or the result of the last one."""
    return {"running": _cti_sync_running or cti_collect_mod.SYNC_LOCK.locked(), **cti_collect_mod.sync_progress}


@app.post("/api/cti/sync")
def cti_sync_now(admin: Dict[str, Any] = Depends(require_admin_user)):
    """Trigger an article sync in the background (registry first). Local DB
    only; never submits anything anywhere."""
    if _cti_sync_running or cti_collect_mod.SYNC_LOCK.locked():
        return {"started": False, "reason": "sync already running"}

    def _run():
        global _cti_sync_running
        _cti_sync_running = True
        try:
            cti_collect_mod.ensure_registry()
            cti_collect_mod.sync_feeds()
        except Exception as e:
            logger.warning("manual CTI sync failed: %s", e)
        finally:
            _cti_sync_running = False

    threading.Thread(target=_run, name="mantis-cti-manual", daemon=True).start()
    return {"started": True}


# ---------------------------------------------------------------------------
# Telegram Intelligence (passive discovery + explicit active investigation)
# ---------------------------------------------------------------------------
class TgInvestigationRequest(BaseModel):
    name: str = ""


class TgBotAddRequest(BaseModel):
    token: str = ""
    chat_id: str = ""
    dest_chat_id: str = ""
    mode: str = "full"
    transport: str = "native"
    max_messages: int = 500
    date_from: str = ""
    date_to: str = ""


class TgValidateRequest(BaseModel):
    token: str = ""


class TgDiscoverRequest(BaseModel):
    abusech_key: str = ""
    urlscan_key: str = ""


class TgToInvestigationRequest(BaseModel):
    investigation_id: str = ""


class TgAuthCodeRequest(BaseModel):
    api_id: int
    api_hash: str = ""
    phone: str = ""


class TgAuthLoginRequest(BaseModel):
    attempt_id: str = ""
    code: str = ""
    password: str = ""


def _tg_actor(user: Dict[str, Any]) -> tuple[str, bool]:
    username = str((user or {}).get("username") or "workstation_user")
    is_admin = (
        str((user or {}).get("role") or "").lower() == "admin"
        or str((user or {}).get("id") or "") == "workstation_user"
        or not deployment_config.is_server_mode()
    )
    return username, is_admin


@app.get("/api/tg/auth/status")
def tg_auth_status(current_user: Dict[str, Any] = Depends(get_current_user)):
    out = tg_mod.auth_status()
    _, is_admin = _tg_actor(current_user)
    if deployment_config.is_server_mode() and not is_admin:
        out["mtproto_permitted"] = False
        out["mtproto_restriction"] = (
            "Mode A uses the shared administrator MTProto session and is restricted to administrators in Team Server mode."
        )
    else:
        out["mtproto_permitted"] = True
    return out


@app.post("/api/tg/auth/send_code")
def tg_auth_send_code(req: TgAuthCodeRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    out = tg_mod.auth_send_code(req.api_id, req.api_hash, req.phone)
    if out.get("error"):
        raise HTTPException(status_code=400, detail=out["error"])
    return out


@app.post("/api/tg/auth/login")
def tg_auth_login(req: TgAuthLoginRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    out = tg_mod.auth_login(req.attempt_id, req.code, req.password)
    if out.get("error"):
        raise HTTPException(status_code=400, detail=out["error"])
    return out


@app.get("/api/tg/auth/verify")
def tg_auth_verify(admin: Dict[str, Any] = Depends(require_admin_user)):
    out = tg_mod.auth_verify()
    if out.get("error"):
        raise HTTPException(status_code=400, detail=out["error"])
    return out


@app.post("/api/tg/auth/logout")
def tg_auth_logout(admin: Dict[str, Any] = Depends(require_admin_user)):
    return tg_mod.auth_logout()


@app.post("/api/tg/info")
def tg_bot_info(req: TgValidateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    out = tg_mod.bot_info(req.token)
    if not out.get("ok"):
        raise HTTPException(status_code=400, detail=out.get("error", "Unable to fetch bot information"))
    return out


@app.get("/api/tg/bots")
def tg_bot_list(current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    return tg_mod.list_bots(owner_id=owner_id, is_admin=is_admin)


@app.post("/api/tg/bots")
def tg_bot_add(req: TgBotAddRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    transport = "manual" if (req.transport or "").strip().lower() == "manual" else "native"
    if transport == "native" and deployment_config.is_server_mode() and not is_admin:
        raise HTTPException(
            status_code=403,
            detail="Mode A uses the shared administrator MTProto session and is restricted to administrators in Team Server mode. Use Mode B with your own bot token.",
        )
    out = tg_mod.add_bot(
        req.token or "",
        (req.chat_id or "").strip(),
        (req.dest_chat_id or "").strip(),
        req.mode or "full",
        transport,
        owner_id=owner_id,
        max_messages=req.max_messages,
        date_from=req.date_from,
        date_to=req.date_to,
    )
    if "error" in out:
        raise HTTPException(status_code=400, detail=out["error"])
    return out


@app.get("/api/tg/bots/{bot_id}")
def tg_bot_get(bot_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    try:
        out = tg_mod.bot_messages_summary((bot_id or "").strip(), owner_id=owner_id, is_admin=is_admin)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Access denied")
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out


@app.post("/api/tg/bots/{bot_id}/validate")
def tg_bot_validate(bot_id: str, req: TgValidateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    bot_id = (bot_id or "").strip()
    token = (req.token or "").strip()
    stored = False
    if not token:
        try:
            bot = tg_mod._get_bot(bot_id, owner_id=owner_id, is_admin=is_admin)
        except PermissionError:
            raise HTTPException(status_code=403, detail="Access denied")
        if not bot:
            raise HTTPException(status_code=404, detail="Bot not found")
        token = tg_mod._job_token(bot_id)
        stored = True
        if not token:
            raise HTTPException(status_code=404, detail="Bot not found")
    out = tg_mod.bot_validate(token)
    if stored:
        conn = tg_mod.connect()
        try:
            if out.get("ok"):
                conn.execute("UPDATE tg_bots SET token_state = 'validated', bot_id = ?,"
                             " username = ?, display_name = ? WHERE id = ?",
                             (out.get("bot_id", ""), out.get("username", ""),
                              out.get("display_name", ""), bot_id))
            else:
                conn.execute("UPDATE tg_bots SET token_state = 'invalid', last_error = ?"
                             " WHERE id = ?", (out.get("error", "")[:300], bot_id))
            conn.commit()
        finally:
            conn.close()
    if not out.get("ok"):
        raise HTTPException(status_code=400, detail=out.get("error", "validation failed"))
    out["stored"] = stored
    return out


@app.post("/api/tg/bots/{bot_id}/diagnose")
def tg_bot_diagnose(bot_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    try:
        bot = tg_mod._get_bot((bot_id or "").strip(), owner_id=owner_id, is_admin=is_admin)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Access denied")
    if not bot:
        raise HTTPException(status_code=404, detail="Bot not found")
    token = tg_mod._job_token((bot_id or "").strip())
    if not token:
        raise HTTPException(status_code=400, detail="Diagnostics only apply to Bot API targets")
    return tg_mod.bot_diagnostics(token)


@app.post("/api/tg/bots/{bot_id}/start")
def tg_bot_start(bot_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    try:
        bot = tg_mod._get_bot((bot_id or "").strip(), owner_id=owner_id, is_admin=is_admin)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Access denied")
    if bot and (bot.get("transport") or "native") == "native" and deployment_config.is_server_mode() and not is_admin:
        raise HTTPException(
            status_code=403,
            detail="Mode A uses the shared administrator MTProto session and is restricted to administrators in Team Server mode.",
        )
    try:
        out = tg_mod.start_bot((bot_id or "").strip(), owner_id=owner_id, is_admin=is_admin)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Access denied")
    if "error" in out:
        raise HTTPException(status_code=400, detail=out["error"])
    return out


@app.post("/api/tg/bots/{bot_id}/stop")
def tg_bot_stop(bot_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    try:
        out = tg_mod.stop_bot((bot_id or "").strip(), paused=False, owner_id=owner_id, is_admin=is_admin)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Access denied")
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out


@app.post("/api/tg/bots/{bot_id}/pause")
def tg_bot_pause(bot_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    try:
        out = tg_mod.stop_bot((bot_id or "").strip(), paused=True, owner_id=owner_id, is_admin=is_admin)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Access denied")
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out


@app.delete("/api/tg/bots/{bot_id}")
def tg_bot_delete(bot_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    owner_id, is_admin = _tg_actor(current_user)
    try:
        out = tg_mod.delete_bot((bot_id or "").strip(), owner_id=owner_id, is_admin=is_admin)
    except PermissionError:
        raise HTTPException(status_code=403, detail="Access denied")
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out


@app.get("/api/tg/messages")
def tg_messages(
    bot_id: str = "",
    text: str = "",
    msg_type: str = "",
    date_from: str = "",
    date_to: str = "",
    limit: int = 200,
    offset: int = 0,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    owner_id, is_admin = _tg_actor(current_user)
    try:
        limit = max(1, min(int(limit or 200), 500))
    except (TypeError, ValueError):
        limit = 200
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        offset = 0
    return tg_mod.query_messages(
        (bot_id or "").strip(), (text or "").strip(),
        (msg_type or "").strip(), (date_from or "").strip(),
        (date_to or "").strip(), limit=limit, offset=offset,
        owner_id=owner_id, is_admin=is_admin,
    )


@app.get("/api/tg/messages/export")
def tg_messages_export(
    format: str = "csv",
    bot_id: str = "",
    text: str = "",
    msg_type: str = "",
    date_from: str = "",
    date_to: str = "",
    limit: int = 10000,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    owner_id, is_admin = _tg_actor(current_user)
    try:
        content, media_type, filename = tg_mod.export_messages(
            fmt=format,
            bot_id=(bot_id or "").strip(),
            text=(text or "").strip(),
            msg_type=(msg_type or "").strip(),
            date_from=(date_from or "").strip(),
            date_to=(date_to or "").strip(),
            limit=limit,
            owner_id=owner_id,
            is_admin=is_admin,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/tg/discover")
def tg_discover(req: TgDiscoverRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # PASSIVE: existing MANTIS provider clients + local CTI only.
    out = {"threatfox": {}, "urlscan": {}, "malwarebazaar": {},
           "cti_articles": {}, "stored": {}}
    out["threatfox"] = tg_mod.discover_threatfox(_analyst_key(req.abusech_key, current_user, "abusech"))
    out["urlscan"] = tg_mod.discover_urlscan(_analyst_key(req.urlscan_key, current_user, "urlscan"))
    out["malwarebazaar"] = tg_mod.discover_malwarebazaar(_analyst_key(req.abusech_key, current_user, "abusech"))
    out["cti_articles"] = tg_mod.discover_cti_articles()
    arts = []
    for key in ("threatfox", "urlscan", "malwarebazaar"):
        arts.extend((out[key] or {}).get("artifacts", []))
    try:
        out["stored"] = tg_mod.store_artifacts(arts)
    except Exception as e:
        out["stored"] = {"error": str(e)[:200]}
    try:
        out["grouped"] = tg_mod.group_discovery(arts)
    except Exception:
        out["grouped"] = {"groups": [], "total": 0, "hosts": 0, "sources": []}
    return out


class TgSearchRequest(BaseModel):
    source: str = ""
    query: str = ""
    size: int = 50
    abusech_key: str = ""
    urlscan_key: str = ""


@app.post("/api/tg/discover/search")
def tg_discover_search(req: TgSearchRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    # PASSIVE per-source search (existing MANTIS clients). Results are
    # normalized AND stored locally like the full discovery run.
    source = (req.source or "").strip().lower()
    query = (req.query or "").strip()
    try:
        size = max(1, min(int(req.size or 50), 100))
    except (TypeError, ValueError):
        size = 50
    if source == "threatfox":
        out = tg_mod.discover_threatfox(_analyst_key(req.abusech_key, current_user, "abusech"),
                                        query or "api.telegram.org", size)
    elif source == "urlscan":
        out = tg_mod.discover_urlscan_query(_analyst_key(req.urlscan_key, current_user, "urlscan"),
                                            query or "api.telegram.org", size)
    else:
        raise HTTPException(status_code=400,
                            detail="source must be threatfox or urlscan")
    if "error" in out and not out.get("artifacts"):
        raise HTTPException(status_code=400, detail=out["error"])
    try:
        out["stored"] = tg_mod.store_artifacts(out.get("artifacts", []))
    except Exception as e:
        out["stored"] = {"error": str(e)[:200]}
    try:
        out["grouped"] = tg_mod.group_discovery(out.get("artifacts", []))
    except Exception:
        out["grouped"] = {"groups": [], "total": 0, "hosts": 0, "sources": []}
    return out


@app.get("/api/tg/artifacts")
def tg_artifacts(kind: str = "", source: str = "", limit: int = 100,
                 offset: int = 0):
    try:
        limit = max(1, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        limit = 100
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        offset = 0
    return tg_mod.list_artifacts((kind or "").strip(), (source or "").strip(),
                                 limit=limit, offset=offset)


@app.post("/api/tg/artifacts/{artifact_id}/validate")
def tg_artifact_validate(artifact_id: int):
    # ACTIVE, manual analyst action only.
    try:
        aid = int(artifact_id)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid artifact id")
    out = tg_mod.validate_artifact(aid)
    if "error" in out:
        raise HTTPException(status_code=400, detail=out["error"])
    return out


class TgDirectValidateRequest(BaseModel):
    value: str = ""


@app.post("/api/tg/artifacts/validate-direct")
def tg_artifact_validate_direct(req: TgDirectValidateRequest):
    # ACTIVE, manual analyst action: validate a pasted value without storing.
    out = tg_mod.bot_validate((req.value or "").strip())
    if not out.get("ok"):
        raise HTTPException(status_code=400, detail=out.get("error", "validation failed"))
    return out


class TgSeedArtifactRequest(BaseModel):
    investigation_id: str = ""
    artifact: dict = {}


@app.get("/api/tg/stream")
def tg_stream(limit: int = 30, x_provider_key: str = Header(default=""), current_user: Dict[str, Any] = Depends(get_current_user)):
    # The key travels in a header. An address with a key would stay in logs and in the browser history.
    try:
        limit = max(1, min(int(limit or 30), 100))
    except (TypeError, ValueError):
        limit = 30
    return tg_mod.aggregate_stream(_analyst_key(x_provider_key, current_user, "abusech"), limit=limit)


# ---------------------------------------------------------------------------
# Telegram Channel Monitoring & Threat Intelligence API
# ---------------------------------------------------------------------------
import tg_channel_monitor

class TgAddChannelReq(BaseModel):
    username: str
    category: str = "threat_actor_public"
    auto_download: bool = True

class TgAddTargetReq(BaseModel):
    value: str
    target_type: str = "domain"
    description: str = ""

@app.get("/api/tg/monitor/channels")
def tg_monitor_channels_list(current_user: Dict[str, Any] = Depends(get_current_user)):
    return tg_channel_monitor.list_monitored_channels()

@app.post("/api/tg/monitor/channels")
def tg_monitor_channel_add(req: TgAddChannelReq, admin: Dict[str, Any] = Depends(require_admin_user)):
    out = tg_channel_monitor.add_monitored_channel(req.username, req.category, req.auto_download)
    if "error" in out:
        raise HTTPException(status_code=400, detail=out["error"])
    return out

@app.delete("/api/tg/monitor/channels/{channel_id}")
def tg_monitor_channel_delete(channel_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    out = tg_channel_monitor.delete_monitored_channel(channel_id)
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out

@app.get("/api/tg/monitor/live-feed")
def tg_monitor_live_feed(
    page: int = 1,
    page_size: int = 20,
    limit: Optional[int] = None,
    category: str = "",
    targets_only: bool = False,
    q: str = "",
    channel_id: str = "",
    since: str = "",
    until: str = "",
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    return tg_channel_monitor.get_live_messages(
        page=page,
        page_size=page_size,
        limit=limit,
        category=category,
        targets_only=targets_only,
        q=q[:200],
        channel_id=channel_id[:100],
        since=since[:40],
        until=until[:40],
    )


@app.get("/api/tg/monitor/targets")
def tg_monitor_targets_list(current_user: Dict[str, Any] = Depends(get_current_user)):
    return tg_channel_monitor.list_target_assets()

@app.post("/api/tg/monitor/targets")
def tg_monitor_target_add(req: TgAddTargetReq, admin: Dict[str, Any] = Depends(require_admin_user)):
    out = tg_channel_monitor.add_target_asset(req.value, req.target_type, req.description)
    if "error" in out:
        raise HTTPException(status_code=400, detail=out["error"])
    return out

@app.delete("/api/tg/monitor/targets/{target_id}")
def tg_monitor_target_delete(target_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
    out = tg_channel_monitor.delete_target_asset(target_id)
    if "error" in out:
        raise HTTPException(status_code=404, detail=out["error"])
    return out

@app.get("/api/tg/monitor/stats")
def tg_monitor_stats(current_user: Dict[str, Any] = Depends(get_current_user)):
    return tg_channel_monitor.get_monitor_stats()


# ---------------------------------------------------------------------------
# Breach Watcher Engine
# ---------------------------------------------------------------------------
class LeakLookupReq(BaseModel):
    query: str = Field("", max_length=253)
    query_type: str = Field("domain", max_length=20)
    key: str = Field("", max_length=500)

@app.get("/api/breach-watcher/feed")
def breach_watcher_feed(page: int = 1, page_size: int = 20, query: str = "", source: str = "", verification: str = "", refresh: bool = False):
    return breach_watcher.get_breach_feed(page=page, page_size=page_size, query=query, source_filter=source, refresh=refresh, verification=verification)

@app.get("/api/breach-watcher/hibp/breaches")
def breach_watcher_hibp_breaches(search: str = "", refresh: bool = False):
    try:
        return breach_watcher.get_hibp_breaches(search=search, force_refresh=refresh, require=True)
    except breach_watcher.ProviderUnavailable as exc:
        raise HTTPException(status_code=502, detail=str(exc))

@app.get("/api/breach-watcher/hibp/latest")
def breach_watcher_hibp_latest(refresh: bool = False):
    return breach_watcher.get_hibp_latest(force_refresh=refresh)

@app.get("/api/breach-watcher/hibp/dataclasses")
def breach_watcher_hibp_dataclasses():
    return breach_watcher.get_hibp_dataclasses()

@app.get("/api/breach-watcher/hibp/breach/{name}")
def breach_watcher_hibp_breach_name(name: str):
    return breach_watcher.get_hibp_breach_by_name(name)

@app.get("/api/breach-watcher/leak-lookup/status")
def breach_watcher_leak_lookup_status(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Whether the check is turned on, for which domains, and whose key it would use. Sends no request."""
    return breach_watcher.leak_lookup_status(_analyst_key("", current_user, "leaklookup"))

@app.post("/api/breach-watcher/leak-lookup/search")
def breach_watcher_leak_lookup(req: LeakLookupReq, response: Response, current_user: Dict[str, Any] = Depends(get_current_user)):
    response.headers["Cache-Control"] = "no-store"
    return breach_watcher.search_leak_lookup(query=req.query, query_type=req.query_type, key=_analyst_key(req.key, current_user, "leaklookup"))

@app.get("/api/breach-watcher/stats")
def breach_watcher_stats(refresh: bool = False):
    return breach_watcher.get_breach_stats(refresh=refresh)



# Sample similarity lives in sample_similarity/ and is mounted as a router.
app.include_router(similarity_router)


# Mount frontend if exists
frontend_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend")
if not os.path.exists(frontend_path):
    os.makedirs(frontend_path)


def _asset_version() -> int:
    """Cache-buster for app.js/styles.css: max mtime of the frontend files.

    Served as ?v= so browsers always refetch JS/CSS after an update instead
    of running stale cached code (stale JS caused real UI bugs before).
    """
    try:
        return int(max(os.path.getmtime(os.path.join(frontend_path, f))
                       for f in ("app.js", "styles.css", "index.html", "similarity.js")))
    except OSError:
        return 0


@app.get("/", include_in_schema=False)
@app.get("/index.html", include_in_schema=False)
def _index():
    from fastapi.responses import HTMLResponse
    try:
        with open(os.path.join(frontend_path, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
    except OSError:
        return HTMLResponse("<h1>MANTIS frontend not found</h1>", status_code=500)

    v = _asset_version() or int(time.time())
    mode = "server" if deployment_config.is_server_mode() else "workstation"
    html = re.sub(r'<body([^>]*)>', f'<body\\1 data-mode="{mode}" class="mantis-{mode}-mode">', html)
    html = re.sub(r'src="app\.js(\?v=[^"]*)?"', f'src="app.js?v={v}"', html)
    html = re.sub(r'src="auth\.js(\?v=[^"]*)?"', f'src="auth.js?v={v}"', html)
    html = re.sub(r'src="top-nav\.js(\?v=[^"]*)?"', f'src="top-nav.js?v={v}"', html)
    html = re.sub(r'src="similarity\.js(\?v=[^"]*)?"', f'src="similarity.js?v={v}"', html)
    html = re.sub(r'href="styles\.css(\?v=[^"]*)?"', f'href="styles.css?v={v}"', html)
    html = re.sub(r'href="auth\.css(\?v=[^"]*)?"', f'href="auth.css?v={v}"', html)
    return HTMLResponse(html, headers={
        "Cache-Control": "no-cache, no-store, must-revalidate",
        "Pragma": "no-cache",
        "Expires": "0"
    })

@app.get("/api/poc/stats")
def api_poc_stats():
    return pocindex_mod.get_stats()

@app.get("/api/poc/year-stats")
def api_poc_year_stats():
    return pocindex_mod.year_source_stats()

@app.get("/api/cti/articles/daily-by-source")
def api_cti_daily_by_source(days: int = 30):
    return cti_db_mod.daily_counts_by_source(days)

@app.get("/api/poc/sync-status")
def api_poc_sync_status():
    """Return the current background sync state so the UI can show progress."""
    return pocindex_mod.get_sync_status()

class CveEnrichRequest(BaseModel):
    cve: str = Field(max_length=40)
    nvd_key: str = ""
    vulncheck_key: str = ""
    refresh: bool = False


def _local_aem_cve_summary(cve_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """Assets of the user's own profiles that a CVE may concern. Never creates aem.db or makes network calls."""
    try:
        from aem import applicability as aem_applicability
        return aem_applicability.cve_summary(cve_id, user)
    except Exception:
        logger.exception("Asset applicability of %s could not be read", cve_id)
        return {"available": False, "error": "Asset applicability could not be read.", "tracked_assets": 0, "matching_assets": 0, "states": {}, "assets": []}


def _approved_cte_cve_relationships(cve_id: str, limit: int = 12) -> Dict[str, Any]:
    """Analyst-approved relationships of a CVE, from the same governed projection as every other module. A failure is reported, not shown as "none"."""
    try:
        import cti_intel_extract as cte_mod
        found = cte_mod.query_approved_intel(cve=cve_id, limit=limit)
        return {"rows": found["relationships"], "total": found["totals"]["relationships"], "error": ""}
    except Exception:
        logger.exception("Approved CTI intelligence for %s could not be read", cve_id)
        return {"rows": [], "total": 0, "error": "Approved structured intelligence could not be read. The server log has the details."}


@app.post("/api/poc/enrich")
def api_poc_enrich(req: CveEnrichRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    """NVD details and history, and VulnCheck KEV when a key is saved. Cached for a day."""
    import cve_enrichment
    keys = {"nvd": req.nvd_key, "vulncheck": req.vulncheck_key}
    try:
        saved = auth_service.get_all_user_api_keys(current_user["id"], mask=False)
        keys = {name: value or _stored_key(saved, name) for name, value in keys.items()}
    except Exception:
        logger.warning("Saved keys were not available for CVE details")
    try:
        out = cve_enrichment.enrich(req.cve, keys["nvd"], keys["vulncheck"], req.refresh, owner=str(current_user["id"]))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    cve_upper = req.cve.strip().upper()
    try:
        mentions = cti_query_mod.article_mentions("cve", cve_upper, limit=10)
        for art in mentions.get("articles") or []:
            art["relationship_type"] = "exact_cve_reference"
    except Exception:
        mentions = {"total": 0, "stories": 0, "articles": []}
    approved_cte = _approved_cte_cve_relationships(cve_upper, limit=12)
    mentions["approved_cte"] = approved_cte["rows"]
    mentions["approved_cte_count"] = approved_cte["total"]
    mentions["approved_cte_error"] = approved_cte["error"]
    out["cti_mentions"] = mentions
    out["aem_applicability"] = _local_aem_cve_summary(cve_upper, current_user)
    return out


@app.get("/api/poc/trending")
def api_poc_trending(limit: int = 20):
    return pocindex_mod.get_trending(limit=limit)

@app.get("/api/poc/search")
def api_poc_search(q: str = "", kev: bool = False, has_poc: bool = False, severity: str = "", source: str = "", limit: int = 50, page: int = 1, sort: str = "NEWEST"):
    limit = max(1, min(limit, 200))
    offset = max(0, (page - 1) * limit)
    found = pocindex_mod.search_poc(
        query=q,
        severity_filter=[s.strip().upper() for s in severity.split(",")] if severity else None,
        source_filter=[s.strip().upper() for s in source.split(",")] if source else None,
        kev_only=kev,
        has_poc_only=has_poc,
        limit=limit,
        offset=offset,
        sort_by=sort
    )
    return {"total": found["total"], "results": [{k: v for k, v in entry.items() if not k.startswith("_")} for entry in found["results"]]}

@app.get("/api/osv/vuln/{vuln_id}")
def api_osv_vuln(vuln_id: str, force: bool = False):
    return pocindex_mod.query_osv_vulnerability(vuln_id, force_refresh=force)

@app.get("/api/osv/ecosystems")
def api_osv_ecosystems(force: bool = False):
    return pocindex_mod.get_osv_ecosystems(force_refresh=force)

@app.get("/api/osv/malicious-stats")
def api_osv_malicious_stats(force: bool = False):
    return pocindex_mod.get_osv_malicious_stats(force_refresh=force)

@app.get("/api/osv/malicious-packages")
def api_osv_malicious_packages(
    q: str = "",
    ecosystem: str = "",
    limit: int = 25,
    offset: int = 0,
    sort: str = "modified_desc",
    include_withdrawn: bool = True,
    live_lookup: bool = False,
):
    return pocindex_mod.query_malicious_packages(
        q=q[:200],
        ecosystem=ecosystem,
        limit=limit,
        offset=offset,
        sort=sort,
        include_withdrawn=include_withdrawn,
        live_lookup=live_lookup,
    )

@app.get("/api/osv/recent")
def api_osv_recent(ecosystem: str = "", malicious: bool = False, limit: int = 50, offset: int = 0,
                   include_details: bool = False, q: str = "", force: bool = False):
    return pocindex_mod.query_osv_recent(
        ecosystem=ecosystem,
        malicious=malicious,
        limit=limit,
        offset=offset,
        include_details=include_details,
        q=q,
        force_refresh=force,
    )

@app.post("/api/osv/query")
def api_osv_query(req: OSVQueryRequest):
    return pocindex_mod.query_osv_package(
        package_name=req.package_name,
        ecosystem=req.ecosystem,
        version=req.version,
        commit=req.commit,
        purl=req.purl,
        force_refresh=req.force_refresh,
    )


_SANDBOXED_HTML_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "sandbox; default-src 'none'; style-src 'unsafe-inline'; "
        "img-src data:; font-src data:"
    ),
}


@app.post("/api/ai/case/{case_id}/assess")
def ai_case_assess_post(case_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.generate_case_assessment_db(case_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI case assess failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case assess failed. Check backend logs for diagnostics.")

@app.get("/api/ai/case/{case_id}/export")
def ai_case_export(case_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    from fastapi.responses import PlainTextResponse
    try:
        data = ai_case_mod.export_case_markdown(case_id)
        return PlainTextResponse(data["markdown"], headers={"Content-Disposition": f"attachment; filename=\"{data['filename']}\""})
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI case export failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case export failed.")

@app.get("/api/ai/case/{case_id}/export-json")
def ai_case_export_json(case_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    from fastapi.responses import JSONResponse
    try:
        case = ai_case_mod.case_for_export(case_id)
        return JSONResponse(
            content=case, 
            headers={"Content-Disposition": f"attachment; filename=\"mantis_case_{case_id}.json\""}
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI case JSON export failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case JSON export failed.")

@app.get("/api/ai/case/{case_id}/export-workspace")
def ai_case_export_workspace(case_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        data = ai_case_mod.export_case_workspace(case_id)
        return Response(data["content"], media_type="application/zip", headers={"Content-Disposition": f"attachment; filename=\"{data['filename']}\""})
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI workspace export failed")
        raise HTTPException(status_code=500, detail="MANTIS AI workspace export failed. Check backend logs for diagnostics.")


class AiCaseAeadRequest(BaseModel):
    case_id: str = ""
    indicator: str = ""
    indicator_type: str = "auto"
    page_context: dict = Field(default_factory=dict)
    selected_sources: list = Field(default_factory=list)
    keys: dict = Field(default_factory=dict)
    github_repos: list = Field(default_factory=list)
    max_enrich_steps: int = 2


@app.post("/api/ai/case/aead-run")
def ai_case_aead_run(req: AiCaseAeadRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return ai_case_mod.run_case_aead(req.dict())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("MANTIS AI AEAD run failed")
        raise HTTPException(status_code=500, detail="MANTIS AI AEAD run failed. Check backend logs for diagnostics.")


@app.get("/api/ai/case/{case_id}/report-html")
def ai_case_report_html(case_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    from fastapi.responses import HTMLResponse
    try:
        data = ai_case_mod.generate_case_html_report(case_id)
        return HTMLResponse(data["html"], headers=_SANDBOXED_HTML_HEADERS)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.exception("MANTIS AI case HTML report generation failed")
        raise HTTPException(status_code=500, detail="MANTIS AI case HTML report generation failed. Check backend logs for diagnostics.")

@app.get("/api/ai/reports")
def ai_reports_list(admin: Dict[str, Any] = Depends(require_admin_user)):  # reports of AI cases, which only administrators open
    try:
        return {"reports": ai_case_mod.list_saved_reports()}
    except Exception as e:
        logger.exception("Listing AI reports failed")
        raise HTTPException(status_code=500, detail="Failed to list AI reports.")


@app.get("/api/ai/reports/{filename}")
def ai_report_get_file(filename: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    from fastapi.responses import HTMLResponse
    reports_dir = os.path.join(ai_case_mod.DATA_DIR, "reports")
    safe_name = os.path.basename(filename)
    fpath = os.path.join(reports_dir, safe_name)
    if not os.path.exists(fpath):
        # Fallback: check if we can regenerate from case_id
        if safe_name.startswith("mantis_report_") and safe_name.endswith(".html"):
            case_id = safe_name.replace("mantis_report_", "").replace(".html", "")
            try:
                data = ai_case_mod.generate_case_html_report(case_id)
                return HTMLResponse(data["html"], headers=_SANDBOXED_HTML_HEADERS)
            except Exception:
                pass
        raise HTTPException(status_code=404, detail="Report not found")
    try:
        with open(fpath, "r", encoding="utf-8") as f:
            return HTMLResponse(f.read(), headers=_SANDBOXED_HTML_HEADERS)
    except Exception as e:
        logger.exception("Serving AI report failed")
        raise HTTPException(status_code=500, detail="Failed to read AI report.")


@app.delete("/api/ai/reports/{filename}")
def ai_report_delete_file(filename: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    reports_dir = os.path.join(ai_case_mod.DATA_DIR, "reports")
    safe_name = os.path.basename(filename)
    fpath = os.path.join(reports_dir, safe_name)
    if not os.path.exists(fpath):
        raise HTTPException(status_code=404, detail="Report not found")
    try:
        os.remove(fpath)
        return {"deleted": True, "filename": safe_name}
    except Exception as e:
        logger.exception("Deleting AI report failed")
        raise HTTPException(status_code=500, detail="Failed to delete AI report.")




_PICKER_LOCK = threading.Lock()


def _run_windows_picker(script: str, start: str, *, label: str = "Native file picker") -> Dict[str, Any]:
    """Run a bounded, single-instance Windows native file/folder dialog in Workstation mode only."""
    if deployment_config.is_server_mode():
        raise HTTPException(status_code=400, detail=f"{label} is disabled in Team Server mode.")
    if os.name != "nt" or os.environ.get("MANTIS_HEADLESS", "").strip().lower() in ("1", "true", "yes"):
        raise HTTPException(status_code=501, detail=f"{label} is only available on interactive Windows Workstations.")
    if not _PICKER_LOCK.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="Another native file selection dialog is already open.")
    try:
        try:
            timeout_s = max(5, min(180, int(os.environ.get("MANTIS_PICKER_TIMEOUT_SECONDS", "45"))))
        except (TypeError, ValueError):
            timeout_s = 45
        env = dict(os.environ)
        env["MANTIS_INITIAL_DIR"] = start
        proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass", "-Command", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.communicate(timeout=3)
            except Exception:
                pass
            return {"cancelled": True, "path": "", "reason": f"Selection timed out after {timeout_s}s."}
        if proc.returncode != 0:
            detail = ((stderr or "") + " " + (stdout or "")).strip()
            raise HTTPException(status_code=500, detail=f"{label} failed: {detail[:300]}")
        selected = (stdout or "").strip().strip('"')
        if not selected:
            return {"cancelled": True, "path": ""}
        return {"cancelled": False, "path": os.path.abspath(os.path.expanduser(selected))}
    finally:
        _PICKER_LOCK.release()


@app.get("/api/binary-lab/select-ghidra")
def binary_lab_select_ghidra(initial: str = "", mode: str = "folder"):
    if deployment_config.is_server_mode():
        raise HTTPException(status_code=400, detail="Native file picker is disabled in Team Server mode.")
    if os.name != "nt":
        raise HTTPException(status_code=501, detail="Native selection is only available on Windows.")
    start = (initial or "").strip().strip('"').strip("'")
    if start and os.path.isfile(start):
        start = os.path.dirname(start)
    if start and not os.path.isdir(start):
        start = ""
    if mode == "file":
        script = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Title = 'Select Ghidra analyzeHeadless executable or ghidraRun'
$dialog.Filter = 'Ghidra files (analyzeHeadless*.bat;ghidraRun*.bat)|analyzeHeadless*.bat;ghidraRun*.bat|Batch files (*.bat;*.cmd)|*.bat;*.cmd|All files (*.*)|*.*'
$dialog.CheckFileExists = $true
$dialog.Multiselect = $false
if ($env:MANTIS_INITIAL_DIR -and (Test-Path -LiteralPath $env:MANTIS_INITIAL_DIR)) {
    $dialog.InitialDirectory = $env:MANTIS_INITIAL_DIR
}
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.FileName)
}
"""
    else:
        script = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = 'Select Ghidra root installation folder (e.g. ghidra_11.2_PUBLIC)'
$dialog.ShowNewFolderButton = $false
if ($env:MANTIS_INITIAL_DIR -and (Test-Path -LiteralPath $env:MANTIS_INITIAL_DIR)) {
    $dialog.SelectedPath = $env:MANTIS_INITIAL_DIR
}
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.SelectedPath)
}
"""
    return _run_windows_picker(script, start)


@app.get("/api/binary-lab/select-ida")
def binary_lab_select_ida(initial: str = ""):
    if deployment_config.is_server_mode():
        raise HTTPException(status_code=400, detail="Native file picker is disabled in Team Server mode.")
    if os.name != "nt":
        raise HTTPException(status_code=501, detail="Native file selection is only available on Windows.")
    start = (initial or "").strip().strip('"').strip("'")
    if start and os.path.isfile(start):
        start = os.path.dirname(start)
    if start and not os.path.isdir(start):
        start = ""
    script = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Title = 'Select IDA Pro executable (idat64.exe or ida64.exe)'
$dialog.Filter = 'IDA executables (idat64*.exe;ida64*.exe;ida*.exe)|idat64*.exe;ida64*.exe;ida*.exe;idat*.exe|Executable files (*.exe)|*.exe|All files (*.*)|*.*'
$dialog.CheckFileExists = $true
$dialog.Multiselect = $false
if ($env:MANTIS_INITIAL_DIR -and (Test-Path -LiteralPath $env:MANTIS_INITIAL_DIR)) {
    $dialog.InitialDirectory = $env:MANTIS_INITIAL_DIR
}
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.FileName)
}
"""
    return _run_windows_picker(script, start)


@app.get("/api/binary-lab/select-goresym")
def binary_lab_select_goresym(initial: str = ""):
    if deployment_config.is_server_mode():
        raise HTTPException(status_code=400, detail="Native file picker is disabled in Team Server mode.")
    if os.name != "nt":
        raise HTTPException(status_code=501, detail="Native file selection is only available on Windows.")
    start = (initial or "").strip().strip('"').strip("'")
    if start and os.path.isfile(start):
        start = os.path.dirname(start)
    if start and not os.path.isdir(start):
        start = ""
    script = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Title = 'Select GoReSym executable (GoReSym.exe)'
$dialog.Filter = 'GoReSym executable (GoReSym*.exe;goresym*.exe)|GoReSym*.exe;goresym*.exe|Executable files (*.exe)|*.exe|All files (*.*)|*.*'
$dialog.CheckFileExists = $true
$dialog.Multiselect = $false
if ($env:MANTIS_INITIAL_DIR -and (Test-Path -LiteralPath $env:MANTIS_INITIAL_DIR)) {
    $dialog.InitialDirectory = $env:MANTIS_INITIAL_DIR
}
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.FileName)
}
"""
    return _run_windows_picker(script, start)


@app.get("/api/binary-lab/select-ilspycmd")
def binary_lab_select_ilspycmd(initial: str = ""):
    if deployment_config.is_server_mode():
        raise HTTPException(status_code=400, detail="Native file picker is disabled in Team Server mode.")
    if os.name != "nt":
        raise HTTPException(status_code=501, detail="Native file selection is only available on Windows.")
    start = (initial or "").strip().strip('"').strip("'")
    if start and os.path.isfile(start):
        start = os.path.dirname(start)
    if start and not os.path.isdir(start):
        start = ""
    script = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Title = 'Select ILSpyCmd binary (ilspycmd.exe or ilspycmd.dll)'
$dialog.Filter = 'ILSpyCmd binary (ilspycmd*.exe;ilspycmd*.dll)|ilspycmd*.exe;ilspycmd*.dll|Executable files (*.exe)|*.exe|All files (*.*)|*.*'
$dialog.CheckFileExists = $true
$dialog.Multiselect = $false
if ($env:MANTIS_INITIAL_DIR -and (Test-Path -LiteralPath $env:MANTIS_INITIAL_DIR)) {
    $dialog.InitialDirectory = $env:MANTIS_INITIAL_DIR
}
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.FileName)
}
"""
    return _run_windows_picker(script, start)



@app.get("/api/binary-lab/select-folder")
def binary_lab_select_folder(initial: str = ""):
    if deployment_config.is_server_mode():
        raise HTTPException(status_code=400, detail="Native file picker is disabled in Team Server mode.")
    if os.name != "nt":
        raise HTTPException(status_code=501, detail="Native folder selection is only available on Windows.")
    start = (initial or "").strip().strip('"').strip("'")
    if start and not os.path.isdir(start):
        start = ""
    script = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = 'Select directory of binary samples for Binary Lab'
$dialog.ShowNewFolderButton = $false
if ($env:MANTIS_INITIAL_DIR -and (Test-Path -LiteralPath $env:MANTIS_INITIAL_DIR)) {
    $dialog.SelectedPath = $env:MANTIS_INITIAL_DIR
}
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.SelectedPath)
}
"""
    return _run_windows_picker(script, start)


@app.get("/api/binary-lab/select-executable")
def binary_lab_select_executable(initial: str = ""):
    if deployment_config.is_server_mode():
        raise HTTPException(status_code=400, detail="Native file picker is disabled in Team Server mode.")
    if os.name != "nt":
        raise HTTPException(status_code=501, detail="Native file selection is only available on Windows.")
    start = (initial or "").strip().strip('"').strip("'")
    if start and os.path.isfile(start):
        start = os.path.dirname(start)
    if start and not os.path.isdir(start):
        start = ""
    script = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Title = 'Select CLI or Application Executable (.exe, .cmd, .bat)'
$dialog.Filter = 'Executable files (*.exe;*.cmd;*.bat)|*.exe;*.cmd;*.bat|All files (*.*)|*.*'
$dialog.CheckFileExists = $true
$dialog.Multiselect = $false
if ($env:MANTIS_INITIAL_DIR -and (Test-Path -LiteralPath $env:MANTIS_INITIAL_DIR)) {
    $dialog.InitialDirectory = $env:MANTIS_INITIAL_DIR
}
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.FileName)
}
"""
    return _run_windows_picker(script, start)


def _lab_view(result: Any, user: Dict[str, Any]) -> Any:
    """Job records, logs and settings name folders of the server. Analysts of a Team Server get them without these."""
    return result if _sees_host_paths(user) else binary_lab_mod.without_host_paths(result, folders=analysis_engines.folders())


@app.get("/api/binary-lab/status")
def binary_lab_status(current_user: Dict[str, Any] = Depends(get_current_user)):
    return _lab_view(binary_lab_mod.engine_status(), current_user)


class ToolInstallRequest(BaseModel):
    tools: List[str] = []
    ida_url: Optional[str] = None


@app.get("/api/binary-lab/tools")
def binary_lab_tools_status(admin: Dict[str, Any] = Depends(require_admin_user)):
    return _tools_status()


def _tools_status() -> Dict[str, Any]:
    return {**tool_installer.status(), "engines": analysis_engines.states(host_paths=True)}


class EnginePathRequest(BaseModel):
    path: str = ""


@app.put("/api/binary-lab/tools/{engine}/path")
def binary_lab_engine_path(engine: Literal["ida", "ghidra", "goresym", "ilspycmd"], req: EnginePathRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    """Saves where an engine is on this host. An empty path goes back to automatic detection."""
    try:
        analysis_engines.set_path(engine, req.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _tools_status()


@app.post("/api/binary-lab/tools/{engine}/check")
def binary_lab_engine_check(engine: Literal["ida", "ghidra", "goresym", "ilspycmd"], admin: Dict[str, Any] = Depends(require_admin_user)):
    """Runs an engine once on a few harmless bytes. The result appears in the status of the tools."""
    try:
        analysis_engines.start_check(engine)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return _tools_status()


@app.post("/api/binary-lab/tools/ida-upload")
async def binary_lab_tools_ida_upload(file: UploadFile = File(...), admin: Dict[str, Any] = Depends(require_admin_user)):
    """Accept the admin's own licensed IDA Pro for Linux zip and place it in the tools folder."""
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Upload the IDA Pro for Linux .zip archive.")
    limit = tool_installer.MAX_IDA_BYTES
    dest = tool_installer.upload_destination()
    written = 0
    try:
        with open(dest, "wb") as fh:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > limit:
                    raise HTTPException(status_code=413, detail="IDA archive is larger than the 4 GB limit.")
                fh.write(chunk)
        return tool_installer.start_ida_upload(dest, file.filename)
    except HTTPException:
        dest.unlink(missing_ok=True)
        raise
    except RuntimeError as exc:
        dest.unlink(missing_ok=True)
        raise HTTPException(status_code=409, detail=str(exc))


class IdaLocateRequest(BaseModel):
    path: str


@app.get("/api/binary-lab/tools/ida-browse")
def binary_lab_tools_ida_browse(initial: str = "", admin: Dict[str, Any] = Depends(require_admin_user)):
    """Windows: native folder picker to choose the existing IDA Pro installation folder."""
    if deployment_config.is_server_mode():
        raise HTTPException(status_code=400, detail="Native folder picker is disabled in Team Server mode.")
    if os.name != "nt":
        raise HTTPException(status_code=501, detail="Folder picker is only available on Windows.")
    start = (initial or "").strip().strip('"').strip("'")
    if start and not os.path.isdir(start):
        start = ""
    script = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = 'Select your IDA Pro installation folder (contains idat64.exe)'
$dialog.ShowNewFolderButton = $false
if ($env:MANTIS_INITIAL_DIR -and (Test-Path -LiteralPath $env:MANTIS_INITIAL_DIR)) {
    $dialog.SelectedPath = $env:MANTIS_INITIAL_DIR
}
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.SelectedPath)
}
"""
    return _run_windows_picker(script, start, label="IDA folder picker")


@app.post("/api/binary-lab/tools/ida-locate")
def binary_lab_tools_ida_locate(req: IdaLocateRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    """Windows: record an existing IDA Pro folder (must contain idat64.exe / ida64.exe)."""
    try:
        return tool_installer.locate_ida_folder(req.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/binary-lab/tools/install")
def binary_lab_tools_install(req: ToolInstallRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        return tool_installer.start_install(req.tools, req.ida_url)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/binary-lab/settings")
def binary_lab_settings(current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    return _lab_view({**binary_lab_mod.get_settings(mask=True, scope_id=scope_id, is_admin=is_admin), "engines": analysis_engines.states()}, current_user)


@app.post("/api/binary-lab/settings")
def binary_lab_settings_save(req: dict, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        saved = binary_lab_mod.save_settings(req or {}, scope_id=scope_id, is_admin=is_admin)
        return _lab_view({**saved, "engines": analysis_engines.states()}, current_user)
    except Exception as exc:
        _raise_ai_http_error(exc, "Binary Lab settings save failed")


@app.post("/api/binary-lab/credentials/clear")
def binary_lab_credentials_clear(req: Optional[dict] = None, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    provider = str((req or {}).get("provider") or "").strip()
    if not provider:
        raise HTTPException(status_code=400, detail="Provider is required.")
    try:
        return binary_lab_mod.clear_provider_api_key(provider, scope_id=scope_id, is_admin=is_admin)
    except Exception as exc:
        _raise_ai_http_error(exc, "Failed to clear Binary Lab credential")


@app.post("/api/binary-lab/models/discover")
def binary_lab_models_discover(req: Optional[dict] = None, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return binary_lab_mod.discover_provider_models(req or {}, scope_id=scope_id, is_admin=is_admin)
    except Exception as exc:
        _raise_ai_http_error(exc, "Binary Lab model discovery failed")


@app.post("/api/binary-lab/test-provider")
def binary_lab_test_provider(req: dict = None, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return binary_lab_mod.test_provider_connection(req or {}, scope_id=scope_id, is_admin=is_admin)
    except Exception as exc:
        _raise_ai_http_error(exc, "Binary Lab connection test failed")


def _lab_job_access(job_id: str, current_user: Dict[str, Any] = Depends(get_current_user)) -> None:
    """Every route of one Binary Lab job. A job of another person looks like one that does not exist."""
    try:
        scope_id, is_admin = _ai_user_ctx(current_user)
        binary_lab_mod.require_access(job_id, scope_id=scope_id, is_admin=is_admin)
    except ai_mod.AISecurityError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/binary-reversing/jobs/{job_id}/samples/{sample_index}", dependencies=[Depends(_lab_job_access)])
def binary_reversing_workspace(job_id: str, sample_index: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return binary_reversing_mod.workspace(job_id, sample_index)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/binary-reversing/jobs/{job_id}/samples/{sample_index}/functions/{address}", dependencies=[Depends(_lab_job_access)])
def binary_reversing_function(job_id: str, sample_index: int, address: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return binary_reversing_mod.function_code(job_id, sample_index, address)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.put("/api/binary-reversing/jobs/{job_id}/samples/{sample_index}/functions/{address}/note", dependencies=[Depends(_lab_job_access)])
def binary_reversing_note(job_id: str, sample_index: int, address: str, payload: dict, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return binary_reversing_mod.save_note(job_id, sample_index, address, payload.get("text", ""), current_user.get("username", "analyst"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/binary-lab/jobs")
def binary_lab_jobs(limit: int = 50, sample_sha256: str = "", current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    if sample_sha256 and not re.fullmatch(r"[a-fA-F0-9]{64}", sample_sha256):
        raise HTTPException(status_code=422, detail="Expected a SHA-256 sample identity.")
    return _lab_view(binary_lab_mod.list_jobs(limit=limit, scope_id=scope_id, is_admin=is_admin, sample_sha256=sample_sha256.lower()), current_user)


@app.get("/api/binary-lab/jobs/{job_id}", dependencies=[Depends(_lab_job_access)])
def binary_lab_job(job_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return _lab_view(binary_lab_mod.get_job(job_id), current_user)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/binary-lab/jobs/{job_id}/catalogs", dependencies=[Depends(_lab_job_access)])
def binary_lab_job_catalogs(job_id: str, sample_index: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return _lab_view(binary_lab_mod.get_job_catalogs(job_id, sample_index=sample_index), current_user)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/binary-lab/jobs/{job_id}/triage", dependencies=[Depends(_lab_job_access)])
def binary_lab_job_triage(job_id: str, sample_index: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return _lab_view(binary_lab_mod.get_job_triage(job_id, sample_index=sample_index), current_user)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/api/binary-lab/jobs/{job_id}/ida-log", dependencies=[Depends(_lab_job_access)])
def binary_lab_job_ida_log(job_id: str, sample_index: int = 0, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return _lab_view(binary_lab_mod.get_job_ida_log(job_id, sample_index=sample_index), current_user)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


def _binary_lab_evidence(file_id: int, settings: dict, scope_id: str, is_admin: bool, user: Dict[str, Any]) -> Dict[str, Any]:
    """A job for one file of an own evidence collection. The job gets a private copy, which is deleted with it."""
    import evidence_collections as evidence_mod
    import opendir_routes
    folder = binary_lab_mod.UPLOADS_DIR / f"upload-{secrets.token_hex(6)}"
    try:
        copy = evidence_mod.lab_copy(file_id, opendir_routes._access(user, "owner_id"), folder)
        return _lab_view(binary_lab_mod.start_job([str(copy)], settings, scope_id=scope_id, is_admin=is_admin), user)
    except Exception as exc:
        shutil.rmtree(folder, ignore_errors=True)
        if isinstance(exc, evidence_mod.NotFound):
            raise HTTPException(status_code=404, detail=str(exc))
        if isinstance(exc, evidence_mod.Refused):
            raise HTTPException(status_code=409, detail=str(exc))
        _raise_ai_http_error(exc, "Binary Lab job start failed")


@app.post("/api/binary-lab/jobs/path")
def binary_lab_start_path(payload: dict, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    path = str(payload.get("path") or "").strip()
    if not path:
        raise HTTPException(status_code=400, detail="Missing path")
    if evidence := re.fullmatch(r"evidence:(\d{1,18})", path):
        return _binary_lab_evidence(int(evidence[1]), payload.get("settings") or {}, scope_id, is_admin, current_user)
    try:
        return _lab_view(binary_lab_mod.create_job_from_path(path, payload.get("settings") or {}, scope_id=scope_id, is_admin=is_admin), current_user)
    except Exception as exc:
        _raise_ai_http_error(exc, "Binary Lab job start failed")


@app.post("/api/binary-lab/jobs/upload")
def binary_lab_start_upload(
    files: List[UploadFile] = File(...),
    config: str = Form(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    scope_id, is_admin = _ai_user_ctx(current_user)
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded")
    try:
        overrides = json.loads(config or "{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid config JSON: {exc}")
    try:
        return _lab_view(binary_lab_mod.create_job_from_uploads(files, overrides, scope_id=scope_id, is_admin=is_admin), current_user)
    except Exception as exc:
        _raise_ai_http_error(exc, "Binary Lab upload job failed")


@app.post("/api/binary-lab/jobs/{job_id}/cancel", dependencies=[Depends(_lab_job_access)])
def binary_lab_cancel_job(job_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        cancelled = binary_lab_mod.cancel_job(job_id, scope_id=scope_id, is_admin=is_admin)
    except ai_mod.AISecurityError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    if not cancelled:
        raise HTTPException(status_code=404, detail="Job not running or already stopped.")
    return {"cancelled": True}


@app.post("/api/binary-lab/jobs/{job_id}/resume", dependencies=[Depends(_lab_job_access)])
def binary_lab_resume_job(job_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(current_user)
    try:
        return _lab_view(binary_lab_mod.resume_job(job_id, scope_id=scope_id, is_admin=is_admin), current_user)
    except Exception as exc:
        _raise_ai_http_error(exc, "Binary Lab job resume failed")


@app.post("/api/binary-lab/jobs/{job_id}/samples/{sample_index}/report", dependencies=[Depends(_lab_job_access)])
def binary_lab_retry_report(job_id: str, sample_index: int, user: Dict[str, Any] = Depends(get_current_user)):
    scope_id, is_admin = _ai_user_ctx(user)
    try:
        return _lab_view(binary_lab_mod.retry_sample_report(job_id, sample_index, scope_id=scope_id, is_admin=is_admin), user)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.delete("/api/binary-lab/jobs/{job_id}")
def binary_lab_delete_job(job_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
    try:
        binary_lab_mod.delete_job(job_id)
        return {"deleted": True}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/binary-lab/jobs/{job_id}/artifacts", dependencies=[Depends(_lab_job_access)])
def binary_lab_job_artifacts(job_id: str):
    try:
        return binary_lab_mod.list_artifacts(job_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/binary-lab/jobs/{job_id}/artifacts/{artifact_path:path}", dependencies=[Depends(_lab_job_access)])
def binary_lab_job_artifact(job_id: str, artifact_path: str, download: bool = False):
    try:
        abs_path = binary_lab_mod.artifact_path(job_id, artifact_path)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    from fastapi.responses import FileResponse

    suffix = abs_path.suffix.lower()
    media_type = None
    if suffix in (".html", ".htm"):
        media_type = "text/html; charset=utf-8"
    elif suffix == ".pdf":
        media_type = "application/pdf"
    elif suffix in (".md", ".txt", ".json", ".log"):
        media_type = "text/plain; charset=utf-8"

    headers = {"X-Content-Type-Options": "nosniff"}
    if suffix in (".html", ".htm"):
        headers["Content-Security-Policy"] = (
            "sandbox; frame-ancestors 'self'; default-src 'none'; style-src 'unsafe-inline'; "
            "img-src data:; font-src data:"
        )
        headers["X-Frame-Options"] = "SAMEORIGIN"

    if download:
        return FileResponse(str(abs_path), filename=abs_path.name, media_type=media_type,
                            content_disposition_type="attachment", headers=headers)
    return FileResponse(str(abs_path), media_type=media_type, content_disposition_type="inline", headers=headers)


@app.get("/api/binary-lab/jobs/{job_id}/download", dependencies=[Depends(_lab_job_access)])
def binary_lab_download_job(job_id: str):
    from fastapi.responses import FileResponse
    from starlette.background import BackgroundTask
    try:
        archive = binary_lab_mod.zip_output(job_id)
        return FileResponse(
            str(archive),
            media_type="application/zip",
            filename=f"{job_id}.zip",
            background=BackgroundTask(archive.unlink, missing_ok=True),
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/binary-lab/jobs/{job_id}/case/preview", dependencies=[Depends(_lab_job_access)])
def binary_lab_case_preview(job_id: str, sample_index: int = 0):
    try:
        return binary_lab_mod.case_evidence(job_id, sample_index)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/binary-lab/jobs/{job_id}/case", dependencies=[Depends(_lab_job_access)])
def binary_lab_create_case(job_id: str, payload: dict = None):
    try:
        sample_idx = int((payload or {}).get("sample_index", 0))
        selected = (payload or {}).get("selected")
        if selected is not None and (
            not isinstance(selected, list) or any(type(index) is not int for index in selected)
        ):
            raise HTTPException(status_code=422, detail="Select evidence by its preview index.")
        return binary_lab_mod.create_case_from_job(job_id, sample_index=sample_idx, selected=selected)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# Domain routers extracted in Phase 6 (Malware Repository & Credential Stealer)
from routers.malware_db_routes import build_router as build_malware_db_router
from routers.credential_stealer_routes import build_router as build_credential_stealer_router
from routers.api_catalog_routes import build_router as build_api_catalog_router, every_route
from routers.visualizations_routes import build_router as build_visualizations_router
from routers.aem_routes import build_router as build_aem_router
from routers.enterprise_routes import build_router as build_enterprise_router
from routers.agentic_routes import build_router as build_agentic_router
import hermes_runs
app.include_router(build_malware_db_router(get_current_user, require_admin_user))
app.include_router(build_credential_stealer_router(get_current_user, require_admin_user))
app.include_router(build_visualizations_router(get_current_user, require_admin_user))
app.include_router(build_aem_router(get_current_user, require_admin_user))
app.include_router(build_enterprise_router(get_current_user, require_admin_user))
app.include_router(build_agentic_router(get_current_user, require_admin_user))
app.include_router(build_api_catalog_router(app))



def _apply_default_openapi_tags(target_app: FastAPI) -> None:
    """Assign consistent OpenAPI module tags to untagged /api/* routes (single source of truth)."""
    _PREFIX_TAGS = (
        ("/api/auth", "Users & Auth"),
        ("/api/deployment", "Deployment Mode"),
        ("/api/catalog", "API Reference"),
        ("/api/meta", "System & Meta"),
        ("/api/ai", "MANTIS AI"),
        ("/api/aead", "MANTIS AI"),
        ("/api/ti/", "TI Case Manager"),
        ("/api/binary-lab", "Malware Lab"),
        ("/api/binary-reversing", "Malware Lab"),
        ("/api/reversing", "Malware Lab"),
        ("/api/malware-db", "Malware Lab"),
        ("/api/samples", "Malware Lab"),
        ("/api/similarity", "Malware Lab"),
        ("/api/sigma", "Hunting & Detection"),
        ("/api/yara", "Hunting & Detection"),
        ("/api/hunting", "Hunting & Detection"),
        ("/api/vt/", "Hunting & Detection"),
        ("/api/infra", "C2 & Infrastructure"),
        ("/api/opendir", "C2 & Infrastructure"),
        ("/api/c2", "C2 & Infrastructure"),
        ("/api/exposure", "C2 & Infrastructure"),
        ("/api/ransom", "Threat Intelligence"),
        ("/api/cti", "Threat Intelligence"),
        ("/api/todays-intel", "Threat Intelligence"),
        ("/api/intel", "Threat Intelligence"),
        ("/api/poc", "Threat Intelligence"),
        ("/api/osv", "Threat Intelligence"),
        ("/api/feeds", "Threat Intelligence"),
        ("/api/galaxy", "Knowledge Base"),
        ("/api/ktip", "Knowledge Base"),
        ("/api/x-monitor", "Threat Monitoring"),
        ("/api/breach", "Threat Monitoring"),
        ("/api/credential-stealer", "Stealer Intelligence"),
        ("/api/tg/auth", "Telegram Authentication"),
        ("/api/tg", "Telegram Toolkit"),
        ("/api/discord", "Discord Intelligence"),
        ("/api/agentic", "Agentic AI"),
        ("/api/agent", "Agent & MCP"),
        ("/api/user/", "Settings & API Keys"),
        ("/api/settings", "Settings & API Keys"),
        ("/api/netapi", "Settings & API Keys"),
    )
    for route in every_route(target_app):
        path = getattr(route, "path", "")
        if not path.startswith("/api/"):
            continue
        tags = getattr(route, "tags", None)
        if tags:
            continue
        p = path.lower()
        assigned = "IOC Search & Utilities"
        for prefix, label in _PREFIX_TAGS:
            if p.startswith(prefix):
                assigned = label
                break
        route.tags = [assigned]


_apply_default_openapi_tags(app)

# Mount frontend static files as fallback route (must remain at the end of the file)
class FrontendFiles(StaticFiles):
    def lookup_path(self, path: str):
        try:
            return super().lookup_path(path)
        except (OSError, ValueError):  # Windows refuses names with a colon, or takes "a:" for a drive. Such a file does not exist.
            return "", None


app.mount("/", FrontendFiles(directory=frontend_path, html=True), name="frontend")


