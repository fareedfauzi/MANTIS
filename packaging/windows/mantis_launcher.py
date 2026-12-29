"""Windows portable launcher for MANTIS (PyInstaller --onedir entrypoint).

Keeps backend/, frontend/, backend/data/, and .env next to MANTIS.exe so all
existing __file__-relative paths in backend/*.py resolve identically to run.bat
without modifying any MANTIS application source code.
"""
from __future__ import annotations

import argparse
import multiprocessing
import os
import socket
import sys
import threading
import time
import traceback
import webbrowser
from pathlib import Path


def _app_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def _wait_and_open_browser(host: str, port: int, timeout_s: float = 30.0) -> None:
    url = f"http://{host}:{port}"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                webbrowser.open(url)
                return
        except OSError:
            time.sleep(0.35)


def _prompt_mode() -> str:
    print()
    print("=" * 70)
    print("  MANTIS Deployment Mode Selection")
    print("=" * 70)
    print("  [1] Workstation Mode  (Default: local PC, host file pickers enabled)")
    print("  [2] Team Server Mode  (Shared server, web uploads & staging)")
    print("=" * 70)
    choice = input("Select mode [1 or 2] (Default is 1): ").strip()
    return "server" if choice == "2" else "workstation"


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="MANTIS", description="MANTIS Threat Intelligence Platform")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("-s", "--server", action="store_true", help="Run in Team Server mode")
    mode_group.add_argument("-w", "--workstation", action="store_true", help="Run in Workstation mode (default)")
    parser.add_argument("--setup", "--reconfigure", dest="reconfigure", action="store_true", help="Prompt for deployment mode")
    parser.add_argument("--host", default=None, help="Bind host (default: MANTIS_HOST, else 127.0.0.1 for Workstation and 0.0.0.0 for Team Server)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("MANTIS_PORT", "9999")), help="Bind port (default: 9999)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the browser automatically")
    return parser.parse_args(argv)


def _run_as_python(argv: list[str]) -> bool:
    """Similarity, Static Triage and the parser check start sys.executable in a process of its own, so that a damaged file cannot stop MANTIS.
    In the package that is this program, so it runs the module, script or code as Python would."""
    rest = [a for a in argv]
    while rest and rest[0] in ("-I", "-S"):
        rest.pop(0)
    if len(rest) < 2 and not (rest and rest[0].lower().endswith(".py")):
        return False
    import runpy
    if rest[0] == "-c":
        sys.argv = ["-c", *rest[2:]]
        exec(compile(rest[1], "<string>", "exec"), {"__name__": "__main__"})
    elif rest[0] == "-m":
        sys.path[:0] = [os.getcwd(), *filter(None, os.environ.get("PYTHONPATH", "").split(os.pathsep))]
        sys.argv = rest[1:]
        runpy.run_module(rest[1], run_name="__main__", alter_sys=True)
    elif rest[0].lower().endswith(".py"):
        sys.path.insert(0, str(Path(rest[0]).resolve().parent))
        sys.argv = rest
        runpy.run_path(rest[0], run_name="__main__")
    else:
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    multiprocessing.freeze_support()
    args = _parse_args(sys.argv[1:] if argv is None else argv)

    root = _app_root()
    backend_dir = root / "backend"
    data_dir = backend_dir / "data"
    frontend_dir = root / "frontend"

    if not backend_dir.is_dir():
        print(f"[!] MANTIS backend directory not found at: {backend_dir}")
        return 1

    data_dir.mkdir(parents=True, exist_ok=True)
    os.chdir(str(root))
    if str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))

    import deployment_config

    if args.reconfigure:
        mode = _prompt_mode()
        deployment_config.set_deployment_mode(mode)
    elif args.server:
        mode = deployment_config.set_deployment_mode("server")
    elif args.workstation:
        mode = deployment_config.set_deployment_mode("workstation")
    else:
        env_path = root / ".env"
        has_env_mode = False
        if env_path.is_file():
            try:
                has_env_mode = any(
                    line.strip().lower().startswith("mantis_mode=")
                    for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                )
            except OSError:
                has_env_mode = False
        mode = deployment_config.get_deployment_mode() if has_env_mode else deployment_config.set_deployment_mode("workstation")

    host = args.host or deployment_config.get_bind_host(mode)
    os.environ["MANTIS_HOST"], os.environ["MANTIS_PORT"] = host, str(args.port)
    open_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host

    print(f"[MANTIS] Root: {root}")
    print(f"[MANTIS] Frontend: {frontend_dir}")
    print(f"[MANTIS] Active Deployment Mode: [{mode}]")

    if mode == "server":
        print(f"[MANTIS] Running in TEAM SERVER mode: http://{open_host}:{args.port}")
    else:
        print(f"[MANTIS] Workstation URL: http://{open_host}:{args.port}")
        if not args.no_browser:
            threading.Thread(target=_wait_and_open_browser, args=(open_host, args.port), daemon=True).start()

    print("[MANTIS] Press Ctrl+C to stop the server...")

    import uvicorn
    import main as mantis_main

    uvicorn.run(
        mantis_main.app,
        host=host,
        port=args.port,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    if getattr(sys, "frozen", False) and _run_as_python(sys.argv[1:]):
        raise SystemExit(0)
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(0)
    except Exception:
        traceback.print_exc()
        if getattr(sys, "frozen", False) and sys.stdin and sys.stdin.isatty():
            input("\nMANTIS exited with an error. Press Enter to close...")
        raise SystemExit(1)
