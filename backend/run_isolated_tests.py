"""Runs the offline tests in copies of the source, so that no test can reach the data, the settings or the running MANTIS.

    python backend/run_isolated_tests.py                       all backend/test_*.py, in parallel
    python backend/run_isolated_tests.py test_aem.py ...       only these files
    python backend/run_isolated_tests.py --auth-workflow       sign-in, accounts and keys against a Team Server in a copy

A copy holds what Git would track and the tests in backend/: no database, no key file, no .env. conftest.py blocks every connection that leaves
the computer and port 9999.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MARKER = ".mantis-test-copy"
_PRIVATE = ("KEY", "TOKEN", "SECRET", "PASSWORD", "MANTIS")


def sources() -> list:
    listed = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=REPO, capture_output=True, check=True).stdout.decode().split("\0")
    tests = [f"backend/{p.name}" for p in (REPO / "backend").glob("test_*.py")]  # .gitignore hides new ones from Git
    files = [f for f in dict.fromkeys([*listed, *tests]) if f and (REPO / f).is_file()]
    if private := [f for f in files if f.endswith((".db", ".key")) or Path(f).name == ".env"]:
        raise SystemExit(f"Stopped: a private file would be copied: {private[0]}")
    return files


def copy(files: list, target: Path) -> Path:
    for name in files:
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / name, target / name)
    (target / MARKER).write_text("A disposable copy for tests.\n", encoding="utf-8")
    return target


def environment() -> dict:
    env = {k: v for k, v in os.environ.items() if not any(word in k.upper() for word in _PRIVATE)}
    return {**env, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}


def main(names: list) -> int:
    files = sources()
    with tempfile.TemporaryDirectory(prefix="mantis-tests-", ignore_cleanup_errors=True) as folder:
        if names == ["--auth-workflow"]:
            root = copy(files, Path(folder) / "auth")
            return subprocess.run([sys.executable, "backend/scripts/test_auth_workflow.py"], cwd=root, env=environment(), stdin=subprocess.DEVNULL).returncode
        tests = [f"backend/{Path(n).name}" for n in names] or [f for f in files if f.startswith("backend/test_") and f.endswith(".py") and "playwright" not in f]
        if missing := [t for t in tests if t not in files]:
            raise SystemExit(f"Not found: {', '.join(missing)}")
        groups = [[] for _ in range(min(len(tests), 8, os.cpu_count() or 2))]
        load = [0] * len(groups)
        for test in sorted(tests, key=lambda t: -(REPO / t).stat().st_size):
            at = load.index(min(load))
            groups[at].append(test)
            load[at] += (REPO / test).stat().st_size

        def run(at: int):
            root, start = copy(files, Path(folder) / str(at)), time.time()
            done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=short", "-rs", *groups[at]], cwd=root, env=environment(), capture_output=True, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
            return done.returncode, time.time() - start, done.stdout + done.stderr

        failed = 0
        with ThreadPoolExecutor(len(groups)) as pool:
            for at, (code, seconds, output) in enumerate(pool.map(run, range(len(groups)))):
                failed += code != 0
                print(output if code else f"group {at + 1}: {output.strip().splitlines()[-1]} ({seconds:.0f} s)")
                if not code:
                    print(*(f"  {line}\n" for line in output.splitlines() if line.startswith("SKIPPED")), sep="", end="")  # a skipped test needs a known reason
        return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
