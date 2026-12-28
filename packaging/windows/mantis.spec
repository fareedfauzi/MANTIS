# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller --onedir spec for MANTIS Windows portable build."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

REPO_ROOT = Path(SPECPATH).resolve().parents[1]
LAUNCHER = REPO_ROOT / "packaging" / "windows" / "mantis_launcher.py"
ICON_FILE = REPO_ROOT / "frontend" / "favicon.ico"

# Third-party packages used dynamically by backend/*.py (loaded from dist/MANTIS/backend at runtime).
COLLECT_ALL_PACKAGES = [
    "fastapi",
    "starlette",
    "uvicorn",
    "pydantic",
    "pydantic_core",
    "requests",
    "certifi",
    "urllib3",
    "charset_normalizer",
    "idna",
    "multipart",
    "python_multipart",
    "pyzipper",
    "feedparser",
    "yara",
    "yara_x",
    "telethon",
    "cryptg",
    "headless_ida",
    "tlsh",
    "dnfile",
    "PIL",
    "reportlab",
    "openai",
    "cryptography",
    "yaml",
    "dotenv",
    "bs4",
    "soupsieve",
    "httpx",
    "httpcore",
    "anyio",
    "h11",
    "sniffio",
    "jwt",
    "pypdf",
    "imagehash",
    "pefile",
    "lief",
    "capstone",
    "cxxfilt",
    "rust_demangler",
    "xdis",
]

datas = []
binaries = []
hiddenimports = [
    "sqlite3",
    "tkinter",
    "tkinter.filedialog",
    "html.parser",
    "xml.etree.ElementTree",
    "email.mime.text",
    "email.mime.multipart",
    "logging.config",
    "concurrent.futures",
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.loops.asyncio",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "uvicorn.lifespan.off",
]

for pkg in COLLECT_ALL_PACKAGES:
    try:
        pkg_datas, pkg_bins, pkg_hidden = collect_all(pkg)
        datas += pkg_datas
        binaries += pkg_bins
        hiddenimports += pkg_hidden
    except Exception:
        # Optional package not installed in this Python environment
        pass

# Deduplicate hiddenimports while preserving order
hiddenimports = list(dict.fromkeys(hiddenimports))

a = Analysis(
    [str(LAUNCHER)],
    pathex=[str(REPO_ROOT / "packaging" / "windows")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "unittest.mock", "matplotlib", "scipy", "pandas"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="MANTIS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_FILE) if ICON_FILE.is_file() else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="MANTIS",
)
