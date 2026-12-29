"""Quiet console and a local, rotating log for the MANTIS server.

Console: the ready message, warnings and errors. File: everything from INFO, in data/logs/mantis.log (5 MiB, three older files).
Only the logging system writes to the file. What MANTIS prints, such as the generated administrator password, stays on the console.
"""
import logging
import logging.handlers
import multiprocessing
import os
import re
import shutil
import socket

import agent_redaction
import deployment_config  # also reads .env
import social_redaction

LOG_FILE = os.path.join(deployment_config.DATA_DIR, "logs", "mantis.log")
MAX_BYTES, BACKUPS = 5 * 1024 * 1024, 3
FORMAT = "%(asctime)s [%(levelname)s] [%(threadName)s] %(name)s: %(message)s"
MASK = "[REDACTED]"

_SECRET_ENV = re.compile(r"KEY|TOKEN|SECRET|PASSW|CREDENTIAL|COOKIE|SESSION|API_HASH", re.I)
_RULES = (
    (re.compile(r"(\b[a-z][a-z0-9+.-]{0,20}://)[^\s/@\"'<>]+@", re.I), rf"\1{MASK}@"),  # user:password@host
    (re.compile(r"\?[^\s\"'<>?]*=[^\s\"'<>]*"), f"?{MASK}"),  # the query of any address
    (re.compile(r"((?:cookie|authorization)\\*[\"']?\s*[:=]\s*)[^\r\n]+", re.I), rf"\1{MASK}"),  # the header has several parts, so the rest of the line goes
    (re.compile(r"((?:passw(?:or)?d|passphrase|pwd|secret|token|credential|session|(?:api|access|private|encryption|auth)[ _-]?key)s?(?:[_-]\w+)?\\*[\"']?\s*[:=]\s*)"
                r"(?:b?\"[^\"\r\n]*\"|b?'[^'\r\n]*'|[^\s,;&)}\]]+)", re.I), rf"\1{MASK}"),
    (re.compile(r"(\d{6,15}):[A-Za-z0-9_-]{30,50}"), rf"\1:{MASK}"),  # Telegram, also in /bot<id>:<token>/
)


def redact(text: str) -> str:
    """Removes secrets by value (all secrets in the environment), by name (password=, Cookie:) and by form (Bearer, known tokens)."""
    for name, value in os.environ.items():
        if len(value) >= 8 and _SECRET_ENV.search(name):
            text = text.replace(value, MASK)
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return agent_redaction.SECRET_VALUE_RE.sub(MASK, social_redaction.redact_text(text))


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))  # the finished text, so tracebacks are covered too


class RotatingFile(logging.handlers.RotatingFileHandler):
    def doRollover(self) -> None:
        try:
            super().doRollover()
        except OSError:  # Windows does not rename a file that another program has open
            try:
                shutil.copyfile(self.baseFilename, self.baseFilename + ".1")
            except OSError:
                pass
            open(self.baseFilename, "w").close()  # the size stays bounded in any case


def _network_address() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))  # UDP: chooses the network card and sends nothing
            return probe.getsockname()[0]
    except OSError:
        return ""


def _ready_message(record: logging.LogRecord) -> bool:
    """Uvicorn reports the address that it listens on, such as 0.0.0.0. Shows one that a browser can open."""
    if str(record.msg).startswith("Uvicorn running on") and isinstance(record.args, tuple) and len(record.args) == 3:
        scheme, host, port = record.args
    elif record.msg == "Application startup complete." and multiprocessing.parent_process() and os.environ.get("MANTIS_PORT"):
        scheme, host, port = "http", deployment_config.get_bind_host(), os.environ["MANTIS_PORT"]  # reload: the parent process already listens
    else:
        return True
    deployment_config.LISTENING.update(host=str(host), port=port)
    server = deployment_config.is_server_mode()
    everywhere = host in ("0.0.0.0", "::")
    urls = [f"{scheme}://{'127.0.0.1' if everywhere else f'[{host}]' if ':' in host else host}:{port}"]
    if server and everywhere and (address := _network_address()):
        urls.append(f"{scheme}://{address}:{port} (network)")
    record.msg, record.args = f"MANTIS is ready in {'Team Server' if server else 'Workstation'} mode: {'  '.join(urls)}  (Ctrl+C stops it)", None
    record.__dict__.pop("color_message", None)
    return True


def _without_query(record: logging.LogRecord) -> bool:
    if isinstance(record.args, tuple) and len(record.args) == 5:  # client, method, path, HTTP version, status
        record.args = (*record.args[:2], str(record.args[2]).split("?")[0], *record.args[3:])
    return True


def configure() -> None:
    """Takes effect only under Uvicorn. Tests and scripts that import main.py keep plain console logging and never open the log of a running MANTIS."""
    server = logging.getLogger("uvicorn")
    if not server.handlers:
        logging.basicConfig(level=logging.INFO, format=FORMAT)
        return
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    console.setFormatter(RedactingFormatter(FORMAT))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(console)
    logging.getLogger("uvicorn.error").addFilter(_ready_message)
    access = logging.getLogger("uvicorn.access")
    access.handlers = []
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        file = RotatingFile(LOG_FILE, maxBytes=MAX_BYTES, backupCount=BACKUPS, encoding="utf-8")
    except OSError as exc:
        root.warning("The log file cannot be opened, diagnostics are not saved: %s", exc)
        return
    file.setFormatter(RedactingFormatter(FORMAT))
    root.addHandler(file)
    server.addHandler(file)
    if os.environ.get("MANTIS_ACCESS_LOG", "").strip().lower() in {"1", "true", "yes", "on"}:
        access.addFilter(_without_query)
        access.handlers = [file]
