import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from ..core.utility import get_cfg
from .console import plain
from .private import open_private

cfg = get_cfg()

# At DEBUG these log every command and request whole: the password typed into a
# login form, and tokens in a URL
_CHATTY_LIBRARIES = ("selenium", "urllib3")


class JsonFormatter(logging.Formatter):
    """
        One JSON object per line. Built with json.dumps: a format string breaks
        on the first quote, newline or traceback in a message.
    """

    def format(self, record: logging.LogRecord) -> str:
        entry = {"ts": self.formatTime(record, self.datefmt), "level": record.levelname, "logger": record.name,
                 "msg": record.getMessage(), "file": record.filename,
                 "line": record.lineno}
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)


class PlainFormatter(logging.Formatter):
    """
        For the terminal: text from the target cannot control it
    """
    def format(self, record: logging.LogRecord) -> str:
        return plain(super().format(record))


class _PrivateFile(logging.FileHandler):
    """The log holds URLs and errors from the target, so only its owner may read it."""

    def _open(self) -> Any:
        return open_private(self.baseFilename, self.mode, encoding=self.encoding)


class _PrivateRotating(RotatingFileHandler):
    def _open(self) -> Any:
        return open_private(self.baseFilename, self.mode, encoding=self.encoding)


def close_logging() -> None:
    """
        Take the handlers of setup_logging off again, so the next run in this
        process logs to its own file, or not at all
    """
    root = logging.getLogger()
    for handler in getattr(root, "_uf_handlers", []):
        root.removeHandler(handler)
        handler.close()
    root._uf_handlers = []          # type: ignore[attr-defined]
    root._uf_configured = False     # type: ignore[attr-defined]


def setup_logging(level: str = "INFO", log_file: str = "fuzzbucket.log", to_console: bool = True,
                  json_mode: bool = False, max_bytes: int = 0, back_up_count: int = 1) -> None:
    """
        To configure the logging for the fuzzer
    """

    # Prevents duplicate handlers
    close_logging()
    root = logging.getLogger()
    handlers: list[logging.Handler] = []
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    for name in _CHATTY_LIBRARIES:
        logging.getLogger(name).setLevel(logging.WARNING)

    datefmt = cfg["logging"]["date_format"]
    formatter = (JsonFormatter(datefmt=datefmt) if json_mode
                 else logging.Formatter(fmt=cfg["logging"]["format"], datefmt=datefmt))

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = (_PrivateRotating(log_file, maxBytes=max_bytes, backupCount=back_up_count, encoding="utf-8")
                       if max_bytes else _PrivateFile(log_file, encoding="utf-8"))
        file_handler.setFormatter(formatter)
        file_handler.setLevel(root.level)
        handlers.append(file_handler)

    if to_console:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter if json_mode
                                     else PlainFormatter(fmt=cfg["logging"]["format"], datefmt=datefmt))
        console_handler.setLevel(root.level)
        handlers.append(console_handler)

    for handler in handlers:
        root.addHandler(handler)
    root._uf_handlers = handlers    # type: ignore[attr-defined]
    root._uf_configured = True      # type: ignore[attr-defined]
