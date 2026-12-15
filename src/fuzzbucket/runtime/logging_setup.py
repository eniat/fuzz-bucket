import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from ..core.utility import get_cfg

cfg = get_cfg()

def setup_logging (level="INFO", log_file= "Uni-fuzzer.log", to_console=True, json_mode =False, max_bytes=0, back_up_count=1):
    """
        To configure the logging for the fuzzer
    """

    root = logging.getLogger()

    # Prevents duplicate handlers
    if getattr(root, "_uf_configured", False):
        return
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    fmt = cfg["logging"]["json_format"] if json_mode else cfg["logging"]["format"]

    datefmt = cfg["logging"]["date_format"]

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = (RotatingFileHandler(log_file, max_bytes=max_bytes, backupCount=back_up_count, encoding="utf-8")
                       if max_bytes else logging.FileHandler(log_file, encoding="utf-8"))
        file_handler.setFormatter(logging.Formatter(fmt=fmt, datefmt=datefmt))
        file_handler.setLevel(root.level)
        root.addHandler(file_handler)

    if to_console:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter(fmt=fmt, datefmt=datefmt))
        console_handler.setLevel(root.level)
        root.addHandler(console_handler)

    root._uf_configured = True
