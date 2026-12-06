import asyncio
import datetime as dt
import logging
import os
from logging.handlers import RotatingFileHandler

import psutil

from .config import LOG_PATH, TELEMETRY_SECONDS
from .ws_manager import manager


def setup_logging():
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    fmt = logging.Formatter("[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s")
    if not any(isinstance(h, RotatingFileHandler) for h in root.handlers):
        fh = RotatingFileHandler(LOG_PATH, maxBytes=10485760, backupCount=5, encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)
    if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, RotatingFileHandler) for h in root.handlers):
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        root.addHandler(sh)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)


logger = logging.getLogger("secops.telemetry")


def log_memory(reason=""):
    p = psutil.Process()
    mem = p.memory_info()
    st = manager.stats()
    line = (f"[MEMORY] RSS: {mem.rss / (1024 * 1024):.1f} MB | "
            f"VMS: {mem.vms / (1024 * 1024):.1f} MB | "
            f"Active WebSockets: {st['ws_count']} | "
            f"Background Tasks: {st['tasks_count']}")
    if reason:
        line += f" | reason: {reason}"
    logger.info(line)
    return line


async def telemetry_loop():
    while True:
        await asyncio.sleep(TELEMETRY_SECONDS)
        try:
            line = log_memory("telemetry")
            await manager.broadcast({"type": "telemetry", "message": line,
                                     "ts": dt.datetime.now(dt.timezone.utc).isoformat()})
        except Exception:
            logger.exception("telemetry_loop fallo")
