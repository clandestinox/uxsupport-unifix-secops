import asyncio
import datetime as dt
import logging
import os

from .config import HEARTBEAT_SECONDS, SCAN_INTERVAL_HOURS
from .scan_engine import run_full_scan
from .ws_manager import manager

logger = logging.getLogger("secops.scheduler")


async def heartbeat_loop():
    while True:
        await asyncio.sleep(HEARTBEAT_SECONDS)
        try:
            await manager.broadcast({
                "type": "heartbeat",
                "ts": dt.datetime.now(dt.timezone.utc).isoformat()})
        except Exception:
            logger.exception("heartbeat fallo")


async def scheduled_scan_loop():
    auto = os.environ.get("AUTO_SCAN_ON_START", "1") == "1"
    await asyncio.sleep(45)
    while True:
        try:
            if auto:
                logger.info("Iniciando barrido programado")
                await run_full_scan(trigger="scheduled")
            auto = True
        except Exception:
            logger.exception("scan programado fallo")
        await asyncio.sleep(SCAN_INTERVAL_HOURS * 3600)
