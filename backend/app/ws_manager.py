import asyncio
import json
import logging

logger = logging.getLogger("secops.ws")


class ConnectionManager:
    def __init__(self):
        self.active = {}
        self._lock = asyncio.Lock()
        self.background_tasks = 0

    async def connect(self, ws, client_id):
        await ws.accept()
        async with self._lock:
            self.active[client_id] = ws
        logger.info(f"WS conectado ({len(self.active)} activos)")

    async def disconnect(self, client_id):
        async with self._lock:
            self.active.pop(client_id, None)

    async def broadcast(self, message):
        if not self.active:
            return
        data = json.dumps(message, default=str)
        dead = []
        for cid, ws in list(self.active.items()):
            try:
                await ws.send_text(data)
            except Exception:
                dead.append(cid)
        for cid in dead:
            await self.disconnect(cid)
        if dead:
            logger.info(f"WS: {len(dead)} conexiones muertas limpiadas")

    def stats(self):
        return {"ws_count": len(self.active), "tasks_count": self.background_tasks}


manager = ConnectionManager()
