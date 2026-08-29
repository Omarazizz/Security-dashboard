import json
from typing import List
from fastapi import WebSocket

class ConnectionManager:
    """Manages active WebSocket connections for real-time log streaming and threat alerts."""

    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast_event(self, event_type: str, data: dict):
        """Broadcast JSON payload with event type to all connected web sockets."""
        message = json.dumps({
            "event": event_type,
            "payload": data
        }, default=str)
        
        to_remove = []
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception:
                to_remove.append(connection)

        for conn in to_remove:
            self.disconnect(conn)

    async def broadcast_new_log(self, log_dict: dict):
        await self.broadcast_event("new_log", log_dict)

    async def broadcast_threat_alert(self, threat_dict: dict):
        await self.broadcast_event("threat_alert", threat_dict)

manager = ConnectionManager()
