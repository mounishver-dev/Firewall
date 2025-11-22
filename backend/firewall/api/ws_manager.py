from fastapi import WebSocket, WebSocketDisconnect, APIRouter
from fastapi.routing import APIRouter as WSRouter # Use an alias for clarity

# 1. Connection Manager Class (Better encapsulation)
class ConnectionManager:
    def __init__(self):
        # Use a Set for faster addition/removal and automatic uniqueness
        self.active_connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.discard(websocket) # Safely remove

    async def broadcast(self, message: str):
        # Use a list comprehension to await all sends concurrently (faster)
        # Using a list() copy to prevent issues if connections change during iteration
        awaitables = [ws.send_text(message) for ws in list(self.active_connections)]
        # You would typically handle exceptions here if a send fails
        import asyncio
        await asyncio.gather(*awaitables, return_exceptions=True)

# 2. Global Instance and Router
manager = ConnectionManager()
ws_app = WSRouter() # Use the APIRouter for mounting

@ws_app.websocket("/stream") # Changed endpoint to /stream for standard convention
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        # Loop waits indefinitely, maintaining the connection.
        # It receives text if the client sends data (e.g., a "ping" or status request).
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
        print(f"WebSocket disconnected: {websocket.client.host}")

# Expose manager's broadcast function easily
ws_broadcast = manager.broadcast