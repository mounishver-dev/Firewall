import asyncio

# Correct imports from the project structure
from ..FirewallEngine.engine import firewall
from ..honeypot.honeypot import start_honeypot # Use the main start_honeypot function
from ..FirewallEngine.engine import blockchain # Access the global instance
from ..FirewallEngine.logger import FirewallLogger
from ..proxy.monitor import log_proxy_event


# --- Configuration ---
# NOTE: This setup uses a simple L4 TCP/TLS forwarding model. 
# For L7 (HTTP/S), more parsing would be needed.
REAL_SERVER_IP = "127.0.0.1"
REAL_SERVER_PORT = 9000
PROXY_LISTEN_PORT = 8080


async def stream_data(reader, writer):
    """Copies all data from one stream to another until the connection closes."""
    try:
        # Read everything available and write it to the destination
        while True:
            data = await reader.read(65535) # Read up to 64KB
            if not data:
                break # Connection closed
            writer.write(data)
            await writer.drain()
    except ConnectionResetError:
        pass # Expected on client close
    except Exception as e:
        FirewallLogger.log(f"[STREAM ERROR] {e}")


async def handle_client(reader, writer):
    """
    Main handler for an incoming client connection.
    Implements the core decision and forwarding logic.
    """
    rs_reader, rs_writer = None, None
    ip, port = None, None
    peer = writer.get_extra_info("peername")
    
    if peer is None:
        writer.close()
        return

    try:
        ip, port = peer[0], peer[1]

        # 1. FIREWALL DECISION (RULES, AI, REPUTATION)
        decision = firewall.check_packet(ip, port)

        # 2. LOGGING AND MONITORING
        log_proxy_event(f"{ip}:{port} -> {decision}")
        FirewallLogger.log(f"[PROXY] {ip}:{port} → {decision} (Score: {firewall.rep.get_score(ip)})")
        
        # Log decision to Blockchain
        blockchain.add_block({
            "event": "FIREWALL_DECISION",
            "ip": ip,
            "port": port,
            "action": decision
        })

        # 3. ACTION HANDLER
        if decision == "BLOCK":
            writer.close()
            return

        if decision == "HONEYPOT":
            # Redirect writer stream to the honeypot logic
            # start_honeypot expects reader and writer streams
            await start_honeypot(reader, writer) 
            return

        # 4. FORWARD TO REAL SERVER (ALLOW)
        rs_reader, rs_writer = await asyncio.open_connection(
            REAL_SERVER_IP,
            REAL_SERVER_PORT
        )

        # Create two concurrent tasks for bidirectional streaming
        client_to_server = stream_data(reader, rs_writer)
        server_to_client = stream_data(rs_reader, writer)

        # Wait until one connection stream is broken (e.g., client closes connection)
        await asyncio.gather(client_to_server, server_to_client)
        
    except ConnectionRefusedError:
        writer.write(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
        FirewallLogger.log(f"[PROXY ERROR] Real Server at {REAL_SERVER_IP}:{REAL_SERVER_PORT} is unreachable.")
    except Exception as e:
        FirewallLogger.log(f"[PROXY FATAL] Unhandled error for {ip}:{port}: {e}")

    finally:
        # Ensure all connections are closed
        if rs_writer:
            rs_writer.close()
        writer.close()


async def start_proxy():
    """Starts the main asynchronous proxy server."""
    server = await asyncio.start_server(
        handle_client,
        "0.0.0.0",
        PROXY_LISTEN_PORT
    )

    FirewallLogger.log(f"[PROXY] Proxy Server is running on port {PROXY_LISTEN_PORT}")
    FirewallLogger.log(f"[PROXY] Forwarding traffic to {REAL_SERVER_IP}:{REAL_SERVER_PORT}")


    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    # Ensure this only runs the proxy, not the FastAPI app (which runs via uvicorn)
    asyncio.run(start_proxy())