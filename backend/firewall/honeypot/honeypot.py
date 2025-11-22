import asyncio
from datetime import datetime
import os # <-- 1. CRITICAL: Added missing import for path manipulation (used in cd/ls)
import os.path # <-- Added for better path manipulation (used in cd/ls)

# Import the actual instances and classes from the FirewallEngine structure
# The global instances are available through engine.py
from ..FirewallEngine.engine import blockchain, firewall 
from ..FirewallEngine.logger import FirewallLogger

# --- Configuration ---
FAKE_USERS = {
    "admin": "1234",
    "root": "toor",
    "testuser": "testpass"
}

FAKE_FILESYSTEM = {
    "/": ["home", "etc", "var", "tmp", "bin"],
    "/home": ["admin", "user"],
    "/etc": ["passwd", "shadow", "hosts", "network"],
    "/var": ["log", "www", "mail"],
    "/tmp": [],
    "/bin": ["ls", "cd", "pwd", "sh"]
}
# ---------------------

def log_honeypot(ip, event, data=""):
    """Logs the honeypot event to the FirewallLogger and the Blockchain."""
    entry = {
        "timestamp": datetime.now().isoformat(),
        "ip": ip,
        "event": event,
        "data": data,
        "source": "HONEYPOT"
    }
    # Log to Blockchain asynchronously
    blockchain.add_block(entry) 
    
    # Log to local file/console
    FirewallLogger.log(f"[HONEYPOT] {ip} → {event} → {data[:50]}...")

def update_reputation(ip, score):
    """Updates the attacker's IP reputation score by calling the Engine's wrapper."""
    firewall.update_score(ip, score)


async def fake_shell(reader, writer, ip):
    """Simulates an interactive SSH shell with fake filesystem and commands."""
    # Ensure current_dir starts clean (must be a valid key in FAKE_FILESYSTEM)
    current_dir = "/home/admin"
    
    writer.write(b"SSH-2.0-FakeSSH-1.0\r\n")
    writer.write(b"login: ")
    await writer.drain()

    # --- Login Phase ---
    try:
        username = (await reader.readline()).decode().strip()
        writer.write(b"password: ")
        await writer.drain()

        password = (await reader.readline()).decode().strip()
    except Exception:
        return 

    if username in FAKE_USERS and FAKE_USERS[username] == password:
        log_honeypot(ip, "LOGIN_SUCCESS", f"User: {username}")
        update_reputation(ip, 5) 
        writer.write(b"Login successful. Type 'exit' to disconnect.\r\n")
    else:
        log_honeypot(ip, "LOGIN_FAIL", f"Attempt: {username}/{password}")
        update_reputation(ip, 3) 
        writer.write(b"Login failed.\r\n")
        await writer.drain()
        return

    # --- Command Loop ---
    writer.write(f"{username}@{ip}:{current_dir}$ ".encode())
    await writer.drain()

    while True:
        try:
            cmd_line = (await reader.readline()).decode().strip()
            if not cmd_line:
                continue
        except Exception:
            break

        cmd_parts = cmd_line.split()
        cmd = cmd_parts[0]
        args = cmd_parts[1:]
        
        log_honeypot(ip, "COMMAND", cmd_line)
        update_reputation(ip, 1) 

        if cmd == "ls":
            # Handle path resolution
            path = args[0] if args else current_dir
            if path.startswith('/'):
                target_path = path
            elif path == '..':
                target_path = os.path.dirname(current_dir) or "/"
            else:
                target_path = os.path.join(current_dir, path)
            
            if target_path in FAKE_FILESYSTEM:
                files = "  ".join(FAKE_FILESYSTEM[target_path])
                writer.write(files.encode() + b"\n")
            else:
                writer.write(b"ls: No such directory or file\n")

        elif cmd == "cd":
            if args:
                new_path = args[0]
                if new_path == "..":
                    current_dir = os.path.dirname(current_dir) or "/"
                elif new_path == "/":
                    current_dir = "/"
                elif os.path.join(current_dir, new_path) in FAKE_FILESYSTEM:
                    current_dir = os.path.join(current_dir, new_path)
                else:
                    writer.write(b"cd: No such file or directory\n")
            
        elif cmd == "pwd":
            writer.write(current_dir.encode() + b"\n")

        elif cmd == "exit":
            writer.write(b"Goodbye.\n")
            break

        else:
            writer.write(f"sh: {cmd}: command not found\n".encode())
            update_reputation(ip, 2) 

        writer.write(f"{username}@{ip}:{current_dir}$ ".encode())
        await writer.drain()

    writer.close()
    await writer.wait_closed()


async def fake_http(reader, writer, ip):
    """Simulates a non-interactive HTTP server."""
    request = await reader.read(2048)
    
    log_honeypot(ip, "HTTP_REQUEST", request.decode(errors="ignore"))
    update_reputation(ip, 1)

    response = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html\r\n"
        "Connection: close\r\n\r\n"
        "<h1>Fake Firewall Administration Panel</h1>"
        "<p>Access Denied. Monitoring in progress.</p>"
    )

    writer.write(response.encode())
    await writer.drain()
    writer.close()


async def start_honeypot(reader, writer):
    """
    Main entry function for all incoming connections redirected to the honeypot.
    Decides which fake service to run based on the port.
    """
    peer = writer.get_extra_info("peername")
    ip = peer[0]
    port = peer[1]

    FirewallLogger.log(f"[REDIRECT] Connection from {ip}:{port} forwarded to Honeypot.")

    # HTTP/HTTPS Honeypot Logic (port 80 or 443)
    if port in (80, 443):
        await fake_http(reader, writer, ip)
        return

    # Generic TCP Honeypot (simulates SSH by default for high interaction)
    # NOTE: The use of writer.start_tls() requires proper SSL context setup
    # which is often complex in asyncio. For a basic non-HTTPS honeypot, we can skip TLS.
    # If the original request was not HTTPS, adding TLS here will fail.
    
    # await writer.start_tls(server_side=False) # Removed: Likely source of setup errors
    
    await fake_shell(reader, writer, ip)