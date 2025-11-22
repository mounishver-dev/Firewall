# The log list and functions remain simple and effective for monitoring

proxy_logs = []

def log_proxy_event(event: str):
    """Adds a new event to the in-memory log queue."""
    proxy_logs.append(event)
    # Maintain a maximum size for the log queue
    if len(proxy_logs) > 1000:
        proxy_logs.pop(0)

def get_recent_proxy_logs():
    """Retrieves the last 50 events for API consumption."""
    return proxy_logs[-50:]