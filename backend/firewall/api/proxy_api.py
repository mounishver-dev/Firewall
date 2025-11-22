from fastapi import APIRouter
# from proxy.monitor import get_recent_proxy_logs # Placeholder import

# Mock function to satisfy the import
def get_recent_proxy_logs():
    return [{"timestamp": "...", "source": "10.0.0.1", "dest": "google.com", "status": "Allowed"}]

router = APIRouter(tags=["Proxy Monitor"])

@router.get("/logs")
def proxy_logs():
    return get_recent_proxy_logs()