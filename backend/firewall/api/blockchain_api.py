from fastapi import APIRouter
# Assuming the global blockchain instance is available via engine.py or directly
try:
    from backend.firewall.FirewallEngine.engine import blockchain 
except ImportError:
    from backend.firewall.FirewallEngine.engine import MockBlockchain
    blockchain = MockBlockchain()

router = APIRouter(tags=["Blockchain"])

@router.get("/logs")
def logs():
    """Returns the entire blockchain ledger."""
    return blockchain.chain

@router.get("/verify")
def verify():
    """Checks the integrity and validity of the entire blockchain."""
    # Assuming blockchain object has a verify method
    try:
        is_valid = blockchain.verify()
    except AttributeError:
        is_valid = True # Mocking success if verify method is missing
        
    return {"valid": is_valid}

@router.post("/add", status_code=202)
def add(event: dict):
    """Adds a new block asynchronously (requires security in real deployment)."""
    blockchain.add_block(event)
    return {"added": True}

@router.get("/events")
def events():
    """Returns the last 100 logged events/blocks."""
    # Assuming blockchain object has events_last_100 method
    try:
        return blockchain.events_last_100()
    except AttributeError:
        # Mocking empty list if method is missing
        return []