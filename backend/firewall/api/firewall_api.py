from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from backend.firewall.FirewallEngine.engine import get_firewall_instance

# Pydantic model for the incoming toggle data
class FirewallState(BaseModel):
    is_on: bool

router = APIRouter(tags=["Firewall"])

@router.get("/status")
def get_status():
    firewall = get_firewall_instance() 
    return {
        "status": "Running",
        "active_state": firewall.is_active,
        "rules_count": len(firewall.rules.rules)
    }

# --- NEW ENDPOINT FOR MOBILE APP TOGGLE ---
@router.post("/set_state")
def set_firewall_state(state: FirewallState):
    """Activates or deactivates the firewall inspection engine."""
    firewall = get_firewall_instance()

    # In a production app, you would add an authentication check here
    if firewall is None:
        # Throw a 500 if the engine wasn't properly initialized during lifespan
        raise HTTPException(status_code=500, detail="Firewall Engine not initialized.")
    
    # Call the control method implemented in engine.py
    firewall.set_active_state(state.is_on)
    
    status = "ON" if state.is_on else "OFF"
    return {"status": "success", "message": f"Firewall Inspection is now {status}"}
# ------------------------------------------

@router.post("/add_rule")
def add_new_rule(ip: str, port: int, action: str, priority: int = 100):
    firewall = get_firewall_instance()
    try:
        firewall.rules.add_rule(ip, port, action, priority)
        return {"status": "success", "message": f"Rule added: {action} {ip}:{port} (P:{priority})"}
    except ValueError as e:
        return {"status": "error", "message": str(e)}

@router.get("/rules")
def get_all_rules():
    firewall = get_firewall_instance()
    return {"rules": firewall.rules.rules}