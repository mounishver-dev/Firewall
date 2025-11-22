from fastapi import APIRouter
# Import the global AI instance from the engine module
from backend.firewall.FirewallEngine.ai_engine import ai_firewall_engine as ai_engine
from typing import Dict, Any

router = APIRouter(tags=["AI"])

@router.get("/evaluate")
def evaluate(ip: str, port: int):
    """Calculates suspicion score and returns a high-level decision."""
    # Record access and calculate suspicion score
    ai_engine.record_access(ip)
    score = ai_engine.calculate_suspicion(ip, port)
    
    # Simple score to decision mapping (must align with IPReputation MAX_SCORE of 15)
    decision = "NORMAL"
    if score >= 15: 
        decision = "HIGH_SUSPICION"
    elif score >= 8:
        decision = "MEDIUM_SUSPICION"
        
    return {"ip": ip, "port": port, "score": score, "ai_decision": decision}

@router.get("/explain")
def explain(ip: str, port: int):
    """Provides a detailed breakdown of how the suspicion score was calculated."""
    
    # Calculate components
    history_len = len(ai_engine.access_history.get(ip, []))
    rate_score = 0
    for threshold, weight in ai_engine.RATE_LIMIT_WEIGHTS.items():
        if history_len >= threshold:
            rate_score += weight
    
    port_score = ai_engine.DANGEROUS_PORTS_WEIGHTS.get(port, 0)
    total_score = rate_score + port_score
    
    explanation = {
        "ip": ip,
        "port": port,
        "total_score": total_score,
        "breakdown": {
            "rate_limiting_score": rate_score,
            "accesses_in_time_window": history_len,
            "port_scanning_score": port_score,
            "port_risk_base": port_score
        }
    }
    return explanation