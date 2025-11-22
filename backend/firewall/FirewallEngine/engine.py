import threading
import time
from .rules import RuleManager
from .logger import FirewallLogger
from .ai_engine import AIFirewallEngine, ai_firewall_engine
from .ip_reputation import IPReputation

try:
    from ..blockchain.blockchain import blockchain  
except ImportError:
    class MockBlockchain:
        def __init__(self):
            self.chain = []
            self.lock = threading.Lock()
            self.verify = lambda: True
            self.events_last_100 = lambda: []

        def _add_block_async(self, data):
            time.sleep(0.01)  
            with self.lock:
                self.chain.append(data)
                FirewallLogger.log(f"[BLOCKCHAIN] Block added for {data.get('event', 'N/A')}")

        def add_block(self, data):
            thread = threading.Thread(target=self._add_block_async, args=(data,), daemon=True)
            thread.start()
    
    blockchain = MockBlockchain()

class FirewallEngine:
    def __init__(self):
        self.rules = RuleManager()
        self.ai = ai_firewall_engine  
        self.rep = IPReputation()
        self.is_active = True

    def set_active_state(self, state: bool):
        self.is_active = state
        FirewallLogger.log(f"[CONTROL] Firewall state changed to: {'ACTIVE' if state else 'INACTIVE'}")

    def check_packet(self, ip, port):
        if not self.is_active:
            FirewallLogger.log(f"[INACTIVE] {ip}:{port} → ALLOWED (Bypass)")
            return "ALLOW" 

        rule_action = self.rules.find_match(ip, port)
        
        if rule_action:
            FirewallLogger.log(f"[RULE] {ip}:{port} → {rule_action}")

            blockchain.add_block({
                "event": "RULE_MATCH",
                "ip": ip,
                "port": port,
                "action": rule_action
            })
            return rule_action

        self.ai.record_access(ip)
        suspicion_ai = self.ai.calculate_suspicion(ip, port)
        self.rep.add_score(ip, suspicion_ai)

        if self.rep.is_bad(ip):
            score = self.rep.get_score(ip)
            FirewallLogger.log(f"[AI] {ip} marked SUSPICIOUS (Score: {score}) → HONEYPOT")

            blockchain.add_block({
                "event": "AI_SUSPICIOUS",
                "ip": ip,
                "port": port,
                "score": score,
                "action": "HONEYPOT"
            })
            return "HONEYPOT"

        FirewallLogger.log(f"[ALLOW] {ip}:{port}")

        blockchain.add_block({
            "event": "ALLOW",
            "ip": ip,
            "port": port
        })
        return "ALLOW"

    def update_score(self, ip, score):
        self.rep.add_score(ip, score)
        FirewallLogger.log(f"[REPUTATION] {ip} score updated by +{score} (Source: HONEYPOT)")


_firewall_instance = None 

def initialize_engine():
    global _firewall_instance
    if _firewall_instance is None:
        _firewall_instance = FirewallEngine()
    return _firewall_instance

def get_firewall_instance():
    global _firewall_instance
    return _firewall_instance

firewall = initialize_engine()