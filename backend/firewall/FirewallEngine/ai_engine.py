import time

class AIFirewallEngine:
    """Calculates a dynamic suspicion score based on access patterns and port scanning."""
    
    TIME_WINDOW = 10 # Time window for rate limiting (seconds)
    
    RATE_LIMIT_WEIGHTS = {
        7: 4,  # Score +4 if >= 7 hits in TIME_WINDOW
        15: 8  # Score +8 if >= 15 hits in TIME_WINDOW
    }
    
    # Weighted scores for dangerous ports (higher score = more suspicious)
    DANGEROUS_PORTS_WEIGHTS = {
        21: 5,  # FTP
        22: 4,  # SSH 
        23: 10, # Telnet (very high-risk)
        25: 3,  # SMTP
        161: 3, # SNMP
        3306: 5, # MySQL
        3389: 8  # RDP
    }

    def __init__(self):
        # Stores access history: {ip: [timestamp1, timestamp2, ...]}
        self.access_history = {}

    def record_access(self, ip):
        """Records access and prunes old timestamps."""
        timestamp = time.time()
        
        if ip not in self.access_history:
            self.access_history[ip] = []
        self.access_history[ip].append(timestamp)

        # Prune history to only include accesses within the time window
        self.access_history[ip] = [
            t for t in self.access_history[ip] if timestamp - t <= self.TIME_WINDOW
        ]

    def calculate_suspicion(self, ip, port):
        """Calculates a total suspicion score for a packet."""
        total_score = 0

        # 1. Rate Limiting Score
        history_len = len(self.access_history.get(ip, []))
        
        for threshold, weight in self.RATE_LIMIT_WEIGHTS.items():
            if history_len >= threshold:
                total_score += weight

        # 2. Port Scanning Score
        total_score += self.DANGEROUS_PORTS_WEIGHTS.get(port, 0)
        
        return total_score

# CRITICAL FIX: Define the global instance that engine.py expects to import
ai_firewall_engine = AIFirewallEngine()