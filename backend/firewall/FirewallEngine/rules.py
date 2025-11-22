import ipaddress
from .validator import RuleValidator

class RuleManager:
    """Manages firewall rules, supporting priority and CIDR matching."""
    def __init__(self):
        # Rules are stored sorted by priority (lowest number = highest priority)
        self.rules = []

    def add_rule(self, ip_or_cidr: str, port: int, action: str, priority: int = 100):
        """Adds a rule and re-sorts the rule list."""
        rule = {
            "ip": ip_or_cidr,
            "port": port,
            "action": action.upper(),
            "priority": priority
        }
        
        # Validation ensures data integrity before addition
        RuleValidator.validate(rule) 
        
        self.rules.append(rule)
        # Always keep rules sorted by priority (lower number is higher priority)
        self.rules.sort(key=lambda r: r["priority"])

    def match_ip(self, request_ip, rule_ip):
        """Matches a request IP against a rule's IP/CIDR."""
        try:
            request_ip_obj = ipaddress.ip_address(request_ip)
            
            if "/" in rule_ip:
                # Handle CIDR match
                return request_ip_obj in ipaddress.ip_network(rule_ip)
            else:
                # Exact IP match
                return request_ip == rule_ip
        except ValueError:
            return False 

    def find_match(self, ip, port):
        """Finds the highest priority matching rule."""
        for rule in self.rules:
            # Port match (0 = ANY)
            port_match = (rule["port"] == 0 or rule["port"] == port)

            if port_match and self.match_ip(ip, rule["ip"]):
                return rule["action"]
        return None