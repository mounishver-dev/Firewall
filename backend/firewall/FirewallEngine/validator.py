import ipaddress

class RuleValidator:
    """Validates the format and content of firewall rules."""

    @staticmethod
    def valid_ip_or_cidr(ip_or_cidr):
        """Checks if the input is a valid IP address or CIDR network."""
        try:
            if "/" in ip_or_cidr:
                # Allows both IPv4 and IPv6 CIDR
                ipaddress.ip_network(ip_or_cidr, strict=True)
            else:
                # Allows both IPv4 and IPv6 address
                ipaddress.ip_address(ip_or_cidr)
            return True
        except ValueError:
            return False

    @staticmethod
    def valid_port(port):
        """Checks if the port is a valid integer between 0 and 65535 (0 is often used for ALL)."""
        # Port 0 is included for "Any Port" rules
        return isinstance(port, int) and 0 <= port <= 65535

    @staticmethod
    def validate(rule):
        """Validates a complete rule dictionary."""
        
        valid_actions = ["ALLOW", "BLOCK", "HONEYPOT"]
        if rule["action"].upper() not in valid_actions:
            raise ValueError(f"Invalid action '{rule['action']}'. Must be one of {valid_actions}")

        if "ip" not in rule or not RuleValidator.valid_ip_or_cidr(rule["ip"]):
            raise ValueError("Invalid IP address or CIDR format in rule.")

        if "port" not in rule or not RuleValidator.valid_port(rule["port"]):
            raise ValueError("Invalid port number in rule.")
            
        if "priority" not in rule or not isinstance(rule["priority"], int) or rule["priority"] < 0:
            raise ValueError("Invalid priority. Must be a non-negative integer.")

        return True