import datetime

class FirewallLogger:
    """Handles logging firewall events to console and a file."""
    LOG_FILE = "firewall.log"

    @staticmethod
    def log(message):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_msg = f"[{timestamp}] {message}"

        # Print to console for immediate visibility
        print(log_msg) 

        # Write to log file
        with open(FirewallLogger.LOG_FILE, "a") as f:
            f.write(log_msg + "\n")