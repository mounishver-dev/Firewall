import time
import json
import os
import threading

class IPReputation:
    """Tracks and manages IP suspicion scores with persistence and decay."""
    
    SCORE_FILE = "ip_scores.json"
    MAX_SCORE = 15 # Maximum score before triggering action (e.g., HONEYPOT)
    DECAY_INTERVAL = 300 # Decay every 5 minutes (300 seconds)
    DECAY_AMOUNT = 1     # Reduce score by 1

    def __init__(self):
        self.scores = self._load_scores()
        self.lock = threading.Lock()
        self._start_decay_thread()

    def _load_scores(self):
        """Loads scores from a persistent file."""
        if os.path.exists(self.SCORE_FILE):
            with open(self.SCORE_FILE, "r") as f:
                try:
                    return json.load(f)
                except json.JSONDecodeError:
                    return {}
        return {}

    def _save_scores(self):
        """Saves scores to a persistent file."""
        with self.lock:
            with open(self.SCORE_FILE, "w") as f:
                json.dump(self.scores, f, indent=4)

    def add_score(self, ip, value):
        """Adds to the IP's suspicion score."""
        with self.lock:
            current_score = self.scores.get(ip, 0)
            new_score = max(0, current_score + value) 
            self.scores[ip] = new_score
            # We don't save on every call, relying on the decay thread or shutdown hook. 
            # self._save_scores() # Removed for performance, relying on background decay/shutdown.

    def get_score(self, ip):
        """Gets the IP's current suspicion score."""
        return self.scores.get(ip, 0)

    def is_bad(self, ip):
        """Checks if the IP's score exceeds the maximum threshold."""
        return self.get_score(ip) >= self.MAX_SCORE

    def _decay_scores(self):
        """Reduces scores periodically and saves state."""
        while True:
            time.sleep(self.DECAY_INTERVAL)
            with self.lock:
                for ip in list(self.scores.keys()):
                    current_score = self.scores[ip]
                    if current_score > 0:
                        new_score = max(0, current_score - self.DECAY_AMOUNT)
                        self.scores[ip] = new_score
                        if new_score == 0:
                            del self.scores[ip] # Clean up zero scores
                self._save_scores()

    def _start_decay_thread(self):
        """Starts the background thread for score decay."""
        decay_thread = threading.Thread(target=self._decay_scores, daemon=True)
        decay_thread.start()