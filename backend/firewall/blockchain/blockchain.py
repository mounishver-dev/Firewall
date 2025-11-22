from .block import Block
import json
import os
import threading

# Filename for persistence
CHAIN_FILE = "blockchain.json"

class Blockchain:
    """Manages the list of blocks, handles addition, persistence, and verification."""
    def __init__(self):
        self.chain = []
        self.lock = threading.Lock() # Ensure thread-safe access to the chain
        self.load_chain()

        if not self.chain:
            self.create_genesis_block()

    def create_genesis_block(self):
        """Initializes the chain with the first block (index 0)."""
        genesis = Block(0, {"message": "GENESIS_BLOCK"}, "0")
        self.chain.append(genesis)
        self.save_chain()

    def add_block(self, data):
        """Creates a new block and appends it to the chain (Synchronous logging)."""
        with self.lock:
            prev = self.chain[-1]
            # Use data.copy() to ensure the internal block data is not modified externally
            new_block = Block(prev.index + 1, data, prev.hash) 
            self.chain.append(new_block)
            self.save_chain()
            return new_block

    def save_chain(self):
        """Writes the current chain (converted to JSON-serializable dicts) to a file."""
        # Note: We must convert Block objects to dicts for JSON serialization
        chain_data = [{
            "index": b.index,
            "timestamp": b.timestamp,
            "data": b.data,
            "prev_hash": b.prev_hash,
            "hash": b.hash,
            "nonce": getattr(b, 'nonce', 0) # Handle nonce gracefully
        } for b in self.chain]

        with open(CHAIN_FILE, "w") as f:
            json.dump(chain_data, f, indent=4)

    def load_chain(self):
        """Loads the chain from the persistence file, if it exists."""
        if os.path.exists(CHAIN_FILE):
            try:
                with open(CHAIN_FILE, "r") as f:
                    data = json.load(f)

                self.chain = []
                for block in data:
                    # Recreate Block object, passing essential construction arguments
                    blk = Block(
                        block["index"],
                        block["data"],
                        block["prev_hash"],
                        block.get("nonce", 0)
                    )
                    # Manually set the timestamp and hash from the file to avoid re-hashing
                    blk.timestamp = block["timestamp"]
                    blk.hash = block["hash"] 
                    self.chain.append(blk)
            except:
                # Catch any file corruption/parsing errors and start fresh
                self.chain = []

    def verify(self):
        """Checks the integrity of the chain (chain linking and self-hashing)."""
        # Start verification from the first actual block (index 1)
        for i in range(1, len(self.chain)):
            cur = self.chain[i]
            prev = self.chain[i - 1]

            # 1. Check Previous Hash Linkage
            if cur.prev_hash != prev.hash:
                return False

            # 2. Check Self-Hash Integrity
            if cur.hash != cur.compute_hash():
                return False

        return True
    
    def events_last_100(self):
        """Returns the data/events from the last 100 blocks."""
        # Return only the data field of the last 100 blocks
        start = max(0, len(self.chain) - 100)
        return [b.data for b in self.chain[start:]]

# Global instance of the Blockchain for external access (e.g., API)
blockchain = Blockchain()