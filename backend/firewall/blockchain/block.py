import hashlib
import json
import time

class Block:
    """Represents a single block in the immutable ledger."""
    def __init__(self, index, data, prev_hash, nonce=0): # Added nonce for future PoW expansion
        self.index = index
        self.timestamp = time.time()
        self.data = data
        self.prev_hash = prev_hash
        self.nonce = nonce
        # The final hash is computed upon creation
        self.hash = self.compute_hash() 

    def compute_hash(self):
        """Generates the SHA256 hash for the block contents."""
        # Include all block data, excluding the hash itself
        block_content = { 
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "prev_hash": self.prev_hash,
            "nonce": self.nonce
        }
        
        # Ensure consistent string representation for hashing
        block_string = json.dumps(block_content, sort_keys=True) 

        return hashlib.sha256(block_string.encode()).hexdigest()