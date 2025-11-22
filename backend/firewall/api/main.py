import sys
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

# --- CRITICAL PATH FIX ---
# Adjusts the Python search path to ensure nested modules are found by Uvicorn.
try:
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..', '..'))
    sys.path.append(project_root)
except:
    pass
# -------------------------

# Import API Routers
from backend.firewall.api.firewall_api import router as firewall_router
from backend.firewall.api.proxy_api import router as proxy_router
from backend.firewall.api.honeypot_api import router as honeypot_router
from backend.firewall.api.blockchain_api import router as blockchain_router
from backend.firewall.api.ai_api import router as ai_router

# Import Middleware and WebSocket Manager
from backend.firewall.api.middleware import rate_limiter
from backend.firewall.api.ws_manager import ws_app
from backend.firewall.api.ws_manager import manager as ws_manager_instance

# Import the managed setup functions
from backend.firewall.FirewallEngine.engine import initialize_engine, get_firewall_instance 

global_firewall = None 

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Handles startup and shutdown events for stateful components."""
    global global_firewall
    
    # --- Startup ---
    print("Cyber Firewall Backend starting up...")
    
    # Initialize ALL stateful components (engine, reputation, blockchain)
    global_firewall = initialize_engine() 
    
    # Save scores immediately after loading/initialization
    global_firewall.rep._save_scores() 
    
    yield
    
    # --- Shutdown ---
    print("Cyber Firewall Backend shutting down...")
    global_firewall.rep._save_scores() 

app = FastAPI(
    title="Concrete Wall", 
    version="1.0",
    description="Intelligent Proxy Firewall with Honeypot, AI, and Blockchain Logging",
    lifespan=lifespan
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Rate limiting Middleware
app.middleware("http")(rate_limiter)

# API Routers
app.include_router(firewall_router, prefix="/v1/firewall") 
app.include_router(proxy_router, prefix="/v1/proxy")
app.include_router(honeypot_router, prefix="/v1/honeypot")
app.include_router(blockchain_router, prefix="/v1/blockchain")
app.include_router(ai_router, prefix="/v1/ai")

# WebSocket endpoints
app.mount("/ws", ws_app)

@app.get("/")
def home():
    return {"status": "Concrete wall Backend Running"}