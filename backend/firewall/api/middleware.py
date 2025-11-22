import time
from fastapi import Request, HTTPException

rate_cache = {}

async def rate_limiter(request: Request, call_next):
    ip = request.client.host
    now = time.time()

    if ip not in rate_cache:
        rate_cache[ip] = []

    rate_cache[ip] = [t for t in rate_cache[ip] if now - t < 2]

    if len(rate_cache[ip]) > 7:
        raise HTTPException(429, "Too Many Requests")

    rate_cache[ip].append(now)
    return await call_next(request)
