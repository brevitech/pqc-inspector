"""Brevitech PQC Inspector TLS backend.

GET /api/v1/tls?target=example.com  -> ScanResult-compatible JSON (plus a `tls` block)
GET /health                          -> status and OpenSSL version
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import tls_probe
from .assess import build_result
from .limits import Gate, RateLimiter, TTLCache
from .target import TargetError, parse_target, resolve

VERSION = "0.2.0"
log = logging.getLogger("pqc")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


ALLOWED_ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "https://brevitech.github.io,http://localhost:5173").split(",") if o.strip()]
ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE_TARGETS") == "1"  # tests / local dev only
PROXY_HOPS = env_int("TRUSTED_PROXY_HOPS", 0)
BLOCKLIST = {h.strip().lower() for h in os.environ.get("TARGET_BLOCKLIST", "").split(",") if h.strip()}

limiter = RateLimiter(per_minute=env_int("RATE_PER_MINUTE", 5), per_day=env_int("RATE_PER_DAY", 100))
cache = TTLCache(ttl=env_int("CACHE_TTL_SECONDS", 600))
gate = Gate(concurrent=env_int("MAX_CONCURRENT_SCANS", 3), queue=env_int("MAX_QUEUED_SCANS", 10))
inflight: dict[str, asyncio.Future] = {}

app = FastAPI(title="Brevitech PQC Inspector API", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CORSMiddleware, allow_origins=ALLOWED_ORIGINS, allow_methods=["GET"], allow_headers=[], max_age=3600)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


def client_ip(request: Request) -> str:
    if PROXY_HOPS > 0:
        xff = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(xff) >= PROXY_HOPS:
            return xff[-PROXY_HOPS]
    return request.client.host if request.client else "unknown"


@app.get("/health")
async def health():
    return {"status": "ok", "version": VERSION, "openssl": await tls_probe.openssl_version()}


@app.get("/")
async def root():
    return {"service": "Brevitech PQC Inspector API", "version": VERSION, "endpoints": ["/health", "/api/v1/tls?target=example.com"]}


@app.get("/api/v1/tls")
async def tls_scan(request: Request, target: str = Query(..., max_length=300)):
    try:
        t = parse_target(target)
    except TargetError as e:
        raise HTTPException(400, str(e)) from None
    if t.host in BLOCKLIST or any(t.host.endswith("." + b) for b in BLOCKLIST):
        raise HTTPException(403, "This target is not available for scanning")

    cached = cache.get(t.key)
    if cached:
        return JSONResponse({**cached, "cached": True})

    ip = client_ip(request)
    wait = limiter.check(ip)
    if wait:
        return JSONResponse({"detail": f"Rate limit reached. Try again in {wait} s."}, status_code=429, headers={"Retry-After": str(wait)})

    # Coalesce identical concurrent requests.
    if t.key in inflight:
        return JSONResponse({**(await asyncio.shield(inflight[t.key])), "cached": True})
    if gate.full():
        raise HTTPException(503, "Scanner is busy. Try again shortly.")

    fut: asyncio.Future = asyncio.get_running_loop().create_future()
    inflight[t.key] = fut
    try:
        result = await run_scan(t)
        log.info("scan target=%s ip=%s client=%s ms=%s", t.key, result["tls"]["ip"], ip, result["stats"]["durationMs"])
        cache.set(t.key, result)
        fut.set_result(result)
        return JSONResponse(result)
    except Exception as e:
        fut.set_exception(e)
        fut.exception()  # mark retrieved so asyncio does not warn
        raise
    finally:
        if not fut.done():
            fut.cancel()
        inflight.pop(t.key, None)


async def run_scan(t):
    gate.waiting += 1
    try:
        await gate.sem.acquire()
    finally:
        gate.waiting -= 1
    try:
        try:
            rt = await asyncio.to_thread(resolve, t, ALLOW_PRIVATE)
        except TargetError as e:
            raise HTTPException(400, str(e)) from None
        started = datetime.now(timezone.utc)
        t0 = time.monotonic()
        probes = await tls_probe.probe(rt)
        return build_result(rt, probes, started, int((time.monotonic() - t0) * 1000))
    finally:
        gate.sem.release()
