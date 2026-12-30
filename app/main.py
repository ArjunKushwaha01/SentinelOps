"""SentinelOps FastAPI microservice."""
import json
import logging
import os
import secrets
import time
from datetime import UTC, datetime
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Histogram,
    generate_latest,
)
from pydantic import BaseModel, ConfigDict, Field, SecretStr

# --------------------------------------------------
# Application configuration
# --------------------------------------------------

app = FastAPI(
    title="SentinelOps API",
    description="DevSecOps and Runtime SOC demonstration service",
    version="1.0.0",
)

# --------------------------------------------------
# Security logging configuration
# --------------------------------------------------

SECURITY_LOG_PATH = os.getenv(
    "SENTINELOPS_LOG_PATH",
    "/var/log/sentinelops/security.json",
)

security_logger = logging.getLogger("sentinelops.security")
security_logger.setLevel(logging.INFO)
security_logger.propagate = False

if not security_logger.handlers:
    file_handler = logging.FileHandler(
        SECURITY_LOG_PATH,
        mode="a",
        encoding="utf-8",
    )

    file_handler.setFormatter(
        logging.Formatter("%(message)s")
    )

    security_logger.addHandler(file_handler)

# --------------------------------------------------
# Structured security event logging
# --------------------------------------------------

def log_security_event(
    *,
    event_type: str,
    source_ip: str,
    method: str,
    endpoint: str,
    status_code: int,
    request_id: str,
    level: int = logging.INFO,
) -> None:
    event = {
        "timestamp": datetime.now(UTC).isoformat(),
        "service": "sentinelops-api",
        "event_type": event_type,
        "severity": logging.getLevelName(level),
        "source_ip": source_ip,
        "method": method,
        "endpoint": endpoint,
        "status_code": status_code,
        "request_id": request_id,
    }

    security_logger.log(
        level,
        json.dumps(
            event,
            ensure_ascii=True,
            separators=(",", ":"),
        ),
    )

# --------------------------------------------------
# Prometheus metrics
# --------------------------------------------------

HTTP_REQUESTS_TOTAL = Counter(
    "sentinelops_http_requests_total",
    "Total number of HTTP requests",
    ["method", "endpoint", "status_code"],
)


HTTP_REQUEST_DURATION = Histogram(
    "sentinelops_http_request_duration_seconds",
    "HTTP request processing duration in seconds",
    ["method", "endpoint"],
    buckets=(
        0.005,
        0.01,
        0.025,
        0.05,
        0.1,
        0.25,
        0.5,
        1.0,
        2.5,
        5.0,
        10.0,
    ),
)


# --------------------------------------------------
# HTTP metrics middleware
# --------------------------------------------------

@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    if request.url.path == "/metrics":
        return await call_next(request)

    start_time = time.perf_counter()
    status_code = 500

    try:
        response = await call_next(request)
        status_code = response.status_code
        return response

    finally:
        duration = time.perf_counter() - start_time

        route = request.scope.get("route")
        endpoint = getattr(route, "path", "unmatched")

        method = request.method

        if method not in {
            "GET",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
            "HEAD",
            "OPTIONS",
        }:
            method = "OTHER"

        HTTP_REQUESTS_TOTAL.labels(
            method=method,
            endpoint=endpoint,
            status_code=str(status_code),
        ).inc()

        HTTP_REQUEST_DURATION.labels(
            method=method,
            endpoint=endpoint,
        ).observe(duration)

# --------------------------------------------------
# Request correlation middleware
# --------------------------------------------------

@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    request_id = str(uuid4())

    request.state.request_id = request_id

    response = await call_next(request)

    response.headers["X-Request-ID"] = request_id

    return response

# --------------------------------------------------
# Authentication configuration
# --------------------------------------------------

DEMO_USERNAME = os.getenv("SENTINELOPS_USERNAME", "analyst")
DEMO_PASSWORD = os.getenv("SENTINELOPS_PASSWORD")


# --------------------------------------------------
# Request validation
# --------------------------------------------------

class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=1, max_length=128)


# --------------------------------------------------
# Sample application data
# --------------------------------------------------

ITEMS = [
    {"id": 1, "name": "Firewall"},
    {"id": 2, "name": "Router"},
    {"id": 3, "name": "Switch"},
    {"id": 4, "name": "Server"},
    {"id": 5, "name": "Endpoint"},
]


# --------------------------------------------------
# Health endpoint
# --------------------------------------------------

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "sentinelops-api",
    }


# --------------------------------------------------
# Login endpoint
# --------------------------------------------------

@app.post("/login")
async def login(credentials: LoginRequest, request: Request):
    source_ip = request.client.host if request.client else "unknown"
    request_id = request.state.request_id

    if not DEMO_PASSWORD:
        log_security_event(
            event_type="authentication_unavailable",
            source_ip=source_ip,
            method=request.method,
            endpoint="/login",
            status_code=503,
            request_id=request_id,
            level=logging.ERROR,
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured",
        )

    username_valid = secrets.compare_digest(
        credentials.username.encode("utf-8"),
        DEMO_USERNAME.encode("utf-8"),
    )

    password_valid = secrets.compare_digest(
        credentials.password.get_secret_value().encode("utf-8"),
        DEMO_PASSWORD.encode("utf-8"),
    )

    if not (username_valid and password_valid):
        log_security_event(
            event_type="authentication_failure",
            source_ip=source_ip,
            method=request.method,
            endpoint="/login",
            status_code=401,
            request_id=request_id,
            level=logging.WARNING,
        )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    log_security_event(
        event_type="authentication_success",
        source_ip=source_ip,
        method=request.method,
        endpoint="/login",
        status_code=200,
        request_id=request_id,
        level=logging.INFO,
    )

    return {
        "message": "Login successful",
        "authenticated": True,
    }

# --------------------------------------------------
# Items endpoint
# --------------------------------------------------

@app.get("/items")
async def get_items(
    q: str | None = Query(
        default=None,
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9 _-]+$",
    ),
):
    if q is None:
        return {"items": ITEMS}

    results = [
        item
        for item in ITEMS
        if q.casefold() in item["name"].casefold()
    ]

    return {"items": results}

# --------------------------------------------------
# Prometheus metrics endpoint
# --------------------------------------------------

@app.get("/metrics", include_in_schema=False)
async def metrics():
    return Response(
        content=generate_latest(),
        headers={"Content-Type": CONTENT_TYPE_LATEST},
    )
