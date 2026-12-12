"""HTTP service: upload a file, get a triage report.

Samples are analysed in memory and never written to disk; only the report is stored, keyed by
SHA-256, so the same file uploaded twice is answered from the cache. Clients authenticate with API
keys (compared as SHA-256 digests in constant time) and are rate limited per key.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .analyze import analyze
from .rules import RuleError, compile_rule

RULES_DIR = Path(__file__).resolve().parent / "rules"


class Storage:
    """Reports and custom rules in SQLite. One connection, serialised by a lock (the API is small)."""

    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS reports (sha256 TEXT PRIMARY KEY, report TEXT NOT NULL, risk TEXT NOT NULL, score INTEGER NOT NULL, created_at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS reports_created ON reports (created_at);
                CREATE TABLE IF NOT EXISTS rules (name TEXT PRIMARY KEY, body TEXT NOT NULL, created_at REAL NOT NULL);
            """)

    def put_report(self, r: dict) -> None:
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO reports VALUES (?, ?, ?, ?, ?)", (r["sha256"], json.dumps(r), r["risk"], r["score"], time.time()))

    def get_report(self, sha256: str) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT report FROM reports WHERE sha256 = ?", (sha256,)).fetchone()
        return json.loads(row[0]) if row else None

    def recent(self, limit: int) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT sha256, risk, score, created_at FROM reports ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [{"sha256": s, "risk": r, "score": sc, "created_at": c} for s, r, sc, c in rows]

    def rules(self) -> dict[str, dict]:
        with self.lock:
            return {n: json.loads(b) for n, b in self.db.execute("SELECT name, body FROM rules")}

    def put_rule(self, raw: dict) -> None:
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO rules VALUES (?, ?, ?)", (raw["name"], json.dumps(raw), time.time()))

    def delete_rule(self, name: str) -> bool:
        with self.lock, self.db:
            return self.db.execute("DELETE FROM rules WHERE name = ?", (name,)).rowcount == 1


class RateLimit:
    """Token bucket per API key."""

    def __init__(self, per_minute: int):
        self.rate, self.buckets, self.lock = per_minute, {}, threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            tokens, last = self.buckets.get(key, (self.rate, now))
            tokens = min(self.rate, tokens + (now - last) * self.rate / 60)
            if tokens < 1:
                self.buckets[key] = (tokens, now)
                return False
            self.buckets[key] = (tokens - 1, now)
            return True


def load_builtin_rules() -> list[dict]:
    out = []
    for f in sorted(RULES_DIR.glob("*.json")):
        out.extend(json.loads(f.read_text(encoding="utf-8")))
    return out


def create_app(db_path: str = ":memory:", api_keys: list[str] | None = None, admin_keys: list[str] | None = None,
               max_bytes: int = 32 * 1024 * 1024, rate_per_minute: int = 30) -> FastAPI:
    app = FastAPI(title="rescan", version="0.1.0", description="Static triage for Windows and Linux executables.")

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        # Never echo the client's input back: it can be unserializable (a body containing -Infinity made the
        # default handler answer 500; found by fuzzing) and reflecting input is how injection payloads travel.
        errors = [{"loc": list(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "")} for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)
    storage = Storage(db_path)
    digest = lambda k: hashlib.sha256(k.encode()).digest()  # noqa: E731
    keys = [digest(k) for k in (api_keys or []) if len(k) >= 24]
    admins = [digest(k) for k in (admin_keys or []) if len(k) >= 24]
    limiter = RateLimit(rate_per_minute)
    builtin = [compile_rule(r) for r in load_builtin_rules()]

    def active_rules():
        custom = []
        for raw in storage.rules().values():
            try:
                custom.append(compile_rule(raw))
            except RuleError:
                continue
        return builtin + custom

    def caller(request: Request) -> str:
        presented = request.headers.get("x-api-key") or request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        d = digest(presented) if presented else b""
        role = "admin" if any(hmac.compare_digest(d, a) for a in admins) else "user" if any(hmac.compare_digest(d, k) for k in keys) else None
        if role is None:
            raise HTTPException(401, "missing or invalid API key")
        if not limiter.allow(d.hex()):
            raise HTTPException(429, "rate limit exceeded")
        return role

    def admin(role: str = Depends(caller)) -> str:
        if role != "admin":
            raise HTTPException(403, "admin key required")
        return role

    @app.middleware("http")
    async def headers(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > max_bytes + 64 * 1024:
            return JSONResponse({"detail": "file too large"}, status_code=413)
        response = await call_next(request)
        response.headers.update({"x-content-type-options": "nosniff", "cache-control": "no-store", "content-security-policy": "default-src 'none'"})
        return response

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "rules": len(builtin)}

    @app.post("/v1/scans", status_code=201)
    async def scan(file: UploadFile, rescan: bool = False, _: str = Depends(caller)):
        data = await file.read(max_bytes + 1)  # never read more than the limit into memory
        if len(data) > max_bytes:
            raise HTTPException(413, f"file larger than {max_bytes} bytes")
        if not data:
            raise HTTPException(422, "empty file")
        sha = hashlib.sha256(data).hexdigest()
        if not rescan and (cached := storage.get_report(sha)):
            return JSONResponse({**cached, "cached": True}, status_code=200)
        report = analyze(data, active_rules())
        storage.put_report(report)
        return {**report, "cached": False}

    @app.get("/v1/scans")
    def recent(limit: int = Query(50, ge=1, le=500), _: str = Depends(caller)):
        return storage.recent(limit)

    @app.get("/v1/scans/{sha256}")
    def get_scan(sha256: str, _: str = Depends(caller)):
        if not (len(sha256) == 64 and all(c in "0123456789abcdef" for c in sha256)):
            raise HTTPException(422, "sha256 must be 64 lowercase hex characters")
        report = storage.get_report(sha256)
        if not report:
            raise HTTPException(404, "no report for this hash")
        return report

    @app.get("/v1/rules")
    def list_rules(_: str = Depends(caller)):
        return {"builtin": [{"name": r.name, "severity": r.severity, "description": r.description} for r in builtin],
                "custom": list(storage.rules().values())}

    @app.post("/v1/rules", status_code=201)
    async def add_rule(request: Request, _: str = Depends(admin)):
        try:
            raw = await request.json()
            if not isinstance(raw, dict):
                raise RuleError("rule must be a JSON object")
            rule = compile_rule(raw)
        except (RuleError, ValueError) as e:
            raise HTTPException(422, str(e)) from None
        if any(b.name == rule.name for b in builtin):
            raise HTTPException(409, "a built-in rule has this name")
        storage.put_rule(raw)
        return {"name": rule.name, "severity": rule.severity, "patterns": len(rule.patterns)}

    @app.delete("/v1/rules/{name}", status_code=204)
    def delete_rule(name: str, _: str = Depends(admin)):
        if not storage.delete_rule(name):
            raise HTTPException(404, "no such custom rule")

    return app


def app_from_env() -> FastAPI:
    split = lambda v: [k.strip() for k in os.environ.get(v, "").split(",") if k.strip()]  # noqa: E731
    keys, admins = split("RESCAN_API_KEYS"), split("RESCAN_ADMIN_KEYS")
    if not keys and not admins:
        raise SystemExit("set RESCAN_API_KEYS and/or RESCAN_ADMIN_KEYS (24+ characters each)")
    return create_app(os.environ.get("RESCAN_DATABASE", "rescan.db"), keys, admins,
                      int(os.environ.get("RESCAN_MAX_BYTES", 32 * 1024 * 1024)), int(os.environ.get("RESCAN_RATE_PER_MINUTE", 30)))
