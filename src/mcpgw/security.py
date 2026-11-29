"""Identity (locally issued HS256 tokens via PyJWT), tenant/scope policy, approvals, audit sink, circuit breaker."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field

import jwt

TENANT_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")


class GatewayError(Exception):
    """Protocol-level error (maps to a JSON-RPC error), distinct from a tool-level isError result."""
    code = -32603
    public = "internal error"

    def __init__(self, detail: str = "", data: dict | None = None) -> None:
        super().__init__(detail or self.public)
        self.detail, self.data = detail, data


class Unauthorized(GatewayError):
    code, public = -32001, "unauthorized"


class UnknownTool(GatewayError):
    code, public = -32602, "unknown tool"


class InvalidArguments(GatewayError):
    code, public = -32602, "invalid arguments"


class ApprovalRequired(GatewayError):
    code, public = -32003, "approval required"


class Unavailable(GatewayError):
    code, public = -32004, "upstream unavailable"


@dataclass(frozen=True)
class Principal:
    sub: str
    tenant: str
    scopes: frozenset
    expires: float


class TokenIssuer:
    """Locally issued signed fixture tokens. No custom crypto: PyJWT HS256 with iss/aud/exp/iat validation."""

    def __init__(self, secret: bytes, issuer: str = "mini-mcp-gateway", audience: str = "mini-mcp-gateway",
                 ttl_s: int = 300) -> None:
        if len(secret) < 32:
            raise ValueError("signing secret must be >= 32 bytes")
        self.secret, self.issuer, self.audience, self.ttl = secret, issuer, audience, ttl_s

    def issue(self, sub: str, tenant: str, scopes: list[str], ttl_s: int | None = None, audience: str | None = None,
              now: float | None = None) -> str:
        now = time.time() if now is None else now
        claims = {"iss": self.issuer, "aud": audience or self.audience, "sub": sub, "tenant": tenant,
                  "scope": " ".join(sorted(scopes)), "iat": int(now), "nbf": int(now),
                  "exp": int(now + (self.ttl if ttl_s is None else ttl_s)), "jti": uuid.uuid4().hex}
        return jwt.encode(claims, self.secret, algorithm="HS256")

    def verify(self, token: str | None) -> Principal:
        if not token or len(token) > 4096:
            raise Unauthorized("missing or oversized token")
        try:
            c = jwt.decode(token, self.secret, algorithms=["HS256"], audience=self.audience, issuer=self.issuer,
                           options={"require": ["exp", "iat", "sub", "iss", "aud"]})
        except jwt.PyJWTError as exc:
            raise Unauthorized(f"token rejected: {type(exc).__name__}") from None  # never echo the token
        tenant = c.get("tenant", "")
        if not TENANT_RE.match(tenant) or not isinstance(c.get("scope", ""), str):
            raise Unauthorized("token rejected: bad tenant or scope claim")
        return Principal(str(c["sub"])[:64], tenant, frozenset(c.get("scope", "").split()), float(c["exp"]))


class Policy:
    """Deny by default. A tenant may use an alias only if it is in the tenant's allowlist AND the principal holds
    the route's required scope. Checked for discovery and re-checked on every invocation."""

    def __init__(self, tenants: dict[str, list[str]]) -> None:
        self.tenants = {t: frozenset(a) for t, a in tenants.items()}

    def decide(self, p: Principal, alias: str, scope: str | None) -> tuple[bool, str]:
        if alias not in self.tenants.get(p.tenant, ()):
            return False, f"tool not allowlisted for tenant {p.tenant}"
        if scope and scope not in p.scopes:
            return False, f"missing scope {scope}"
        return True, "allowed"


def digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass
class Approval:
    id: str
    sub: str
    tenant: str
    alias: str
    args_digest: str
    expires: float
    approved_by: str | None = None
    used: bool = False


class Approvals:
    def __init__(self, ttl_s: float = 300, clock=time.time) -> None:
        self.ttl, self.clock = ttl_s, clock
        self.items: dict[str, Approval] = {}

    def request(self, p: Principal, alias: str, args: dict) -> Approval:
        a = Approval(uuid.uuid4().hex[:12], p.sub, p.tenant, alias, digest(args), self.clock() + self.ttl)
        self.items[a.id] = a
        return a

    def approve(self, approval_id: str, approver: Principal) -> None:
        a = self.items.get(approval_id)
        if a is None or a.used or self.clock() > a.expires:
            raise Unauthorized("approval not pending")
        if "approver" not in approver.scopes or approver.tenant != a.tenant or approver.sub == a.sub:
            raise Unauthorized("approver must hold 'approver' scope in the same tenant and differ from requester")
        a.approved_by = approver.sub

    def consume(self, approval_id: str, p: Principal, alias: str, args: dict) -> tuple[bool, str]:
        a = self.items.get(approval_id)
        if a is None or not a.approved_by:
            return False, "approval missing or not yet approved"
        if a.used or self.clock() > a.expires:
            return False, "approval used or expired"
        if (a.sub, a.tenant, a.alias, a.args_digest) != (p.sub, p.tenant, alias, digest(args)):
            return False, "approval bound to a different principal, tool or arguments"
        a.used = True  # single use
        return True, "approved"


@dataclass
class CircuitBreaker:
    threshold: int = 3
    open_s: float = 5.0
    clock: object = time.monotonic
    state: str = "closed"
    failures: int = 0
    opened_at: float = 0.0
    probing: bool = field(default=False)

    def allow(self) -> bool:
        if self.state == "open" and self.clock() - self.opened_at >= self.open_s:
            self.state, self.probing = "half_open", False
        if self.state == "half_open":
            if self.probing:
                return False
            self.probing = True  # exactly one probe
            return True
        return self.state == "closed"

    def success(self) -> None:
        self.state, self.failures, self.probing = "closed", 0, False

    def failure(self) -> None:
        self.failures += 1
        if self.state == "half_open" or self.failures >= self.threshold:
            self.state, self.opened_at, self.probing = "open", self.clock(), False


class Audit:
    """Every allow and deny, with config version. Arguments are stored only as a digest; tokens never."""

    def __init__(self, path: str = ":memory:") -> None:
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()
        self.db.execute("CREATE TABLE IF NOT EXISTS audit (request_id TEXT, ts REAL, principal TEXT, tenant TEXT, "
                        "tool TEXT, decision TEXT, reason TEXT, status TEXT, duration_ms REAL, upstream_ms REAL, "
                        "args_digest TEXT, config_version TEXT)")

    def record(self, **row) -> None:
        cols = ["request_id", "ts", "principal", "tenant", "tool", "decision", "reason", "status", "duration_ms",
                "upstream_ms", "args_digest", "config_version"]
        row.setdefault("ts", time.time())
        with self.lock:
            self.db.execute(f"INSERT INTO audit VALUES ({','.join('?' * len(cols))})", [row.get(c) for c in cols])

    def query(self, request_id: str | None = None) -> list[dict]:
        cur = self.db.execute("SELECT * FROM audit" + (" WHERE request_id=?" if request_id else "") + " ORDER BY ts",
                              (request_id,) if request_id else ())
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]
