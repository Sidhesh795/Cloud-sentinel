import hashlib
import html
import logging
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend import config, models
from backend.auth.auth import (
    authenticate_user,
    create_gateway_token,
    gateway_binding,
    create_mfa_pending_token,
    mfa_at_from_token,
    require_admin_or_security,
    username_from_pending_token,
    username_from_token,
)
from backend.database import get_db
from backend.security import mfa
from backend.security.behavior import record_hit, record_login
from backend.security.ratelimit import ip_limit, limiter, username_blocked, username_failed
from backend.security.zero_trust_gateway import evaluate_access

router = APIRouter(prefix="/enforce", tags=["enforcement"])
logger = logging.getLogger("uvicorn.error")
COOKIE = "cs_session"
_cache: dict[tuple, tuple[float, int, dict]] = {}


def clear_cache() -> None:
    _cache.clear()


def _host(request: Request) -> str:
    raw = request.headers.get("x-forwarded-host") or request.headers.get("x-original-host") or ""
    host = raw.split(",")[0].strip().lower()
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _action(request: Request) -> str:
    method = (request.headers.get("x-original-method") or request.method).upper()
    if method in {"GET", "HEAD", "OPTIONS"}:
        return "READ"
    return "DELETE" if method == "DELETE" else "WRITE"


def _token(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.cookies.get(COOKIE)


def _reply(code: int, decision: str, reason: str, **extra: str) -> Response:
    safe = reason.encode("ascii", "ignore").decode().replace("\n", " ")[:200]
    headers = {"X-CloudSentinel-Decision": decision, "X-CloudSentinel-Reason": safe, **extra}
    return Response(status_code=code, headers=headers)


def _binding(device: models.Device) -> str:
    identity = f"{device.device_id}:{device.credential_hash}"
    return hashlib.sha256(identity.encode()).hexdigest()


def _bound_device(user: models.User, binding: str | None) -> models.Device | None:
    return next((d for d in user.devices if d.credential_hash and d.status != "REVOKED"
                 and d.organization_id == user.organization_id and _binding(d) == binding), None)


def _consume_pairing(db: Session, user: models.User, code: str) -> str:
    digest = hashlib.sha256(code.strip().encode()).hexdigest()
    device = next((d for d in user.devices if d.pairing_hash == digest and d.credential_hash
                   and d.status != "REVOKED" and d.organization_id == user.organization_id), None)
    if device is None or _device_gate(device):
        raise HTTPException(403, "Pairing failed. Check agent status and request a new code.")
    binding = _binding(device)
    # One conditional write makes concurrent redemption single-use across workers.
    used = db.query(models.Device).filter_by(
        id=device.id, user_id=user.id, organization_id=user.organization_id,
        credential_hash=device.credential_hash, pairing_hash=digest,
    ).filter(models.Device.status != "REVOKED", models.Device.pairing_expires > datetime.now(timezone.utc)).update(
        {"pairing_hash": None, "pairing_expires": None}, synchronize_session=False)
    if used != 1:
        raise HTTPException(403, "Invalid or expired pairing code")
    db.commit()
    return binding


def _device_gate(device: models.Device | None) -> str | None:
    if device is None:
        return "No enrolled device"
    seen = device.last_seen if device.last_seen.tzinfo else device.last_seen.replace(tzinfo=timezone.utc)
    if (datetime.now(timezone.utc) - seen).total_seconds() > config.DEVICE_STALE_SECONDS:
        return "Device agent is offline"
    if device.posture_status == "UNKNOWN":
        return "Device posture not reported"
    return None


@router.api_route("/verify", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def verify(request: Request, db: Session = Depends(get_db)) -> Response:
    """Forward-auth endpoint for Nginx auth_request / Traefik / Caddy. Fails closed."""
    host = _host(request)
    app = db.query(models.Application).filter(models.Application.upstream_host == host, models.Application.is_active.is_(True)).first() if host else None
    if app is None:
        return _reply(403, "DENY", "Unknown protected resource")
    token = _token(request)
    username = username_from_token(token, db) if token else None
    user = db.query(models.User).filter(models.User.username == username).first() if username else None
    if user is None or not user.is_active or getattr(user, "status", "ACTIVE") != "ACTIVE":
        return _reply(401, "AUTH_REQUIRED", "Authentication required")
    if app.organization_id is not None and user.organization_id != app.organization_id:
        return _reply(403, "DENY", "Resource belongs to another organization")
    binding = gateway_binding(token)
    device = _bound_device(user, binding) if binding else None
    if config.REQUIRE_AGENT_DEVICE or binding:
        problem = _device_gate(device)
        if problem:
            return _reply(403, "DENY", problem)

    if wait := limiter.retry_after(f"verify:user:{user.id}", config.RL_VERIFY_PER_MIN, 60):
        return _reply(429, "RATE_LIMITED", "Too many requests", **{"Retry-After": str(wait)})
    limiter.hit(f"verify:user:{user.id}", 60)
    action = _action(request)
    record_hit(user.id, app.id)
    mfa_ok = bool(user.mfa_enabled and mfa_at_from_token(token))
    key = (user.id, app.id, action, mfa_ok, binding)
    hit = _cache.get(key)
    if not binding and hit and time.monotonic() - hit[0] < config.ENFORCE_CACHE_SECONDS:
        return Response(status_code=hit[1], headers=hit[2])
    try:
        gd = evaluate_access(db, user_id=user.id, application_id=app.id, action=action, persist=True, live=config.LIVE_BEHAVIOR,
                             bound_device_id=device.id if device else None)
        d = gd.policy
    except HTTPException as exc:
        logger.warning("enforce evaluation failed: %s", exc.detail)
        return _reply(403, "DENY", "Access could not be evaluated")
    except Exception:
        logger.exception("enforce unexpected error")
        return _reply(403, "DENY", "Access could not be evaluated")

    allowed = (
        d.decision == "ALLOW"
        or (d.decision == "READ_ONLY" and action == "READ")
        or (d.decision == "MFA_REQUIRED" and mfa_ok)
    )
    mfa_hint = {"X-CloudSentinel-MFA": "stepup" if user.mfa_enabled else "enroll"} if d.decision == "MFA_REQUIRED" and not mfa_ok else {}
    response = _reply(
        200 if allowed else 403,
        d.decision,
        d.reason + ((" | " + "; ".join(gd.risk.reasons[:3])) if not allowed and gd.risk.reasons else ""),
        **mfa_hint,
        **({"X-CloudSentinel-User": user.username, "X-CloudSentinel-Risk": str(d.risk_score)} if allowed else {}),
    )
    if not binding:
        _cache[key] = (time.monotonic(), response.status_code, dict(response.headers))
    return response


class HostBody(BaseModel):
    upstream_host: str | None = Field(default=None, max_length=255, pattern=r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")


@router.put("/applications/{application_id}/host", status_code=status.HTTP_204_NO_CONTENT)
def set_upstream_host(
    application_id: int,
    body: HostBody,
    db: Session = Depends(get_db),
    admin: models.User = Depends(require_admin_or_security),
) -> None:
    query = db.query(models.Application).filter(models.Application.id == application_id)
    app = query.first()
    if app is None or app.organization_id is None or app.organization_id != admin.organization_id:
        raise HTTPException(status_code=404, detail="Application not found")
    if body.upstream_host and db.query(models.Application).filter(models.Application.upstream_host == body.upstream_host, models.Application.id != app.id).first():
        raise HTTPException(status_code=409, detail="Host already mapped")
    app.upstream_host = body.upstream_host
    db.commit()
    clear_cache()


def _set_cookie(response: Response, user: models.User, mfa_at: int | None = None, binding: str | None = None) -> None:
    response.set_cookie(
        COOKIE, create_gateway_token(user.username, version=user.auth_version, mfa_at=mfa_at, binding=binding), max_age=config.SESSION_MINUTES * 60,
        httponly=True, secure=config.IS_PRODUCTION, samesite="lax", domain=config.COOKIE_DOMAIN,
    )


class PairingRequest(BaseModel):
    pairing_code: str = Field(default="", max_length=64)


@router.post("/session", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(ip_limit("pair", "RL_MFA_PER_MIN"))])
def create_session(request: Request, response: Response, body: PairingRequest | None = None, db: Session = Depends(get_db)) -> None:
    username = username_from_token(_token(request) or "", db)
    if not username:
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = _token(request) or ""
    user = db.query(models.User).filter_by(username=username).one()
    binding = gateway_binding(token)
    if body and body.pairing_code:
        if binding:
            raise HTTPException(403, "Sign in again to change devices")
        binding = _consume_pairing(db, user, body.pairing_code)
    elif config.REQUIRE_AGENT_DEVICE and not _bound_device(user, binding):
        raise HTTPException(403, "Agent pairing required")
    _set_cookie(response, user, mfa_at=mfa_at_from_token(token), binding=binding)


def _safe_next(db: Session, target: str) -> str | None:
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    ok = db.query(models.Application).filter(models.Application.upstream_host == parsed.hostname.lower()).first()
    return target if ok else None


_FORM = """<!doctype html><meta charset=utf-8><title>CloudSentinel</title>
<body style="font-family:system-ui;max-width:340px;margin:12vh auto"><h2>CloudSentinel sign-in</h2>{msg}
<form method=post><input type=hidden name=next value="{nxt}">
<p><input name=username placeholder=Username autofocus style="width:100%;padding:8px"></p>
<p><input name=password type=password placeholder=Password style="width:100%;padding:8px"></p>
<button style="padding:8px 16px">Sign in</button></form></body>"""


_MFA_FORM = """<!doctype html><meta charset=utf-8><title>CloudSentinel</title>
<body style="font-family:system-ui;max-width:340px;margin:12vh auto"><h2>Verification code</h2>{msg}
<form method=post action="{action}"><input type=hidden name=next value="{nxt}"><input type=hidden name=mfa_token value="{tok}">
<p><input name=code placeholder="6-digit code or recovery code" autocomplete=one-time-code autofocus style="width:100%;padding:8px"></p>
<button style="padding:8px 16px">Verify</button></form></body>"""


@router.get("/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(next: str = "") -> HTMLResponse:
    return HTMLResponse(_FORM.format(msg="", nxt=html.escape(next, quote=True)))


@router.post("/login", include_in_schema=False, dependencies=[Depends(ip_limit("login", "RL_LOGIN_PER_MIN"))])
def login_submit(request: Request, username: str = Form(...), password: str = Form(...), next: str = Form(""), db: Session = Depends(get_db)):
    if wait := username_blocked(username):
        return HTMLResponse(_FORM.format(msg="<p style=color:#b00>Too many attempts. Try again later.</p>", nxt=html.escape(next, quote=True)), status_code=429, headers={"Retry-After": str(wait)})
    user = authenticate_user(db, username, password)
    record_login(db, username, user, request.client.host if request.client else None)
    if user is None:
        username_failed(username)
        return HTMLResponse(_FORM.format(msg="<p style=color:#b00>Invalid credentials</p>", nxt=html.escape(next, quote=True)), status_code=401)
    destination = _safe_next(db, next) if next else None
    if next and destination is None:
        raise HTTPException(status_code=400, detail="Invalid redirect target")
    if user.mfa_enabled:
        return HTMLResponse(_MFA_FORM.format(action="/api/enforce/login/mfa", msg="", nxt=html.escape(next, quote=True), tok=create_mfa_pending_token(user.username, version=user.auth_version)))
    return _finish(db, next, user, None)


@router.post("/pair", include_in_schema=False, dependencies=[Depends(ip_limit("pair", "RL_MFA_PER_MIN"))])
def pair_browser(request: Request, pairing_code: str = Form(..., max_length=64),
                 next: str = Form(""), db: Session = Depends(get_db)):
    token = request.cookies.get(COOKIE, "")
    username = username_from_token(token, db)
    if not username or gateway_binding(token):
        raise HTTPException(401, "Sign in again")
    user = db.query(models.User).filter_by(username=username).one()
    binding = _consume_pairing(db, user, pairing_code)
    return _finish(db, next, user, mfa_at_from_token(token), binding)


def _finish(db: Session, next: str, user: models.User, mfa_at: int | None,
            binding: str | None = None) -> Response:
    destination = _safe_next(db, next) if next else None
    if next and destination is None:
        raise HTTPException(status_code=400, detail="Invalid redirect target")
    response = RedirectResponse(destination, status_code=303) if destination else HTMLResponse("Signed in. You can close this tab.")
    if config.REQUIRE_AGENT_DEVICE and not binding:
        response = HTMLResponse(f"""<!doctype html><meta charset=utf-8><title>Pair device</title>
<body style="font-family:system-ui;max-width:380px;margin:12vh auto"><h2>Pair this device</h2>
<p>Run <code>cloudsentinel-agent pair</code> as administrator on this device.
Enter the private code within two minutes.</p>
<form method=post action="/api/enforce/pair">
<input type=hidden name=next value="{html.escape(next, quote=True)}">
<label>Pairing code <input name=pairing_code type=password autocomplete=off required autofocus></label>
<button>Pair and continue</button></form></body>""", headers={"Cache-Control": "no-store"})
    _set_cookie(response, user, mfa_at=mfa_at, binding=binding)
    return response


@router.post("/login/mfa", include_in_schema=False, dependencies=[Depends(ip_limit("mfa", "RL_MFA_PER_MIN"))])
def login_mfa(request: Request, mfa_token: str = Form(...), code: str = Form(...), next: str = Form(""), db: Session = Depends(get_db)):
    username = username_from_pending_token(mfa_token, db)
    user = db.query(models.User).filter(models.User.username == username).first() if username else None
    if user is None or not user.is_active or not user.mfa_enabled:
        return HTMLResponse(_FORM.format(msg="<p style=color:#b00>Session expired. Sign in again.</p>", nxt=html.escape(next, quote=True)), status_code=401)
    try:
        ok = mfa.check_code(db, user, code)
    except HTTPException:
        return HTMLResponse(_FORM.format(msg="<p style=color:#b00>Too many attempts. Try again later.</p>", nxt=html.escape(next, quote=True)), status_code=429)
    record_login(db, user.username, user if ok else None, request.client.host if request.client else None)
    if not ok:
        return HTMLResponse(_MFA_FORM.format(action="/api/enforce/login/mfa", msg="<p style=color:#b00>Invalid code</p>", nxt=html.escape(next, quote=True), tok=html.escape(mfa_token, quote=True)), status_code=401)
    return _finish(db, next, user, int(time.time()))


@router.get("/stepup", response_class=HTMLResponse, include_in_schema=False)
def stepup_page(request: Request, next: str = "", db: Session = Depends(get_db)) -> HTMLResponse:
    username = username_from_token(_token(request) or "", db)
    user = db.query(models.User).filter(models.User.username == username).first() if username else None
    if user is None:
        return HTMLResponse(_FORM.format(msg="", nxt=html.escape(next, quote=True)), status_code=401)
    if not user.mfa_enabled:
        return HTMLResponse("<body style=\"font-family:system-ui;max-width:340px;margin:12vh auto\"><h2>MFA enrollment required</h2><p>Enable TOTP MFA in the CloudSentinel dashboard, then retry.</p></body>", status_code=403)
    return HTMLResponse(_MFA_FORM.format(action="/api/enforce/stepup", msg="", nxt=html.escape(next, quote=True), tok=""))


@router.post("/stepup", include_in_schema=False, dependencies=[Depends(ip_limit("mfa", "RL_MFA_PER_MIN"))])
def stepup_submit(request: Request, code: str = Form(...), next: str = Form(""), db: Session = Depends(get_db)):
    username = username_from_token(_token(request) or "", db)
    user = db.query(models.User).filter(models.User.username == username).first() if username else None
    if user is None or not user.mfa_enabled:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        ok = mfa.check_code(db, user, code)
    except HTTPException:
        return HTMLResponse("<p>Too many attempts. Try again later.</p>", status_code=429)
    if not ok:
        return HTMLResponse(_MFA_FORM.format(action="/api/enforce/stepup", msg="<p style=color:#b00>Invalid code</p>", nxt=html.escape(next, quote=True), tok=""), status_code=401)
    return _finish(db, next, user, int(time.time()), gateway_binding(_token(request) or ""))
