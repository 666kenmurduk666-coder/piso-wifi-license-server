from __future__ import annotations

import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib import request as urlrequest
from urllib.parse import urlencode

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

app = FastAPI(title="Piso WiFi License Server")
DATA = Path(__file__).resolve().parent / "data"
DATA.mkdir(exist_ok=True)
DB = DATA / "licenses.json"
ADMIN_TOKEN = os.getenv("LICENSE_ADMIN_TOKEN", "change-me-admin-token")
SUPABASE_URL = (os.getenv("SUPABASE_URL") or "").rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY") or ""
DB_MODE = (os.getenv("LICENSE_DB_MODE") or "json").strip().lower()
# only use supabase when explicitly requested
if DB_MODE != "supabase":
    DB_MODE = "json"


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _now_iso() -> str:
    return _now().isoformat()


def _parse_iso(dt: str | None) -> datetime | None:
    if not dt:
        return None
    try:
        return datetime.fromisoformat(str(dt).replace("Z", "+00:00"))
    except Exception:
        return None


def _use_supabase() -> bool:
    return DB_MODE == "supabase" and bool(SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY)


def _sb_headers(prefer: str | None = None) -> dict[str, str]:
    h = {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
        "Content-Type": "application/json",
    }
    if prefer:
        h["Prefer"] = prefer
    return h


def _sb_request(method: str, path: str, *, query: dict[str, Any] | None = None, body: Any = None, prefer: str | None = None):
    if not _use_supabase():
        raise RuntimeError("Supabase not configured")
    url = f"{SUPABASE_URL}/rest/v1/{path.lstrip('/')}"
    if query:
        url += "?" + urlencode(query, doseq=True)
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urlrequest.Request(url, data=data, method=method.upper(), headers=_sb_headers(prefer=prefer))
    try:
        with urlrequest.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            if not raw:
                return None
            try:
                return json.loads(raw)
            except Exception:
                return raw
    except Exception as e:
        body_txt = ""
        try:
            if hasattr(e, 'read'):
                body_txt = e.read().decode('utf-8', errors='ignore')[:500]
        except Exception:
            pass
        raise HTTPException(status_code=502, detail={"supabase_error": str(e)[:200], "body": body_txt})


def _load() -> dict[str, Any]:
    if DB.exists():
        try:
            obj = json.loads(DB.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and isinstance(obj.get("keys"), dict):
                return obj
        except Exception:
            pass
    return {"keys": {}}


def _save(obj: dict[str, Any]) -> None:
    DB.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")


def _audit(action: str, details: dict[str, Any] | None = None) -> None:
    details = details or {}
    try:
        if _use_supabase():
            _sb_request("POST", "license_audit_logs", body={"action": action, "license_key": details.get("license_key"), "device_id": details.get("device_id"), "details": details}, prefer="return=minimal")
            return
        rec = {"ts": _now_iso(), "action": action, "details": details}
        with open(DATA / "audit.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _require_admin(x_admin_token: str | None, authorization: str | None, token_query: str | None = None) -> None:
    token = (x_admin_token or "").strip()
    if not token and authorization:
        a = authorization.strip()
        if a.lower().startswith("bearer "):
            token = a[7:].strip()
    if not token and token_query:
        token = token_query.strip()
    if not token or token != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="unauthorized")


def _normalize_status(rec: dict[str, Any]) -> dict[str, Any]:
    status = rec.get("status", "active")
    exp = _parse_iso(rec.get("expires_at"))
    if status == "active" and exp and exp <= _now():
        rec["status"] = "expired"
    return rec


def _public_key(rec: dict[str, Any]) -> dict[str, Any]:
    rec = _normalize_status(dict(rec))
    return {
        "license_key": rec.get("license_key"),
        "plan": rec.get("plan"),
        "status": rec.get("status"),
        "expires_at": rec.get("expires_at"),
        "max_devices": rec.get("max_devices", 1),
        "devices": rec.get("devices", []),
        "note": rec.get("note", ""),
        "created_at": rec.get("created_at"),
        "activated_at": rec.get("activated_at"),
        "last_seen_at": rec.get("last_seen_at"),
        "revoked_at": rec.get("revoked_at"),
    }


class CreateKeyReq(BaseModel):
    plan: str = Field(default="monthly", min_length=1, max_length=40)
    days: int = Field(default=30, ge=1, le=3650)
    max_devices: int = Field(default=1, ge=1, le=100)
    note: str = Field(default="", max_length=200)


class ActivateReq(BaseModel):
    license_key: str
    device_id: str
    app_version: str | None = None


class RevokeReq(BaseModel):
    reason: str = Field(default="", max_length=200)


# ---------- JSON backend ----------
def _json_list_keys():
    db = _load()
    items = [_public_key(v) for v in db.get("keys", {}).values()]
    items.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
    return items


def _json_get_key(license_key: str):
    db = _load()
    rec = db.get("keys", {}).get(license_key)
    return _public_key(rec) if rec else None


def _json_put_key(rec: dict[str, Any]):
    db = _load()
    db.setdefault("keys", {})[rec["license_key"]] = rec
    _save(db)


def _json_create_key(body: CreateKeyReq):
    key = "PW-" + secrets.token_hex(4).upper() + "-" + secrets.token_hex(4).upper()
    rec = {
        "license_key": key,
        "plan": body.plan.strip() or "monthly",
        "status": "active",
        "expires_at": (_now() + timedelta(days=body.days)).isoformat(),
        "max_devices": body.max_devices,
        "devices": [],
        "note": body.note.strip(),
        "created_at": _now_iso(),
        "activated_at": None,
        "last_seen_at": None,
        "revoked_at": None,
        "reason": "",
    }
    _json_put_key(rec)
    _audit("key.create", {"license_key": key, "plan": rec["plan"], "days": body.days, "max_devices": body.max_devices, "note": rec["note"]})
    return _public_key(rec)


def _json_revoke(license_key: str, reason: str):
    db = _load()
    rec = db.get("keys", {}).get(license_key)
    if not rec:
        return None
    rec["status"] = "revoked"
    rec["revoked_at"] = _now_iso()
    rec["reason"] = reason
    db["keys"][license_key] = rec
    _save(db)
    _audit("key.revoke", {"license_key": license_key, "reason": reason})
    return _public_key(rec)


def _json_activate(license_key: str, device_id: str, app_version: str | None = None):
    db = _load()
    rec = db.get("keys", {}).get((license_key or "").strip())
    if not rec:
        return {"ok": False, "status": "invalid", "message": "Invalid license key."}
    rec = _normalize_status(rec)
    if rec.get("status") != "active":
        db["keys"][rec["license_key"]] = rec
        _save(db)
        return {"ok": False, "status": rec.get("status"), "message": f"License is {rec.get('status')}.", "expires_at": rec.get("expires_at")}
    devices = rec.setdefault("devices", [])
    if not device_id:
        return {"ok": False, "status": "invalid_device", "message": "Missing device_id."}
    if device_id not in devices:
        if len(devices) >= int(rec.get("max_devices", 1)):
            return {"ok": False, "status": "device_limit", "message": "Device limit reached.", "expires_at": rec.get("expires_at"), "max_devices": rec.get("max_devices", 1)}
        devices.append(device_id)
        if not rec.get("activated_at"):
            rec["activated_at"] = _now_iso()
    rec["last_seen_at"] = _now_iso()
    if app_version:
        rec["last_app_version"] = str(app_version)[:40]
    db["keys"][rec["license_key"]] = rec
    _save(db)
    _audit("license.activate", {"license_key": rec.get("license_key"), "device_id": device_id, "app_version": app_version, "status": "active"})
    return {"ok": True, "status": "active", "plan": rec.get("plan"), "expires_at": rec.get("expires_at"), "device_id": device_id, "max_devices": rec.get("max_devices", 1), "server_time": _now_iso(), "message": "License active."}


# ---------- Supabase backend ----------
def _sb_list_keys():
    rows = _sb_request("GET", "license_keys", query={"select": "*", "order": "created_at.desc"}) or []
    # attach devices
    devs = _sb_request("GET", "license_devices", query={"select": "license_key,device_id"}) or []
    by = {}
    for d in devs:
        by.setdefault(d["license_key"], []).append(d["device_id"])
    out = []
    for r in rows:
        r = dict(r)
        r["devices"] = by.get(r.get("license_key"), [])
        out.append(_public_key(r))
    return out


def _sb_get_key(license_key: str):
    rows = _sb_request("GET", "license_keys", query={"select": "*", "license_key": f"eq.{license_key}", "limit": 1}) or []
    if not rows:
        return None
    rec = dict(rows[0])
    devs = _sb_request("GET", "license_devices", query={"select": "device_id", "license_key": f"eq.{license_key}"}) or []
    rec["devices"] = [d["device_id"] for d in devs]
    return _public_key(rec)


def _sb_create_key(body: CreateKeyReq):
    key = "PW-" + secrets.token_hex(4).upper() + "-" + secrets.token_hex(4).upper()
    rec = {
        "license_key": key,
        "plan": body.plan.strip() or "monthly",
        "status": "active",
        "expires_at": (_now() + timedelta(days=body.days)).isoformat(),
        "max_devices": body.max_devices,
        "note": body.note.strip(),
        "reason": "",
    }
    _sb_request("POST", "license_keys", body=rec, prefer="return=minimal")
    _audit("key.create", {"license_key": key, "plan": rec["plan"], "days": body.days, "max_devices": body.max_devices, "note": rec["note"]})
    return _sb_get_key(key)


def _sb_revoke(license_key: str, reason: str):
    existing = _sb_request("GET", "license_keys", query={"select": "license_key", "license_key": f"eq.{license_key}", "limit": 1}) or []
    if not existing:
        return None
    _sb_request("PATCH", "license_keys", query={"license_key": f"eq.{license_key}"}, body={"status": "revoked", "revoked_at": _now_iso(), "reason": reason}, prefer="return=minimal")
    _audit("key.revoke", {"license_key": license_key, "reason": reason})
    return _sb_get_key(license_key)


def _sb_activate(license_key: str, device_id: str, app_version: str | None = None):
    rows = _sb_request("GET", "license_keys", query={"select": "*", "license_key": f"eq.{license_key}", "limit": 1}) or []
    if not rows:
        return {"ok": False, "status": "invalid", "message": "Invalid license key."}
    rec = dict(rows[0])
    rec = _normalize_status(rec)
    if rec.get("status") == "expired":
        _sb_request("PATCH", "license_keys", query={"license_key": f"eq.{license_key}"}, body={"status": "expired"}, prefer="return=minimal")
    if rec.get("status") != "active":
        return {"ok": False, "status": rec.get("status"), "message": f"License is {rec.get('status')}.", "expires_at": rec.get("expires_at")}
    if not device_id:
        return {"ok": False, "status": "invalid_device", "message": "Missing device_id."}
    devs = _sb_request("GET", "license_devices", query={"select": "device_id", "license_key": f"eq.{license_key}"}) or []
    device_ids = [d["device_id"] for d in devs]
    if device_id not in device_ids:
        if len(device_ids) >= int(rec.get("max_devices", 1)):
            return {"ok": False, "status": "device_limit", "message": "Device limit reached.", "expires_at": rec.get("expires_at"), "max_devices": rec.get("max_devices", 1)}
        _sb_request("POST", "license_devices", body={"license_key": license_key, "device_id": device_id, "app_version": app_version}, prefer="return=minimal")
        if not rec.get("activated_at"):
            _sb_request("PATCH", "license_keys", query={"license_key": f"eq.{license_key}"}, body={"activated_at": _now_iso(), "last_seen_at": _now_iso()}, prefer="return=minimal")
        else:
            _sb_request("PATCH", "license_keys", query={"license_key": f"eq.{license_key}"}, body={"last_seen_at": _now_iso()}, prefer="return=minimal")
    else:
        _sb_request("PATCH", "license_devices", query={"license_key": f"eq.{license_key}", "device_id": f"eq.{device_id}"}, body={"last_seen_at": _now_iso(), "app_version": app_version}, prefer="return=minimal")
        _sb_request("PATCH", "license_keys", query={"license_key": f"eq.{license_key}"}, body={"last_seen_at": _now_iso()}, prefer="return=minimal")
    _audit("license.activate", {"license_key": license_key, "device_id": device_id, "app_version": app_version, "status": "active"})
    fresh = _sb_get_key(license_key) or {}
    return {"ok": True, "status": "active", "plan": fresh.get("plan"), "expires_at": fresh.get("expires_at"), "device_id": device_id, "max_devices": fresh.get("max_devices", 1), "server_time": _now_iso(), "message": "License active."}


def list_keys_backend():
    if _use_supabase():
        try:
            return _sb_list_keys()
        except Exception:
            return _json_list_keys()
    return _json_list_keys()


def get_key_backend(license_key: str):
    if _use_supabase():
        try:
            return _sb_get_key(license_key)
        except Exception:
            return _json_get_key(license_key)
    return _json_get_key(license_key)


def create_key_backend(body: CreateKeyReq):
    if _use_supabase():
        try:
            return _sb_create_key(body)
        except Exception:
            return _json_create_key(body)
    return _json_create_key(body)


def revoke_key_backend(license_key: str, reason: str):
    if _use_supabase():
        try:
            return _sb_revoke(license_key, reason)
        except Exception:
            return _json_revoke(license_key, reason)
    return _json_revoke(license_key, reason)


def activate_backend(license_key: str, device_id: str, app_version: str | None = None):
    if _use_supabase():
        try:
            return _sb_activate(license_key, device_id, app_version)
        except Exception:
            return _json_activate(license_key, device_id, app_version)
    return _json_activate(license_key, device_id, app_version)


@app.get("/health")
def health():
    return {"ok": True, "service": "license-server", "time": _now_iso(), "db_mode": DB_MODE, "default_admin_token": ADMIN_TOKEN == "change-me-admin-token"}


@app.post("/api/v1/admin/keys")
def create_key(body: CreateKeyReq, x_admin_token: str | None = Header(default=None), authorization: str | None = Header(default=None), token: str | None = None):
    _require_admin(x_admin_token, authorization, token)
    return {"ok": True, "key": create_key_backend(body)}


@app.post("/api/v1/admin/keys/{token_path}")
def create_key_with_token(token_path: str, body: CreateKeyReq):
    _require_admin(token_path, None, None)
    return {"ok": True, "key": create_key_backend(body)}


@app.get("/api/v1/admin/keys")
def list_keys(x_admin_token: str | None = Header(default=None), authorization: str | None = Header(default=None), token: str | None = None):
    _require_admin(x_admin_token, authorization, token)
    return {"ok": True, "items": list_keys_backend()}


@app.get("/api/v1/admin/keys.csv")
def export_keys_csv(x_admin_token: str | None = Header(default=None), authorization: str | None = Header(default=None), token: str | None = None):
    _require_admin(x_admin_token, authorization, token)
    items = list_keys_backend()
    import csv, io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["license_key","plan","status","expires_at","max_devices","devices_count","note","created_at","activated_at","last_seen_at"])
    for k in items:
        w.writerow([k.get("license_key"),k.get("plan"),k.get("status"),k.get("expires_at"),k.get("max_devices"),len(k.get("devices") or []),k.get("note"),k.get("created_at"),k.get("activated_at"),k.get("last_seen_at")])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition":"attachment; filename=license-keys.csv"})


@app.get("/api/v1/admin/keys/{license_key}")
def get_key(license_key: str, x_admin_token: str | None = Header(default=None), authorization: str | None = Header(default=None), token: str | None = None):
    _require_admin(x_admin_token, authorization, token)
    rec = get_key_backend(license_key)
    if not rec:
        raise HTTPException(status_code=404, detail="not_found")
    return {"ok": True, "key": rec}


@app.post("/api/v1/admin/keys/{license_key}/revoke")
def revoke_key(license_key: str, body: RevokeReq, x_admin_token: str | None = Header(default=None), authorization: str | None = Header(default=None), token: str | None = None):
    _require_admin(x_admin_token, authorization, token)
    rec = revoke_key_backend(license_key, body.reason.strip())
    if not rec:
        raise HTTPException(status_code=404, detail="not_found")
    return {"ok": True, "key": rec}


@app.post("/api/v1/licenses/activate")
def activate(body: ActivateReq):
    return activate_backend(body.license_key.strip(), body.device_id.strip(), body.app_version)


@app.get("/api/v1/licenses/verify")
def verify(license_key: str, device_id: str, app_version: str | None = None):
    return activate_backend(license_key.strip(), device_id.strip(), app_version)


@app.get("/", response_class=HTMLResponse)
def admin_page():
    return """<!doctype html>
<html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>License Server Admin</title>
<style>body{font-family:system-ui,Arial,sans-serif;background:#0f172a;color:#e5e7eb;margin:0;padding:20px} .card{background:#111827;border:1px solid #22314a;border-radius:14px;padding:16px;margin:12px 0;max-width:1100px} input,button{padding:10px;border-radius:10px;border:1px solid #334155;background:#0b1220;color:#e5e7eb} button{background:#f59e0b;color:#1a1205;border:none;font-weight:700;cursor:pointer} table{width:100%;border-collapse:collapse} th,td{padding:8px;border-bottom:1px solid #22314a;text-align:left;font-size:13px} .row{display:flex;gap:8px;flex-wrap:wrap;align-items:end} label{display:block;font-size:12px;color:#94a3b8;margin-bottom:4px} .muted{color:#94a3b8}</style></head>
<body>
  <h1>Piso WiFi License Server</h1>
  <p class='muted'>Simple admin page. Use your admin token. Supports JSON file mode or Supabase mode via env vars.</p>
  <div class='card'>
    <div class='row'>
      <div style='flex:1;min-width:260px'><label>Admin Token</label><input id='token' type='password' style='width:100%'></div>
      <button onclick='loadKeys()'>Load Keys</button>
    </div>
  </div>
  <div class='card'>
    <h3>Create License Key</h3>
    <div class='row'>
      <div><label>Plan</label><input id='plan' value='monthly'></div>
      <div><label>Days</label><input id='days' type='number' value='30'></div>
      <div><label>Max Devices</label><input id='maxDevices' type='number' value='1'></div>
      <div style='flex:1;min-width:220px'><label>Note</label><input id='note' placeholder='builder/reseller note' style='width:100%'></div>
      <button onclick='createKey()'>Create Key</button>
    </div>
    <pre id='createOut' class='muted'></pre>
  </div>
  <div class='card'>
    <div class='row' style='justify-content:space-between'><h3 style='margin:0'>Keys</h3><button onclick='exportCsv()'>Export CSV</button></div>
    <table><thead><tr><th>Key</th><th>Plan</th><th>Status</th><th>Expires</th><th>Devices</th><th>Note</th><th>Action</th></tr></thead><tbody id='rows'></tbody></table>
  </div>
<script>
async function api(url, opts={}){
  const token = document.getElementById('token').value.trim();
  const r = await fetch(url, { ...opts, headers: { 'Content-Type':'application/json', 'X-Admin-Token': token, ...(opts.headers||{}) } });
  return r.json();
}
async function loadKeys(){
  const d = await api('/api/v1/admin/keys');
  const rows = document.getElementById('rows'); rows.innerHTML='';
  if(!d.ok){ rows.innerHTML = `<tr><td colspan='7'>${d.detail||d.message||'Unauthorized / error'}</td></tr>`; return; }
  for(const k of d.items||[]){
    rows.innerHTML += `<tr><td><code>${k.license_key}</code></td><td>${k.plan||''}</td><td>${k.status||''}</td><td>${k.expires_at||''}</td><td>${(k.devices||[]).length}/${k.max_devices||1}</td><td>${k.note||''}</td><td>${k.status==='active'?`<button onclick="revokeKey('${k.license_key}')">Revoke</button>`:''}</td></tr>`;
  }
}
async function createKey(){
  const body = { plan: document.getElementById('plan').value, days: Number(document.getElementById('days').value||30), max_devices: Number(document.getElementById('maxDevices').value||1), note: document.getElementById('note').value };
  const d = await api('/api/v1/admin/keys', {method:'POST', body: JSON.stringify(body)});
  document.getElementById('createOut').textContent = JSON.stringify(d, null, 2);
  loadKeys();
}
async function revokeKey(key){ if(!confirm('Revoke '+key+'?')) return; await api(`/api/v1/admin/keys/${key}/revoke`, {method:'POST', body: JSON.stringify({reason:'revoked by admin'})}); loadKeys(); }
async function exportCsv(){ const token = document.getElementById('token').value.trim(); if(!token){ alert('Enter admin token first'); return; } window.open('/api/v1/admin/keys.csv?token='+encodeURIComponent(token),'_blank'); }
</script>
</body></html>"""
