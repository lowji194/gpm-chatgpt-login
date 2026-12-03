#!/usr/bin/env python3
"""FlareSolverr-compatible /v1 HTTP adapter backed by persistent headless GPMLogin profiles + ChatGPT auto-login."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html as html_lib
import http.cookiejar
import json
import secrets
import logging
import os
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from playwright.sync_api import sync_playwright

def gpm_close_profile(profile_id: str) -> int | None:
    """Close profile via GPMLogin /profiles/stop/{id}; returns remaining_processes if known."""
    try:
        req = urllib.request.Request(f"{GPM_API_BASE}/profiles/stop/{profile_id}", method="GET")
        with urllib.request.urlopen(req, timeout=15) as resp:
            res = json.loads(resp.read().decode("utf-8", errors="replace"))
        data = res.get("data")
        if isinstance(data, dict) and "remaining_processes" in data:
            return int(data["remaining_processes"])
    except Exception:
        pass
    return None


def send_cdp_browser_close(local_port: int) -> None:
    """Send Browser.close over raw WebSocket (stdlib only, no external dependencies)."""
    try:
        req_ver = urllib.request.Request(f"http://127.0.0.1:{local_port}/json/version", method="GET")
        with urllib.request.urlopen(req_ver, timeout=3) as resp:
            ver = json.loads(resp.read().decode("utf-8", errors="replace"))
        ws_url = str(ver.get("webSocketDebuggerUrl") or "")
        if not ws_url:
            return
        parsed = urllib.parse.urlsplit(ws_url)
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{local_port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", local_port), timeout=4) as sock:
            sock.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    return
                buf += chunk
            payload = json.dumps({"id": 1, "method": "Browser.close"}).encode("utf-8")
            mask = os.urandom(4)
            length = len(payload)
            if length < 126:
                header = struct.pack("!BB", 0x81, 0x80 | length)
            else:
                header = struct.pack("!BBH", 0x81, 0x80 | 126, length)
            masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            sock.sendall(header + mask + masked)
            sock.settimeout(2.0)
            try:
                sock.recv(1024)
            except Exception:
                pass
    except Exception:
        pass

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("flaresolverr-gpm")

LISTEN_HOST = os.environ.get("FLARESOLVERR_GPM_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("FLARESOLVERR_GPM_PORT", "8191"))
GPM_API_BASE = os.environ.get("GPM_API_BASE", "http://127.0.0.1:9497/api/v1").rstrip("/")
GPM_GROUP_NAME = os.environ.get("GPM_CHATGPT2API_GROUP", "chatgpt2api")
GPM_GROUP_ID_FALLBACK = os.environ.get("GPM_CHATGPT2API_GROUP_ID", "")
GPM_SSH_HOST = os.environ.get("GPM_SSH_HOST", "").strip()
GPM_SSH_USER = os.environ.get("GPM_SSH_USER", "").strip()
GPM_SSH_KEY = os.environ.get("GPM_SSH_KEY", "").strip()
ACCOUNTS_DB_PATH = os.environ.get("CHATGPT2API_ACCOUNTS_DB", "./data/accounts.db")
CODEX_CREDENTIALS_PATH = os.environ.get("CHATGPT2API_CREDENTIALS_JSON", "./data/codex_credentials.json")
CHATGPT2API_BASE_URL = os.environ.get("CHATGPT2API_INTERNAL_URL", "http://127.0.0.1:3100").rstrip("/")
CHATGPT2API_ENV_PATH = os.environ.get("CHATGPT2API_ENV_PATH", ".env")
ACCOUNT_INTERVAL_SEC = float(os.environ.get("GPM_ACCOUNT_INTERVAL_SEC", "30"))
ALWAYS_HEADLESS = os.environ.get("GPM_ALWAYS_HEADLESS", "0").strip().lower() not in ("0", "false", "no")
AUTO_SYNC_ENABLED = os.environ.get("GPM_AUTO_SYNC_ENABLED", "1").strip().lower() not in ("0", "false", "no")
PROFILE_SYNC_INTERVAL_SEC = float(os.environ.get("GPM_PROFILE_SYNC_INTERVAL_SEC", str(6 * 3600)))
FAILED_RETRY_INTERVAL_SEC = float(os.environ.get("GPM_FAILED_RETRY_INTERVAL_SEC", str(30 * 60)))
HOTMAIL_API_ENDPOINT = os.environ.get("HOTMAIL_API_URL", "").strip()

_GROUP_ID_CACHE: str | None = None
_SERIAL_LOCK = threading.Lock()
_LAST_ACCOUNT_RUN_AT = 0.0


def profile_name_from_email(email: str) -> str:
    local = str(email or "").strip().split("@", 1)[0]
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", local).strip("._")
    return f"GPT_{safe or 'account'}"


def _normalize_proxy(proxy_url: str) -> str:
    raw = str(proxy_url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    p = urllib.parse.urlsplit(raw)
    scheme = (p.scheme or "http").lower()
    if scheme == "socks5h":
        scheme = "socks5"
    host = p.hostname or ""
    port = p.port
    if not host or not port:
        return raw
    auth = ""
    if p.username is not None:
        u = urllib.parse.unquote(p.username)
        pw = urllib.parse.unquote(p.password or "")
        auth = f"{u}:{pw}@"
    return f"{scheme}://{auth}{host}:{port}"


def to_gpm_raw_proxy(proxy_url: str) -> str:
    raw = str(proxy_url or "").strip()
    if not raw:
        return ""
    if "://" not in raw and raw.count(":") in (1, 3):
        return raw
    p = urllib.parse.urlsplit(raw if "://" in raw else "http://" + raw)
    host = p.hostname or ""
    port = p.port
    if not host or not port:
        return raw
    scheme = (p.scheme or "http").lower()
    user = urllib.parse.unquote(p.username) if p.username else ""
    pw = urllib.parse.unquote(p.password) if p.password else ""
    if scheme.startswith("socks5"):
        return f"socks5://{host}:{port}:{user}:{pw}" if user else f"socks5://{host}:{port}"
    return f"{host}:{port}:{user}:{pw}" if user else f"{host}:{port}"


def generate_totp(secret: str, period: int = 30, digits: int = 6) -> str:
    cleaned = re.sub(r"\s+", "", str(secret or "").upper())
    if not cleaned:
        return ""
    pad_len = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad_len), casefold=True)
    counter = int(time.time() // period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def _load_codex_credentials(email_clean: str) -> tuple[str, str]:
    if not email_clean or not os.path.exists(CODEX_CREDENTIALS_PATH):
        return "", ""
    try:
        with open(CODEX_CREDENTIALS_PATH, "r", encoding="utf-8") as fh:
            creds_map = json.load(fh)
        item = creds_map.get(email_clean) if isinstance(creds_map, dict) else None
        if isinstance(item, dict):
            pw = str(item.get("password") or "").strip()
            mfa = str(item.get("two_factor_secret") or item.get("mfa_secret") or "").strip()
            return pw, mfa
    except Exception:
        pass
    return "", ""


def _enrich_credentials(email_str: str, d: dict[str, Any]) -> dict[str, str]:
    pw = str(d.get("password") or "").strip()
    mfa = str(d.get("two_factor_secret") or d.get("mfa_secret") or "").strip()
    if (not pw or not mfa) and email_str:
        c_pw, c_mfa = _load_codex_credentials(email_str.lower())
        pw = pw or c_pw
        mfa = mfa or c_mfa
    return {
        "email": email_str,
        "password": pw,
        "two_factor_secret": mfa,
        "proxy": str(d.get("proxy") or "").strip(),
    }


def lookup_account_in_db(account_email: str = "", proxy_url: str = "") -> dict[str, str]:
    if not os.path.exists(ACCOUNTS_DB_PATH):
        return {}
    norm_target_proxy = _normalize_proxy(proxy_url)
    email_clean = str(account_email or "").strip().lower()
    try:
        con = sqlite3.connect(f"file:{ACCOUNTS_DB_PATH}?mode=ro", uri=True, timeout=5)
        try:
            cur = con.cursor()
            if email_clean:
                row = cur.execute(
                    "SELECT email, data FROM accounts WHERE LOWER(email) = ? LIMIT 1",
                    (email_clean,),
                ).fetchone()
                if row:
                    d = json.loads(row[1]) if row[1] else {}
                    return _enrich_credentials(str(row[0] or "").strip(), d)
            if norm_target_proxy:
                for row in cur.execute("SELECT email, data FROM accounts"):
                    d = json.loads(row[1]) if row[1] else {}
                    p = _normalize_proxy(str(d.get("proxy") or ""))
                    if p and p == norm_target_proxy:
                        return _enrich_credentials(str(row[0] or "").strip(), d)
        finally:
            con.close()
    except Exception as exc:
        log.warning("lookup_account_in_db error: %s", exc)
    return {}


def _load_chatgpt2api_auth_key() -> str:
    env_val = str(os.environ.get("CHATGPT2API_AUTH_KEY") or "").strip()
    if env_val:
        return env_val
    if os.path.exists(CHATGPT2API_ENV_PATH):
        try:
            with open(CHATGPT2API_ENV_PATH, "r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped.startswith("CHATGPT2API_AUTH_KEY="):
                        return stripped.split("=", 1)[1].strip().strip('"').strip("'")
        except Exception:
            pass
    return ""


def _clean_browser_cookies_for_db(raw_cookies: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw_cookies, list):
        return out
    now = int(time.time())
    for item in raw_cookies:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        value = str(item.get("value") or "")
        domain = str(item.get("domain") or "").strip().lower()
        clean_dom = domain.lstrip(".")
        if not name or (clean_dom != "chatgpt.com" and not clean_dom.endswith(".chatgpt.com")):
            continue
        try:
            expires = int(float(item.get("expires") or 0))
        except (TypeError, ValueError):
            expires = 0
        if expires and expires <= now:
            continue
        out.append({
            "name": name,
            "value": value,
            "domain": domain,
            "path": str(item.get("path") or "/").strip() or "/",
            "secure": bool(item.get("secure", True)),
            "expires": expires or None,
        })
    return out


def save_gpm_profile_to_db(
    email: str,
    profile_id: str,
    profile_name: str,
    user_agent: str,
    sec_ch_ua: str = "",
    platform: str = "",
    logged_in: bool = False,
    cookies: list[dict[str, Any]] | None = None,
    access_token: str = "",
    last_error: str = "",
    new_password: str = "",
    error_code: str = "",
    account_locked: bool = False,
    recovery_method: str = "",
    detail_message: str = "",
) -> None:
    if not email:
        return

    fp_updates: dict[str, str] = {}
    if user_agent:
        fp_updates["user-agent"] = user_agent.replace("HeadlessChrome/", "Chrome/")
    if sec_ch_ua:
        fp_updates["sec-ch-ua"] = sec_ch_ua.replace("HeadlessChrome", "Google Chrome")
    if platform:
        fp_updates["sec-ch-ua-platform"] = platform

    cleaned_cookies = _clean_browser_cookies_for_db(cookies) if logged_in else []

    auth_key = _load_chatgpt2api_auth_key()
    if auth_key:
        try:
            payload = {
                "email": email.strip(),
                "gpm_profile_id": profile_id,
                "gpm_profile_name": profile_name,
                "fp": fp_updates,
                "browser_cookies": cleaned_cookies,
                "logged_in": bool(logged_in),
                "access_token": str(access_token or "").strip() if logged_in else "",
                "last_error": str(last_error or ""),
                "new_password": str(new_password or "").strip() if logged_in else "",
                "error_code": str(error_code or ""),
                "account_locked": bool(account_locked),
                "recovery_method": str(recovery_method or ""),
                "detail_message": str(detail_message or ""),
            }
            req = urllib.request.Request(
                f"{CHATGPT2API_BASE_URL}/api/accounts/gpm-sync",
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {auth_key}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return
        except Exception as exc:
            log.warning("chatgpt2api /api/accounts/gpm-sync failed for %s (%s) -> fallback to SQLite", email, exc)

    if not os.path.exists(ACCOUNTS_DB_PATH):
        return
    try:
        con = sqlite3.connect(ACCOUNTS_DB_PATH, timeout=10)
        try:
            cur = con.cursor()
            row = cur.execute(
                "SELECT id, data FROM accounts WHERE LOWER(email) = LOWER(?) LIMIT 1",
                (email.strip(),),
            ).fetchone()
            if not row:
                return
            row_id, raw_data = row
            d = json.loads(raw_data) if raw_data else {}
            fp = dict(d.get("fp")) if isinstance(d.get("fp"), dict) else {}
            fp.update(fp_updates)
            d["fp"] = fp
            d["gpm_profile_id"] = profile_id
            d["gpm_profile_name"] = profile_name
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            d["gpm_last_attempt_at"] = stamp
            if logged_in:
                d["gpm_synced_at"] = stamp
                d["gpm_last_error"] = None
                if str(new_password or "").strip():
                    d["password"] = str(new_password).strip()
                if cleaned_cookies:
                    d["browser_cookies"] = cleaned_cookies
            else:
                d["gpm_last_error"] = str(detail_message or error_code or last_error or "not_logged_in")
                if account_locked or error_code == "account_locked":
                    d["status"] = "禁用"
                    d["quota"] = 0
            cur.execute(
                "UPDATE accounts SET data = ? WHERE id = ?",
                (json.dumps(d, ensure_ascii=False), row_id),
            )
            con.commit()
        finally:
            con.close()
    except Exception as exc:
        log.warning("save_gpm_profile_to_db error for %s: %s", email, exc)


def prepare_live_account_proxy(email: str) -> tuple[str, bool]:
    """Ask chatgpt2api to check & rotate dead Robin proxy before launching GPMLogin."""
    clean_email = str(email or "").strip()
    if not clean_email:
        return "", False
    auth_key = _load_chatgpt2api_auth_key()
    if not auth_key:
        return "", False
    try:
        req = urllib.request.Request(
            f"{CHATGPT2API_BASE_URL}/api/accounts/gpm-prepare-proxy",
            data=json.dumps({"email": clean_email}, ensure_ascii=False).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {auth_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=70) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict):
            proxy_val = str(data.get("proxy") or "").strip()
            changed = bool(data.get("changed"))
            if changed and proxy_val:
                host_only = urllib.parse.urlsplit(proxy_val).hostname or "updated"
                log.info("Rotated dead Robin proxy before GPM launch for %s -> %s", clean_email, host_only)
            return proxy_val, changed
    except Exception as exc:
        log.warning("prepare_live_account_proxy warning for %s: %s", clean_email, exc)
    return "", False


def gpm_request(path: str, method: str = "GET", body: dict[str, Any] | None = None, timeout: int = 20) -> Any:
    url = f"{GPM_API_BASE}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_group_id() -> str:
    global _GROUP_ID_CACHE
    if _GROUP_ID_CACHE:
        return _GROUP_ID_CACHE
    try:
        res = gpm_request("/groups", "GET", timeout=15)
        raw_data = res.get("data")
        items = raw_data.get("data") if isinstance(raw_data, dict) else raw_data
        for item in items or []:
            if isinstance(item, dict) and str(item.get("name") or "").strip().lower() == GPM_GROUP_NAME.lower():
                _GROUP_ID_CACHE = str(item["id"])
                return _GROUP_ID_CACHE
        create_res = gpm_request("/groups/create", "POST", {"name": GPM_GROUP_NAME}, timeout=15)
        gid = str(((create_res.get("data") or {}).get("id")) or "").strip()
        if gid:
            _GROUP_ID_CACHE = gid
            return _GROUP_ID_CACHE
    except Exception as exc:
        log.warning("Group lookup failed, using fallback %s: %s", GPM_GROUP_ID_FALLBACK, exc)
    return GPM_GROUP_ID_FALLBACK


def find_existing_profile_id(profile_name: str, group_id: str) -> tuple[str | None, str]:
    try:
        q = urllib.parse.quote(profile_name)
        res = gpm_request(f"/profiles?search={q}&per_page=100", "GET", timeout=15)
        items = ((res.get("data") or {}).get("data")) or []
        for item in items:
            if str(item.get("name") or "").strip() == profile_name:
                return str(item.get("id") or ""), str(item.get("raw_proxy") or "")
    except Exception as exc:
        log.warning("Search profile %s failed: %s", profile_name, exc)

    for page in range(1, 15):
        try:
            res = gpm_request(f"/profiles?group_id={urllib.parse.quote(group_id)}&page={page}&per_page=100", "GET", timeout=15)
            dn = res.get("data") or {}
            items = dn.get("data") or []
            for item in items:
                if str(item.get("name") or "").strip() == profile_name:
                    return str(item.get("id") or ""), str(item.get("raw_proxy") or "")
            if page >= int(dn.get("last_page") or 1):
                break
        except Exception:
            break
    return None, ""


def get_or_create_persistent_profile(profile_name: str, group_id: str, raw_proxy: str) -> str:
    pid, current_proxy = find_existing_profile_id(profile_name, group_id)
    if pid:
        if raw_proxy and current_proxy.strip() != raw_proxy.strip():
            try:
                gpm_request(f"/profiles/update/{pid}", "POST", {"raw_proxy": raw_proxy}, timeout=15)
                log.info("Updated proxy on persistent profile %s (%s)", profile_name, pid)
            except Exception as exc:
                log.warning("Could not update proxy on %s: %s", profile_name, exc)
        return pid

    create_res = gpm_request(
        "/profiles/create",
        "POST",
        {
            "name": profile_name,
            "group_id": group_id,
            "raw_proxy": raw_proxy or "",
        },
        timeout=20,
    )
    new_pid = str(((create_res.get("data") or {}).get("id")) or "").strip()
    if not new_pid:
        raise RuntimeError(f"GPMLogin failed to create persistent profile {profile_name}: {create_res}")
    log.info("Created persistent profile %s (%s)", profile_name, new_pid)
    return new_pid


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_cdp_ready(local_port: int, timeout_sec: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    url = f"http://127.0.0.1:{local_port}/json/version"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def open_ssh_tunnel(remote_port: int) -> tuple[int, subprocess.Popen[bytes] | None]:
    if not GPM_SSH_HOST:
        if not wait_cdp_ready(remote_port, timeout_sec=18.0):
            raise RuntimeError(f"Local CDP port 127.0.0.1:{remote_port} did not become ready")
        return remote_port, None
    local_port = pick_free_port()
    cmd = [
        "ssh",
        *(["-i", GPM_SSH_KEY] if GPM_SSH_KEY else []),
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "ExitOnForwardFailure=yes",
        "-N",
        "-L", f"127.0.0.1:{local_port}:127.0.0.1:{remote_port}",
        f"{GPM_SSH_USER}@{GPM_SSH_HOST}" if GPM_SSH_USER else GPM_SSH_HOST,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not wait_cdp_ready(local_port, timeout_sec=18.0):
        proc.terminate()
        raise RuntimeError(f"SSH tunnel to 127.0.0.1:{remote_port} did not become ready")
    return local_port, proc


def delete_profile_with_retry(profile_id: str, attempts: int = 4) -> None:
    for idx in range(attempts):
        try:
            res = gpm_request(f"/profiles/delete/{profile_id}", "GET", timeout=15)
            if res.get("success"):
                log.info("Deleted ephemeral profile %s", profile_id)
                return
        except Exception as exc:
            log.warning("Delete attempt %d failed for %s: %s", idx + 1, profile_id, exc)
        time.sleep(1.0)


def cleanup_orphan_profiles() -> None:
    """Only remove legacy temporary cf-* profiles; never delete persistent GPT_* profiles."""
    try:
        group_id = get_group_id()
        res = gpm_request(f"/profiles?group_id={urllib.parse.quote(group_id)}&per_page=100", "GET", timeout=15)
        items = ((res.get("data") or {}).get("data")) or []
        for item in items:
            name = str(item.get("name") or "")
            pid = str(item.get("id") or "")
            if pid and name.startswith("cf-") and str(item.get("group_id") or "") == group_id:
                log.info("Cleaning up orphan ephemeral profile %s (%s)", pid, name)
                try:
                    gpm_request(f"/profiles/close/{pid}", "GET", timeout=10)
                except Exception:
                    pass
                delete_profile_with_retry(pid, attempts=2)
    except Exception as exc:
        log.warning("Orphan cleanup skipped: %s", exc)


def wait_document_complete(page: Any, timeout_sec: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            state = page.evaluate("() => document.readyState")
            if state == "complete":
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def is_cloudflare_challenge(page: Any) -> bool:
    try:
        title = (page.title() or "").strip().casefold()
        if any(k in title for k in ("just a moment", "attention required", "checking your browser", "chờ một chút")):
            return True
        has_marker = page.evaluate(
            """() => {
                const body = (document.body && document.body.innerText || "").toLowerCase();
                if (document.querySelector('#challenge-running, #challenge-stage, iframe[src*="challenges.cloudflare.com"]')) return true;
                if (body.includes("checking if the site connection is secure") || body.includes("verifying you are human")) return true;
                return false;
            }"""
        )
        return bool(has_marker)
    except Exception as exc:
        log.debug("is_cloudflare_challenge check exception: %s", exc)
        return True


def wait_cloudflare_settle(page: Any, max_wait_sec: float = 12.0) -> None:
    """Wait passively for navigation/challenge state to settle without clicking widgets."""
    deadline = time.monotonic() + max_wait_sec
    while time.monotonic() < deadline:
        try:
            if not is_cloudflare_challenge(page) and wait_document_complete(page, timeout_sec=1.5):
                return
        except Exception:
            pass
        time.sleep(1.0)



# ─── Hotmail OTP Reader & Password Recovery Helpers ──────────────────────────
_HOTMAIL_DOMAINS = ("@hotmail.", "@outlook.", "@live.", "@msn.")


def is_hotmail_address(email: str) -> bool:
    clean = str(email or "").strip().lower()
    return any(dom in clean for dom in _HOTMAIL_DOMAINS)


def generate_strong_password() -> str:
    """Generate a 16-char strong password matching gptreg-auto policy."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnpqrstuvwxyz"
    numbers = "23456789"
    special = "!@#$%^&*"
    rng = secrets.SystemRandom()
    chars = [
        rng.choice(upper),
        rng.choice(upper),
        rng.choice(lower),
        rng.choice(lower),
        rng.choice(numbers),
        rng.choice(numbers),
        rng.choice(special),
        rng.choice(special),
    ]
    all_chars = upper + lower + numbers + special
    chars.extend(rng.choice(all_chars) for _ in range(8))
    rng.shuffle(chars)
    return "".join(chars)


def fetch_hotmail_messages(
    email: str,
    password: str,
    refresh_token: str = "",
    client_id: str = "",
) -> tuple[list[dict[str, str]], str]:
    """Read Hotmail Inbox/Junk/Deleted via configured HOTMAIL_API_URL endpoint."""
    clean_email = str(email or "").strip()
    clean_pw = str(password or "")
    if not clean_email or (not clean_pw and not (refresh_token and client_id)):
        return [], "Thiếu thông tin hộp thư Hotmail."
    if any(ch in val for val in (clean_email, clean_pw, refresh_token, client_id) for ch in "|\r\n"):
        return [], "Thông tin hộp thư chứa ký tự không hợp lệ."

    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(cj),
    )
    try:
        with opener.open(urllib.request.Request(HOTMAIL_API_ENDPOINT, method="GET"), timeout=30) as resp:
            init_data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return [], f"Không khởi tạo được kết nối máy chủ thư: {exc}"

    csrf = str((init_data or {}).get("csrf") or "").strip()
    if not csrf:
        return [], "Máy chủ thư không cấp mã phiên hợp lệ."

    line = (
        f"{clean_email}|{clean_pw}|{refresh_token}|{client_id}"
        if (refresh_token and client_id)
        else f"{clean_email}|{clean_pw}"
    )
    form_bytes = urllib.parse.urlencode({"csrf": csrf, "accounts": line}).encode("utf-8")
    post_req = urllib.request.Request(
        HOTMAIL_API_ENDPOINT,
        data=form_bytes,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with opener.open(post_req, timeout=65) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="ignore")[:240]
        return [], f"Máy chủ thư từ chối yêu cầu (HTTP {exc.code}): {body}"
    except Exception as exc:
        return [], f"Lỗi kết nối máy chủ thư: {exc}"

    results = data.get("results") if isinstance(data, dict) else None
    first = results[0] if isinstance(results, list) and results else {}
    err = str((first or {}).get("error") or (data or {}).get("error") or "").strip()
    if err:
        return [], err
    raw_msgs = (first or {}).get("messages")
    if not isinstance(raw_msgs, list):
        return [], "Máy chủ thư trả về dữ liệu không hợp lệ."

    normalized: list[dict[str, str]] = []
    for msg in raw_msgs:
        if not isinstance(msg, dict):
            continue
        from_obj = ((msg.get("from") or {}).get("emailAddress") or {})
        from_addr = str(from_obj.get("address") or from_obj.get("Address") or "").strip()
        body_obj = msg.get("body") or {}
        content = str(body_obj.get("content") or msg.get("bodyPreview") or "")
        normalized.append(
            {
                "date": str(msg.get("receivedDateTime") or "").strip(),
                "from": from_addr,
                "subject": str(msg.get("subject") or "").strip(),
                "message": content,
                "folder": str(msg.get("folder") or "").strip(),
            }
        )
    normalized.sort(key=lambda m: m.get("date") or "", reverse=True)
    return normalized, ""


def _hotmail_msg_sig(msg: dict[str, str] | None) -> str:
    if not msg:
        return ""
    return f"{msg.get('date', '')}_{msg.get('subject', '')}_{msg.get('message', '')[:100]}"


def get_latest_hotmail_signature(email: str, password: str) -> tuple[str, str]:
    """Return (latest_sig, mailbox_error). Non-empty error indicates Hotmail auth/access problem."""
    msgs, err = fetch_hotmail_messages(email, password)
    if err:
        return "", err
    return (_hotmail_msg_sig(msgs[0]) if msgs else ""), ""


def classify_hotmail_error(err: str) -> tuple[str, str]:
    low = str(err or "").lower()
    if "sai tài khoản" in low or "mật khẩu không đúng" in low or "password is incorrect" in low:
        return "hotmail_auth_failed", "Đăng nhập hộp thư Hotmail thất bại do sai mật khẩu."
    if "xác minh 2 bước" in low or "two_factor" in low:
        return "hotmail_2fa_required", "Hộp thư Hotmail đang bật xác minh 2 bước nên không thể đọc OTP tự động."
    if "captcha" in low or "xác minh bổ sung" in low:
        return "hotmail_captcha", "Microsoft yêu cầu CAPTCHA hoặc xác minh bổ sung khi truy cập hộp thư."
    return "hotmail_auth_failed", f"Không truy cập được hộp thư Hotmail: {err}"


def _clean_mail_text(raw_html: str) -> str:
    text = re.sub(r"<style[^>]*>[\s\S]*?</style>", " ", str(raw_html or ""), flags=re.I)
    text = re.sub(r"<script[^>]*>[\s\S]*?</script>", " ", text, flags=re.I)
    text = re.sub(r"#(?:[0-9a-fA-F]{3,8})\b", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html_lib.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def extract_openai_otp_code(msg: dict[str, str]) -> str | None:
    from_lc = str(msg.get("from") or "").lower()
    sub_lc = str(msg.get("subject") or "").lower()
    clean = _clean_mail_text(msg.get("message") or "")
    is_openai = (
        "openai.com" in from_lc
        or "chatgpt" in sub_lc
        or "openai" in sub_lc
        or "mã đăng nhập" in sub_lc
        or "verification code" in sub_lc
        or "temporary" in sub_lc
    )
    if not is_openai:
        return None
    patterns = (
        r"(?:enter this (?:temporary )?(?:verification|login) code[^0-9]{0,40}|temporary (?:verification|login) code[^0-9]{0,40}|verification\s+code[^0-9]{0,40}|login\s+code[^0-9]{0,40}|nhập mã xác\s*(?:minh|nhận|thực)[^0-9]{0,50}|mã\s*(?:xác\s*(?:minh|nhận|thực)|đăng nhập)[^0-9]{0,40})[:\s]*([0-9]{6})\b",
        r"\b([0-9]{6})\s+is\s+your\s+(?:openai|chatgpt)",
        r"enter\s+this\s+code[:\s]+([0-9]{6})\b",
    )
    for pat in patterns:
        m = re.search(pat, clean, flags=re.I)
        if m and m.group(1):
            return m.group(1)
    for m in re.finditer(r"\b([0-9]{6})\b", clean):
        cand = m.group(1)
        if cand not in {"000000", "123456"}:
            return cand
    return None


def extract_openai_reset_link(msg: dict[str, str]) -> str | None:
    from_lc = str(msg.get("from") or "").lower()
    sub_lc = str(msg.get("subject") or "").lower()
    raw = str(msg.get("message") or "")
    combined = f"{from_lc} {sub_lc} {raw}"
    if not re.search(r"openai|chatgpt", combined, flags=re.I):
        return None
    if not re.search(r"password|reset|mật khẩu|đặt lại|khôi phục|change", combined, flags=re.I):
        return None
    m = re.search(
        r"https://(?:auth0?\.openai\.com|auth\.openai\.com|identity\.openai\.com)/[^\s\"'<>]+",
        raw,
        flags=re.I,
    )
    if not m:
        return None
    return html_lib.unescape(m.group(0)).strip()


def poll_hotmail_for_otp(
    email: str,
    password: str,
    initial_sig: str = "",
    timeout_sec: float = 65.0,
) -> tuple[str | None, str, str]:
    """Poll Hotmail for an incoming ChatGPT 6-digit OTP. Returns (otp, err_code, err_msg)."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        msgs, err = fetch_hotmail_messages(email, password)
        if err:
            code, clean_err = classify_hotmail_error(err)
            if code in {"hotmail_auth_failed", "hotmail_2fa_required", "hotmail_captcha"}:
                return None, code, clean_err
        else:
            for idx, msg in enumerate(msgs[:5]):
                sig = _hotmail_msg_sig(msg)
                if initial_sig and sig == initial_sig:
                    if idx == 0:
                        break
                    continue
                otp = extract_openai_otp_code(msg)
                if otp:
                    return otp, "", ""
                if initial_sig and sig == initial_sig:
                    break
        time.sleep(3.0)
    return None, "otp_timeout", "Hết thời gian chờ mã OTP OpenAI gửi về hộp thư Hotmail."


def poll_hotmail_for_reset_link_or_otp(
    email: str,
    password: str,
    initial_sig: str = "",
    timeout_sec: float = 65.0,
) -> tuple[str | None, str | None, str, str]:
    """Poll Hotmail for a password-reset link or reset OTP code."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        msgs, err = fetch_hotmail_messages(email, password)
        if err:
            code, clean_err = classify_hotmail_error(err)
            if code in {"hotmail_auth_failed", "hotmail_2fa_required", "hotmail_captcha"}:
                return None, None, code, clean_err
        else:
            for idx, msg in enumerate(msgs[:6]):
                sig = _hotmail_msg_sig(msg)
                if initial_sig and sig == initial_sig:
                    if idx == 0:
                        break
                    continue
                link = extract_openai_reset_link(msg)
                if link:
                    return link, None, "", ""
                otp = extract_openai_otp_code(msg)
                if otp:
                    return None, otp, "", ""
        time.sleep(3.0)
    return None, None, "otp_timeout", "Hết thời gian chờ thư đặt lại mật khẩu từ OpenAI."


def _is_account_locked_text(text: str) -> str:
    low = str(text or "").lower()
    markers = (
        "your account has been blocked",
        "your account has been suspended",
        "account is deactivated",
        "you do not have an account because it has been deleted or deactivated",
        "account has been disabled",
        "tài khoản của bạn đã bị khóa",
        "tài khoản đã bị vô hiệu hóa",
    )
    for m in markers:
        if m in low:
            return m
    return ""


def _detect_wrong_password_on_page(page: Any) -> str:
    """Return non-empty reason if OpenAI auth page indicates incorrect password."""
    try:
        diag = page.evaluate(
            """() => {
                const bodyText = (document.body ? document.body.innerText : "") || "";
                const alerts = Array.from(document.querySelectorAll("[role='alert'], [aria-invalid='true'], [data-error-code]"))
                    .map(el => ((el.getAttribute("data-error-code") || "") + " " + (el.innerText || "")).trim())
                    .filter(Boolean);
                return { bodyText, alerts, url: location.href || "" };
            }"""
        )
    except Exception:
        return ""
    if not isinstance(diag, dict):
        return ""
    combined = (" ".join(diag.get("alerts") or []) + " " + str(diag.get("bodyText") or "")).lower()
    wrong_markers = (
        "incorrect email address or password",
        "wrong email or password",
        "your email or password is incorrect",
        "invalid email or password",
        "incorrect password",
        "wrong-credentials",
        "wrong_password",
        "invalid_password",
        "sai địa chỉ email hoặc mật khẩu",
        "email hoặc mật khẩu không đúng",
        "mật khẩu không đúng",
        "mật khẩu không chính xác",
    )
    for marker in wrong_markers:
        if marker in combined:
            return marker
    return ""


def _verify_openai_password_changed(page: Any, timeout_sec: float = 12.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            st = page.evaluate(
                """() => {
                    const visible = el => Boolean(el && (el.getClientRects().length || el.offsetWidth || el.offsetHeight));
                    const bodyText = (document.body ? document.body.innerText : "") || "";
                    const err = Array.from(document.querySelectorAll("[role='alert'], [aria-invalid='true']"))
                        .filter(visible)
                        .some(el => /invalid|incorrect|failed|error|wrong|must contain|must be at least|không hợp lệ|thất bại|sai/i.test(el.innerText || ""))
                        || /password does not meet|password must contain|something went wrong|an error occurred/i.test(bodyText);
                    const hasNewPw = Array.from(document.querySelectorAll("input[name='new-password'], input[name='confirm-password'], input[autocomplete='new-password']"))
                        .some(visible);
                    const confirmed = /password (?:(?:has been|was) (?:successfully )?|successfully )?(?:updated|changed|reset|added|set)|successfully (?:updated|changed|reset|added|set) (?:your )?password|your password has been changed|mật khẩu.{0,30}(?:thành công|đã được cập nhật|đã được đổi)/i.test(bodyText);
                    return { err, hasNewPw, confirmed, url: location.href || "" };
                }"""
            )
            if isinstance(st, dict) and not st.get("err"):
                u_now = str(st.get("url") or "").lower()
                if st.get("confirmed") and not st.get("hasNewPw"):
                    return True
                if "chatgpt.com" in u_now and "/auth/" not in u_now and not st.get("hasNewPw") and "settings" not in u_now:
                    return True
        except Exception:
            pass
        time.sleep(0.6)
    return False



def check_chatgpt_session(page: Any, context: Any = None) -> dict[str, Any]:
    """Check /api/auth/session, session cookies, and UI markers without forcing login_with."""
    try:
        res = page.evaluate(
            """async () => {
                try {
                    const r = await fetch("https://chatgpt.com/api/auth/session", { credentials: "include" });
                    let data = {};
                    try { data = await r.json(); } catch {}
                    const token = (data && data.accessToken) ? String(data.accessToken) : "";
                    const email = (data && data.user && data.user.email) ? String(data.user.email) : "";
                    const hasLoginBtn = Boolean(document.querySelector("button[data-testid='login-button'], a[href*='login']"));
                    const hasComposer = Boolean(document.querySelector("#prompt-textarea, textarea[data-id='root'], [data-testid='profile-button']"));
                    return {
                        logged_in: Boolean(token),
                        accessToken: token,
                        email,
                        status: r.status,
                        has_login_btn: hasLoginBtn,
                        has_composer: hasComposer,
                    };
                } catch (e) {
                    return { logged_in: false, error: String(e) };
                }
            }"""
        )
        out = res if isinstance(res, dict) else {"logged_in": False}
    except Exception:
        out = {"logged_in": False}

    if context is not None and not out.get("logged_in"):
        try:
            cks = context.cookies(["https://chatgpt.com"])
            has_sess_cookie = any(
                "session-token" in str(c.get("name") or "").lower() and str(c.get("value") or "")
                for c in cks
            )
            out["has_session_cookie"] = has_sess_cookie
            if has_sess_cookie and out.get("has_composer") and not out.get("has_login_btn"):
                out["logged_in"] = True
        except Exception:
            pass
    return out


def verify_logged_in_before_relogin(page: Any, context: Any) -> dict[str, Any]:
    """Retry session check across a few seconds so live sessions are never logged out prematurely."""
    sess: dict[str, Any] = {"logged_in": False}
    for attempt in range(3):
        if is_cloudflare_challenge(page):
            time.sleep(2.0)
            continue
        sess = check_chatgpt_session(page, page.context)
        if sess.get("logged_in"):
            return sess
        # If session cookie exists or login button is not yet visible, wait and re-check /api/auth/session
        if attempt < 2 and (sess.get("has_session_cookie") or not sess.get("has_login_btn")):
            time.sleep(2.0)
        else:
            break
    return sess


def _handle_mfa_challenge_if_present(page: Any, email: str, two_factor_secret: str) -> dict[str, Any] | None:
    """If page is on MFA challenge, submit TOTP. Returns failure dict on error, else None."""
    cur_url = page.url or ""
    cur_text = ""
    try:
        cur_text = page.content()
    except Exception:
        pass
    locked_m = _is_account_locked_text(cur_text)
    if locked_m:
        return {
            "attempted": True,
            "logged_in": False,
            "dead": True,
            "error_code": "account_locked",
            "reason": "account_locked",
            "detail_message": "Hệ thống OpenAI báo tài khoản đã bị khóa hoặc vô hiệu hóa.",
        }
    if "mfa-challenge" not in cur_url.lower() and "authenticator app" not in cur_text.lower() and "two-factor" not in cur_text.lower():
        return None
    if not two_factor_secret:
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": "missing_2fa_secret",
            "reason": "missing_2fa_secret",
            "detail_message": "Tài khoản yêu cầu mã xác thực 2 bước (Authenticator) nhưng chưa có khóa 2FA.",
        }
    totp = generate_totp(two_factor_secret)
    if not totp:
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": "missing_2fa_secret",
            "reason": "invalid_2fa_secret",
            "detail_message": "Khóa bí mật 2FA không hợp lệ để sinh mã xác thực.",
        }
    log.info("MFA challenge detected for %s -> submitting TOTP", email)
    try:
        mfa_inp = page.wait_for_selector(
            "input[name='code'], input[placeholder*='code' i], input[inputmode='numeric']",
            timeout=15000,
        )
        if mfa_inp:
            mfa_inp.click(force=True)
            page.keyboard.press("Control+A")
            page.keyboard.press("Backspace")
            page.keyboard.type(totp, delay=80)
            time.sleep(0.6)
            submit_mfa = page.locator("button[type='submit'], button:has-text('Continue'), button:has-text('Tiếp tục')").first
            if submit_mfa.count() > 0:
                submit_mfa.click(force=True)
            else:
                page.keyboard.press("Enter")
            mfa_wait = time.monotonic() + 15.0
            while time.monotonic() < mfa_wait:
                time.sleep(1.5)
                u_now = (page.url or "").lower()
                if "chatgpt.com" in u_now and "/auth/" not in u_now:
                    break
                try:
                    if _is_account_locked_text(page.content()):
                        break
                except Exception:
                    pass
    except Exception as exc:
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": "mfa_step_error",
            "reason": f"mfa_step_error: {exc}",
            "detail_message": f"Lỗi khi nhập mã 2FA: {exc}",
        }
    try:
        locked_after = _is_account_locked_text(page.content())
        if locked_after:
            return {
                "attempted": True,
                "logged_in": False,
                "dead": True,
                "error_code": "account_locked",
                "reason": "account_locked",
                "detail_message": "Hệ thống OpenAI báo tài khoản đã bị khóa hoặc vô hiệu hóa sau bước 2FA.",
            }
    except Exception:
        pass
    return None


def _dismiss_chatgpt_onboarding_popups(page: Any) -> None:
    try:
        page.evaluate(
            """() => {
                const labels = ["okay, let's go", "get started", "next", "done", "tiếp tục", "bắt đầu"];
                for (const b of document.querySelectorAll("button")) {
                    const t = (b.innerText || "").trim().toLowerCase();
                    if (labels.includes(t)) b.click();
                }
            }"""
        )
    except Exception:
        pass


def _create_and_update_openai_password(
    page: Any,
    email: str,
    hotmail_password: str,
    two_factor_secret: str,
) -> tuple[str, str]:
    """Generate a 16-char strong password and set/reset it on OpenAI using Settings or isolated Forgot Password via Hotmail.

    Returns (confirmed_new_password, note_or_error).
    """
    new_pw = generate_strong_password()

    # Path A: Full-page Settings (/settings/security or /settings/account)
    for settings_url in ("https://chatgpt.com/settings/security", "https://chatgpt.com/settings/account"):
        try:
            page.goto(settings_url, wait_until="domcontentloaded", timeout=25000)
            time.sleep(3.5)
            wait_cloudflare_settle(page, max_wait_sec=10.0)
            pass_ctrl = page.evaluate_handle(
                r"""() => {
                    const visible = el => el.getClientRects().length > 0;
                    const controls = el => [...el.querySelectorAll("button,a,[role='button']")].filter(visible);
                    const action = el => /^(add|change|update|set(?: up)?|add password|change password|thêm|đổi|thay đổi|cập nhật|đặt mật khẩu)(?:\s*[>›→])?$/i.test((el.innerText || el.getAttribute("aria-label") || "").trim());
                    for (const el of controls(document)) {
                        if (/manage the password you use to log in|^(?:add|change|update|set) (?:your )?password$|^(?:thêm|đổi|đặt|cập nhật) mật khẩu$/i.test((el.innerText || el.getAttribute("aria-label") || "").trim())) return el;
                    }
                    for (const label of [...document.querySelectorAll("label,h2,h3,h4,p,span,div")].filter(visible)) {
                        if (!/^(password|mật khẩu)$/i.test((label.innerText || "").trim())) continue;
                        let row = label;
                        for (let depth = 0; row && depth < 4; depth++, row = row.parentElement) {
                            const cands = controls(row).filter(action);
                            if (cands.length === 1) return cands[0];
                            if (row.matches("main,[role='dialog'],body")) break;
                        }
                    }
                    return null;
                }"""
            )
            ctrl_el = pass_ctrl.as_element() if pass_ctrl else None
            if not ctrl_el:
                continue
            sig_before, sig_err = get_latest_hotmail_signature(email, hotmail_password)
            if sig_err:
                break
            ctrl_el.click(force=True)
            time.sleep(3.5)
            wait_cloudflare_settle(page, max_wait_sec=10.0)
            cur_text = ""
            try:
                cur_text = page.content()
            except Exception:
                pass
            if "email-verification" in (page.url or "").lower() or "first, verify" in cur_text.lower() or "check your inbox" in cur_text.lower():
                otp, _, _ = poll_hotmail_for_otp(email, hotmail_password, sig_before, timeout_sec=55.0)
                if otp:
                    cinp = page.locator("input[name='code'], input[placeholder*='code' i], input[inputmode='numeric']").first
                    if cinp.count() > 0:
                        cinp.fill(otp)
                        time.sleep(0.5)
                        sbtn = page.locator("button[type='submit'], button:has-text('Continue'), button:has-text('Tiếp tục')").first
                        if sbtn.count() > 0:
                            sbtn.click(force=True)
                        else:
                            page.keyboard.press("Enter")
                        time.sleep(4.0)
                        wait_cloudflare_settle(page, max_wait_sec=8.0)

            has_cur_pw = page.locator("input[name='current-password']:visible, input[autocomplete='current-password']:visible").count() > 0
            if not has_cur_pw:
                np_inp = page.locator("input[name='new-password'], input[autocomplete='new-password'], input[type='password']").first
                if np_inp.count() > 0 and np_inp.is_visible():
                    np_inp.fill(new_pw)
                    time.sleep(0.3)
                    cp_inp = page.locator("input[name='confirm-password'], input[placeholder*='Re-enter' i]").first
                    if cp_inp.count() > 0 and cp_inp.is_visible():
                        cp_inp.fill(new_pw)
                        time.sleep(0.3)
                    save_btn = page.locator("button[type='submit'], button:has-text('Save'), button:has-text('Continue'), button:has-text('Add password'), button:has-text('Đặt mật khẩu')").first
                    if save_btn.count() > 0:
                        save_btn.click(force=True)
                    else:
                        page.keyboard.press("Enter")
                    if _verify_openai_password_changed(page, timeout_sec=14.0):
                        log.info("Password created/updated via Settings (%s) for %s", settings_url, email)
                        return new_pw, "settings"
        except Exception as exc:
            log.info("Settings password path (%s) fallback to reset-password for %s (%s)", settings_url, email, exc)

    # Path B: Isolated incognito context Forgot password? flow via Hotmail
    incognito_ctx = None
    auth_page = None
    try:
        sig_before, sig_err = get_latest_hotmail_signature(email, hotmail_password)
        if sig_err:
            _, clean_err = classify_hotmail_error(sig_err)
            return "", clean_err

        incognito_ctx = page.context.browser.new_context()
        auth_page = incognito_ctx.new_page()
        auth_page.goto("https://chatgpt.com/auth/login_with?callback_path=/", wait_until="domcontentloaded", timeout=35000)
        time.sleep(3.0)
        wait_cloudflare_settle(auth_page, max_wait_sec=12.0)
        try:
            lbtn = auth_page.locator("button:has-text('Log in'), a:has-text('Log in'), button:has-text('Đăng nhập'), a:has-text('Đăng nhập')").first
            if lbtn.count() > 0 and lbtn.is_visible():
                lbtn.click(force=True)
                time.sleep(2.5)
        except Exception:
            pass
        wait_cloudflare_settle(auth_page, max_wait_sec=10.0)

        email_sel = "input[type='email']:visible, input[name='email']:visible, input[name='username']:visible"
        e_inp = auth_page.wait_for_selector(email_sel, timeout=25000)
        if not e_inp:
            return "", f"Không thấy ô nhập email khi mở đặt lại mật khẩu ({auth_page.url})."
        e_inp.fill(email)
        time.sleep(0.5)
        clicked = auth_page.evaluate(
            """() => {
                const btns = Array.from(document.querySelectorAll("button"));
                const btn = btns.find((b) => {
                    const t = (b.innerText || "").trim().toLowerCase();
                    const action = (b.getAttribute("data-dd-action-name") || "").toLowerCase();
                    return (t === "continue" || t === "tiếp tục")
                        && !action.includes("google")
                        && !action.includes("microsoft")
                        && !action.includes("apple");
                });
                if (btn) { btn.click(); return true; }
                return false;
            }"""
        )
        if not clicked:
            e_inp.press("Enter")
        time.sleep(3.5)
        wait_cloudflare_settle(auth_page, max_wait_sec=12.0)

        if "email-verification" in (auth_page.url or "").lower() or "email-otp" in (auth_page.url or "").lower():
            auth_page.goto("https://auth.openai.com/log-in/password", wait_until="domcontentloaded", timeout=25000)
            time.sleep(2.5)
            wait_cloudflare_settle(auth_page, max_wait_sec=10.0)

        forgot_sel = (
            "a:has-text('Forgot password'), a:has-text('Quên mật khẩu'), "
            "a[href*='reset-password'], button:has-text('Forgot password'), button:has-text('Quên mật khẩu')"
        )
        forgot_loc = auth_page.wait_for_selector(forgot_sel, timeout=15000)
        if not forgot_loc:
            return "", f"Không tìm thấy nút Quên mật khẩu tại {auth_page.url}."
        forgot_loc.click(force=True)
        time.sleep(3.0)
        wait_cloudflare_settle(auth_page, max_wait_sec=10.0)

        # Confirm email input on reset page if shown, then click Continue
        fe_inp = auth_page.locator("input[type='email']:visible, input[name='email']:visible").first
        if fe_inp.count() > 0:
            cur_val = fe_inp.input_value() if hasattr(fe_inp, "input_value") else ""
            if not cur_val:
                fe_inp.fill(email)
                time.sleep(0.3)

        cont_btn = auth_page.locator("button[type='submit'], button:has-text('Continue'), button:has-text('Tiếp tục'), button:has-text('Send')").first
        if cont_btn.count() > 0 and cont_btn.is_visible():
            cont_btn.click(force=True)
            time.sleep(3.0)
            wait_cloudflare_settle(auth_page, max_wait_sec=10.0)

        reset_link, reset_otp, poll_code, poll_err = poll_hotmail_for_reset_link_or_otp(
            email, hotmail_password, sig_before, timeout_sec=65.0
        )
        if reset_link:
            log.info("Opening OpenAI password-reset link from Hotmail for %s", email)
            auth_page.goto(reset_link, wait_until="domcontentloaded", timeout=30000)
            time.sleep(3.0)
            wait_cloudflare_settle(auth_page, max_wait_sec=10.0)
        elif reset_otp:
            code_inp = auth_page.locator("input[name='code'], input[placeholder*='code' i], input[inputmode='numeric']").first
            if code_inp.count() > 0:
                code_inp.fill(reset_otp)
                time.sleep(0.5)
                sbtn = auth_page.locator("button[type='submit'], button:has-text('Continue'), button:has-text('Tiếp tục')").first
                if sbtn.count() > 0:
                    sbtn.click(force=True)
                else:
                    auth_page.keyboard.press("Enter")
                time.sleep(3.5)
                wait_cloudflare_settle(auth_page, max_wait_sec=10.0)
        else:
            return "", poll_err or "Không nhận được thư đặt lại mật khẩu từ OpenAI."

        np_inp = auth_page.wait_for_selector(
            "input[name='new-password'], input[autocomplete='new-password'], input[type='password']",
            timeout=15000,
        )
        if not np_inp:
            return "", f"Không thấy ô nhập mật khẩu mới trên trang đặt lại ({auth_page.url})."

        np_inp.fill(new_pw)
        time.sleep(0.3)
        pw_count = auth_page.locator("input[type='password']:visible").count()
        if pw_count >= 2:
            cp_inp = auth_page.locator("input[type='password']:visible").nth(1)
            cp_inp.fill(new_pw)
            time.sleep(0.3)

        save_btn = auth_page.locator(
            "button[type='submit'], button:has-text('Reset password'), button:has-text('Continue'), button:has-text('Save'), button:has-text('Đặt lại mật khẩu'), button:has-text('Tiếp tục')"
        ).first
        if save_btn.count() > 0:
            save_btn.click(force=True)
        else:
            auth_page.keyboard.press("Enter")
        time.sleep(3.5)
        wait_cloudflare_settle(auth_page, max_wait_sec=10.0)

        mfa_res = _handle_mfa_challenge_if_present(auth_page, email, two_factor_secret)
        if mfa_res is not None:
            return "", mfa_res.get("detail_message") or "Lỗi 2FA khi đặt lại mật khẩu."

        if _verify_openai_password_changed(auth_page, timeout_sec=12.0):
            log.info("Password successfully reset via Hotmail link/code for %s", email)
            return new_pw, "forgot_password"
        return "", f"OpenAI chưa xác nhận đổi mật khẩu mới thành công ({auth_page.url})."
    except Exception as exc:
        return "", f"Lỗi khi tạo mật khẩu mới: {exc}"
    finally:
        if auth_page is not None:
            try:
                auth_page.close()
            except Exception:
                pass
        if incognito_ctx is not None:
            try:
                incognito_ctx.close()
            except Exception:
                pass


def _recover_via_hotmail_otp_and_reset_password(
    page: Any,
    email: str,
    hotmail_password: str,
    two_factor_secret: str,
    trigger_reason: str = "wrong_password",
) -> dict[str, Any]:
    """Recover wrong-password ChatGPT login via Hotmail OTP API, then create & save new OpenAI password."""
    if not is_hotmail_address(email):
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": trigger_reason,
            "reason": trigger_reason,
            "detail_message": "Mật khẩu đăng nhập ChatGPT không đúng (tài khoản không dùng Hotmail nên không tự lấy OTP được).",
        }

    # 1. Verify Hotmail access BEFORE triggering OpenAI OTP email
    initial_sig, mailbox_err = get_latest_hotmail_signature(email, hotmail_password)
    if mailbox_err:
        err_code, clean_err = classify_hotmail_error(mailbox_err)
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": err_code,
            "reason": err_code,
            "detail_message": f"Đăng nhập ChatGPT sai mật khẩu; {clean_err}",
        }

    # 2. Switch OpenAI Auth screen to one-time email code login
    log.info("Wrong ChatGPT password for %s -> falling back to Hotmail OTP login", email)
    try:
        otp_trigger = page.locator(
            "button:has-text('one-time code'), a:has-text('one-time code'), button:has-text('Email a code'), "
            "button:has-text('mã dùng một lần'), a:has-text('mã dùng một lần'), button:has-text('Gửi mã qua email')"
        ).first
        if otp_trigger.count() > 0 and otp_trigger.is_visible():
            otp_trigger.click(force=True)
            time.sleep(3.5)
            wait_cloudflare_settle(page, max_wait_sec=10.0)
        elif "email-verification" not in (page.url or "").lower() and "email-otp" not in (page.url or "").lower():
            page.goto("https://auth.openai.com/email-verification", wait_until="domcontentloaded", timeout=25000)
            time.sleep(3.0)
            wait_cloudflare_settle(page, max_wait_sec=10.0)
    except Exception as exc:
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": "otp_failed",
            "reason": f"otp_trigger_error: {exc}",
            "detail_message": f"Sai mật khẩu ChatGPT và không chuyển được sang màn hình đăng nhập mã OTP: {exc}",
        }

    # Verify code input exists before waiting on mailbox
    code_sel = "input[name='code'], input[placeholder*='code' i], input[inputmode='numeric'], input[type='text']"
    try:
        code_input = page.wait_for_selector(code_sel, timeout=15000)
        if not code_input:
            return {
                "attempted": True,
                "logged_in": False,
                "error_code": "otp_failed",
                "reason": "otp_input_not_found",
                "detail_message": "Sai mật khẩu ChatGPT và không tìm thấy ô nhập mã OTP email.",
            }
    except Exception:
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": "otp_failed",
            "reason": "otp_input_not_found",
            "detail_message": "Sai mật khẩu ChatGPT và không mở được bước xác thực mã OTP email.",
        }

    # 3. Poll Hotmail for 6-digit OTP
    otp_code, poll_err_code, poll_err_msg = poll_hotmail_for_otp(email, hotmail_password, initial_sig, timeout_sec=65.0)
    if not otp_code:
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": poll_err_code or "otp_timeout",
            "reason": poll_err_code or "otp_timeout",
            "detail_message": f"Sai mật khẩu ChatGPT; đã gửi yêu cầu OTP nhưng {poll_err_msg}",
        }

    # 4. Enter OTP and handle optional 2FA
    try:
        code_input.fill(otp_code)
        time.sleep(0.5)
        submit_otp = page.locator("button[type='submit'], button:has-text('Continue'), button:has-text('Tiếp tục')").first
        if submit_otp.count() > 0:
            submit_otp.click(force=True)
        else:
            page.keyboard.press("Enter")
        wait_deadline = time.monotonic() + 18.0
        while time.monotonic() < wait_deadline:
            time.sleep(1.5)
            u_now = (page.url or "").lower()
            try:
                t_now = page.content()
            except Exception:
                t_now = ""
            if _is_account_locked_text(t_now):
                return {
                    "attempted": True,
                    "logged_in": False,
                    "dead": True,
                    "error_code": "account_locked",
                    "reason": "account_locked",
                    "detail_message": "Hệ thống OpenAI báo tài khoản đã bị khóa hoặc vô hiệu hóa sau bước OTP.",
                }
            if "mfa-challenge" in u_now or "authenticator app" in t_now.lower() or "two-factor" in t_now.lower():
                break
            if "chatgpt.com" in u_now and "/auth/" not in u_now:
                break
    except Exception as exc:
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": "otp_failed",
            "reason": f"otp_submit_error: {exc}",
            "detail_message": f"Lỗi khi nhập mã OTP Hotmail: {exc}",
        }

    mfa_fail = _handle_mfa_challenge_if_present(page, email, two_factor_secret)
    if mfa_fail is not None:
        return mfa_fail

    try:
        if "chatgpt.com" not in (page.url or "") or "/auth/" in (page.url or ""):
            page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=25000)
        wait_document_complete(page, timeout_sec=15.0)
    except Exception:
        pass

    sess: dict[str, Any] = {"logged_in": False}
    for _ in range(5):
        sess = check_chatgpt_session(page, page.context)
        if sess.get("logged_in"):
            break
        time.sleep(2.0)

    if not sess.get("logged_in"):
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": "otp_failed",
            "reason": "otp_login_not_verified",
            "detail_message": "Đã nhập mã OTP Hotmail nhưng chưa xác nhận được phiên đăng nhập ChatGPT.",
        }

    _dismiss_chatgpt_onboarding_popups(page)

    # 5. Now logged in via Hotmail OTP -> generate strong new password and set/reset it on OpenAI
    new_pw, pw_note = _create_and_update_openai_password(page, email, hotmail_password, two_factor_secret)

    # Re-verify session & capture fresh token/cookies after password update
    try:
        page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=25000)
        wait_document_complete(page, timeout_sec=15.0)
    except Exception:
        pass
    refreshed_sess: dict[str, Any] = {"logged_in": False}
    for _ in range(4):
        refreshed_sess = check_chatgpt_session(page, page.context)
        if refreshed_sess.get("logged_in"):
            sess = refreshed_sess
            break
        time.sleep(1.5)
    if new_pw and not refreshed_sess.get("logged_in"):
        log.info("Session refreshed out after password reset for %s -> re-authenticating with new password", email)
        reauth = auto_login_chatgpt(page, email, new_pw, two_factor_secret)
        if reauth.get("logged_in"):
            sess = reauth

    if new_pw:
        return {
            "attempted": True,
            **sess,
            "new_password": new_pw,
            "password_updated": True,
            "recovery_method": "hotmail_otp_password_reset" if pw_note == "forgot_password" else "hotmail_otp_settings",
            "detail_message": "Phát hiện sai mật khẩu; đã đăng nhập bằng mã OTP qua Hotmail, tạo mật khẩu mới (16 ký tự) và cập nhật thành công vào tài khoản.",
        }
    return {
        "attempted": True,
        **sess,
        "password_updated": False,
        "recovery_method": "hotmail_otp_login",
        "detail_message": f"Phát hiện sai mật khẩu; đã đăng nhập thành công bằng mã OTP Hotmail, nhưng chưa đặt được mật khẩu mới ({pw_note}).",
    }


def auto_login_chatgpt(page: Any, email: str, password: str, two_factor_secret: str) -> dict[str, Any]:
    """Auto-login flow with wrong-password Hotmail OTP recovery + new password setup."""
    if not email or not password:
        return {
            "attempted": False,
            "logged_in": False,
            "error_code": "missing_credentials",
            "reason": "missing_credentials",
            "detail_message": "Tài khoản chưa có mật khẩu để đăng nhập tự động.",
        }

    log.info("Account %s appears logged out -> navigating to chatgpt.com/auth/login_with?callback_path=/", email)
    email_sel = "input[type='email']:visible, input[name='username']:visible, input[name='email']:visible"
    try:
        page.goto("https://chatgpt.com/auth/login_with?callback_path=/", wait_until="domcontentloaded", timeout=35000)
        time.sleep(3.0)
        wait_cloudflare_settle(page, max_wait_sec=10.0)
        try:
            login_btn = page.locator("button:has-text('Log in'), a:has-text('Log in'), button:has-text('Đăng nhập'), a:has-text('Đăng nhập')").first
            if login_btn.count() > 0 and login_btn.is_visible():
                login_btn.click(force=True)
                time.sleep(2.5)
        except Exception:
            pass
    except Exception:
        pass

    wait_cloudflare_settle(page, max_wait_sec=8.0)

    # Check if silent SSO redirected right back to chatgpt.com already logged in
    u_before_email = (page.url or "").lower()
    if "chatgpt.com" in u_before_email and "/auth/" not in u_before_email and "log-in" not in u_before_email:
        sess_sso = check_chatgpt_session(page, page.context)
        if sess_sso.get("logged_in"):
            log.info("Silent SSO redirect confirmed active session for %s", email)
            return {"attempted": False, **sess_sso, "recovery_method": "existing_session"}

    try:
        email_input = page.wait_for_selector(email_sel, timeout=25000)
        if not email_input:
            sess_sso = check_chatgpt_session(page, page.context)
            if sess_sso.get("logged_in"):
                return {"attempted": False, **sess_sso, "recovery_method": "existing_session"}
            return {"attempted": True, "logged_in": False, "reason": "email_input_not_found"}
    except Exception as exc:
        sess_sso = check_chatgpt_session(page, page.context)
        if sess_sso.get("logged_in"):
            log.info("SSO session active after redirect for %s", email)
            return {"attempted": False, **sess_sso, "recovery_method": "existing_session"}
        cur_title = ""
        try:
            cur_title = page.title()
        except Exception:
            pass
        return {"attempted": True, "logged_in": False, "reason": f"email_step_error (url={page.url}, title={cur_title}): {exc}"}

    try:
        email_input.fill(email)
        time.sleep(0.5)

        clicked = page.evaluate(
            """() => {
                const btns = Array.from(document.querySelectorAll("button"));
                const btn = btns.find((b) => {
                    const t = (b.innerText || "").trim().toLowerCase();
                    const action = (b.getAttribute("data-dd-action-name") || "").toLowerCase();
                    return (t === "continue" || t === "tiếp tục")
                        && !action.includes("google")
                        && !action.includes("microsoft")
                        && !action.includes("apple");
                });
                if (btn) { btn.click(); return true; }
                return false;
            }"""
        )
        if not clicked:
            email_input.press("Enter")
        time.sleep(3.5)
    except Exception as exc:
        return {"attempted": True, "logged_in": False, "reason": f"email_fill_error: {exc}"}

    try:
        retry_btn = page.locator("button:has-text('Try again'), button:has-text('Thử lại')").first
        if retry_btn.count() > 0 and retry_btn.is_visible():
            retry_btn.click(force=True)
            time.sleep(3.0)
    except Exception:
        pass

    wait_cloudflare_settle(page, max_wait_sec=12.0)
    time.sleep(1.5)

    body_text = ""
    try:
        body_text = page.content()
    except Exception:
        pass
    locked_m = _is_account_locked_text(body_text)
    if locked_m:
        log.warning("Account %s reported blocked/deactivated by OpenAI: %s", email, locked_m)
        return {
            "attempted": True,
            "logged_in": False,
            "dead": True,
            "error_code": "account_locked",
            "reason": "account_locked",
            "detail_message": "Hệ thống OpenAI báo tài khoản đã bị khóa hoặc vô hiệu hóa.",
        }

    cur_url = page.url or ""
    if ("email-verification" in cur_url.lower() or "Check your inbox" in body_text) and password:
        log.info("Email verification step hit -> checking password path first (email|pass|2fa flow)")
        try:
            page.goto("https://auth.openai.com/log-in/password", wait_until="domcontentloaded", timeout=25000)
            time.sleep(2.5)
            wait_cloudflare_settle(page, max_wait_sec=10.0)
        except Exception:
            pass

    pass_input = None
    try:
        pass_input = page.wait_for_selector("input[type='password']", timeout=15000)
    except Exception:
        pass_input = None

    if not pass_input:
        # Password input unavailable -> try Hotmail OTP login + password creation if Hotmail
        if is_hotmail_address(email):
            return _recover_via_hotmail_otp_and_reset_password(
                page, email, password, two_factor_secret, trigger_reason="email_otp_required"
            )
        return {
            "attempted": True,
            "logged_in": False,
            "error_code": "email_otp_required_no_mailbox_password",
            "reason": "email_otp_required_no_mailbox_password",
            "detail_message": "Tài khoản yêu cầu mã OTP qua email nhưng không hỗ trợ tự động đọc hộp thư.",
        }

    wrong_pw_marker = ""
    try:
        pass_input.fill(password)
        time.sleep(0.5)
        submit_pass = page.locator("button[type='submit']").first
        if submit_pass.count() > 0:
            submit_pass.click(force=True)
        else:
            page.keyboard.press("Enter")
        wait_deadline = time.monotonic() + 15.0
        while time.monotonic() < wait_deadline:
            time.sleep(1.5)
            u_now = (page.url or "").lower()
            try:
                t_now = page.content()
            except Exception:
                t_now = ""
            if _is_account_locked_text(t_now):
                return {
                    "attempted": True,
                    "logged_in": False,
                    "dead": True,
                    "error_code": "account_locked",
                    "reason": "account_locked",
                    "detail_message": "Hệ thống OpenAI báo tài khoản đã bị khóa hoặc vô hiệu hóa.",
                }
            wrong_pw_marker = _detect_wrong_password_on_page(page)
            if wrong_pw_marker:
                break
            if "mfa-challenge" in u_now or "authenticator app" in t_now.lower() or "two-factor" in t_now.lower():
                break
            if "email-verification" in u_now or "email-otp" in u_now:
                break
            if "chatgpt.com" in u_now and "/auth/" not in u_now:
                break
    except Exception as exc:
        return {"attempted": True, "logged_in": False, "reason": f"password_step_error: {exc}"}

    if not wrong_pw_marker:
        # Also detect if still stuck on password screen with visible password input and auth error
        wrong_pw_marker = _detect_wrong_password_on_page(page)

    if wrong_pw_marker:
        log.warning("Wrong password detected for %s (%s) -> triggering Hotmail OTP + password recovery", email, wrong_pw_marker)
        return _recover_via_hotmail_otp_and_reset_password(
            page, email, password, two_factor_secret, trigger_reason="wrong_password"
        )

    mfa_fail = _handle_mfa_challenge_if_present(page, email, two_factor_secret)
    if mfa_fail is not None:
        return mfa_fail

    try:
        if "chatgpt.com" not in (page.url or ""):
            page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=25000)
        wait_document_complete(page, timeout_sec=15.0)
    except Exception:
        pass

    sess: dict[str, Any] = {"logged_in": False}
    for _ in range(5):
        sess = check_chatgpt_session(page, page.context)
        if sess.get("logged_in"):
            break
        time.sleep(2.0)
    if sess.get("logged_in"):
        return {
            "attempted": True,
            **sess,
            "recovery_method": "direct_password",
            "detail_message": "Đã đăng nhập lại thành công bằng mật khẩu tài khoản.",
        }
    return {
        "attempted": True,
        **sess,
        "error_code": "not_logged_in",
        "reason": "not_logged_in",
        "detail_message": "Đăng nhập không hoàn tất tại bước xác thực mật khẩu hoặc phiên.",
    }


def _solve_with_gpm_locked(
    target_url: str,
    proxy_url: str,
    max_timeout_ms: int,
    account_email: str = "",
    auto_login: bool = True,
    headless_override: bool | None = None,
    skip_pacing: bool = False,
    override_password: str = "",
    override_two_factor_secret: str = "",
) -> dict[str, Any]:
    global _LAST_ACCOUNT_RUN_AT

    acct = lookup_account_in_db(account_email=account_email, proxy_url=proxy_url)
    if override_password:
        acct = dict(acct)
        acct["password"] = str(override_password).strip()
    if override_two_factor_secret:
        acct = dict(acct)
        acct["two_factor_secret"] = str(override_two_factor_secret).strip()
    resolved_email = str(account_email or acct.get("email") or "").strip()
    proxy_changed = False
    live_proxy = ""
    if resolved_email:
        live_proxy, proxy_changed = prepare_live_account_proxy(resolved_email)
    effective_proxy = live_proxy or proxy_url or str(acct.get("proxy") or "").strip()
    gpm_raw_proxy = to_gpm_raw_proxy(effective_proxy)
    use_headless = ALWAYS_HEADLESS if headless_override is None else headless_override

    if not skip_pacing and resolved_email and ACCOUNT_INTERVAL_SEC > 0 and _LAST_ACCOUNT_RUN_AT > 0:
        elapsed = time.monotonic() - _LAST_ACCOUNT_RUN_AT
        if elapsed < ACCOUNT_INTERVAL_SEC:
            wait_sec = ACCOUNT_INTERVAL_SEC - elapsed
            log.info("Single-thread 30s pacing: waiting %.1fs before %s", wait_sec, profile_name_from_email(resolved_email))
            time.sleep(wait_sec)

    group_id = get_group_id()
    is_persistent = bool(resolved_email)
    profile_name = profile_name_from_email(resolved_email) if is_persistent else f"cf-{int(time.time())}-{uuid.uuid4().hex[:6]}"
    profile_id: str | None = None
    tunnel_proc: subprocess.Popen[bytes] | None = None

    try:
        if is_persistent:
            profile_id = get_or_create_persistent_profile(profile_name, group_id, gpm_raw_proxy)
            if proxy_changed:
                try:
                    gpm_close_profile(profile_id)
                except Exception:
                    pass
        else:
            create_res = gpm_request(
                "/profiles/create",
                "POST",
                {"name": profile_name, "group_id": group_id, "raw_proxy": gpm_raw_proxy},
                timeout=20,
            )
            profile_id = str(((create_res.get("data") or {}).get("id")) or "").strip()
            if not profile_id:
                raise RuntimeError(f"GPMLogin failed to create profile: {create_res}")
        log.info("Using profile %s (%s) persistent=%s headless=%s", profile_id, profile_name, is_persistent, use_headless)

        remote_port = None
        if is_persistent:
            try:
                st = gpm_request(f"/profiles/status/{profile_id}", "GET", timeout=15)
                st_data = st.get("data") or {}
                if st_data.get("is_running") and st_data.get("cdp_ready") and st_data.get("remote_debugging_port"):
                    remote_port = int(st_data["remote_debugging_port"])
            except Exception:
                pass

        if not remote_port:
            start_path = f"/profiles/start/{profile_id}"
            if use_headless:
                headless_args = (
                    "--headless=new --window-size=1280,850 "
                    "--disable-blink-features=AutomationControlled"
                )
                start_path += "?addition_args=" + urllib.parse.quote(headless_args)
            start_res = gpm_request(start_path, "GET", timeout=35)
            start_data = start_res.get("data") or {}
            rp = start_data.get("remote_debugging_port")
            if rp:
                remote_port = int(rp)
            else:
                remote_addr = str(start_data.get("remote_debugging_address") or "").strip()
                if ":" not in remote_addr:
                    err_msg = str(start_res.get("message") or "start_failed").strip()
                    if is_persistent and resolved_email:
                        save_gpm_profile_to_db(
                            email=resolved_email,
                            profile_id=profile_id,
                            profile_name=profile_name,
                            user_agent="",
                            logged_in=False,
                            last_error=err_msg,
                        )
                    raise RuntimeError(f"GPMLogin start missing remote_debugging_port: {start_res}")
                remote_port = int(remote_addr.rsplit(":", 1)[1])

        local_port, tunnel_proc = open_ssh_tunnel(remote_port)
        total_sec = max(25.0, min(180.0, max_timeout_ms / 1000.0))
        solve_deadline = time.monotonic() + max(15.0, total_sec - 8.0)

        login_status: dict[str, Any] = {}
        with sync_playwright() as pw:
            browser = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{local_port}")
            try:
                context = browser.contexts[0] if browser.contexts else browser.new_context()
                pages = list(context.pages)
                page = pages[0] if pages else context.new_page()
                for extra in pages[1:]:
                    try:
                        extra.close()
                    except Exception:
                        pass

                if use_headless:
                    try:
                        cur_ua = str(page.evaluate("() => navigator.userAgent") or "")
                        if "HeadlessChrome" in cur_ua:
                            cdp = context.new_cdp_session(page)
                            clean_ua = cur_ua.replace("HeadlessChrome/", "Chrome/")
                            major_m = re.search(r"Chrome/(\d+)", clean_ua)
                            full_ver = (
                                re.search(r"Chrome/([0-9.]+)", clean_ua).group(1)
                                if re.search(r"Chrome/([0-9.]+)", clean_ua)
                                else "158.0.0.0"
                            )
                            major_ver = major_m.group(1) if major_m else "158"
                            cdp.send(
                                "Emulation.setUserAgentOverride",
                                {
                                    "userAgent": clean_ua,
                                    "acceptLanguage": "en-US,en;q=0.9",
                                    "platform": "Win32",
                                    "userAgentMetadata": {
                                        "brands": [
                                            {"brand": "Chromium", "version": major_ver},
                                            {"brand": "Google Chrome", "version": major_ver},
                                            {"brand": "Not_A Brand", "version": "99"},
                                        ],
                                        "fullVersionList": [
                                            {"brand": "Chromium", "version": full_ver},
                                            {"brand": "Google Chrome", "version": full_ver},
                                            {"brand": "Not_A Brand", "version": "99.0.0.0"},
                                        ],
                                        "platform": "Windows",
                                        "platformVersion": "15.0.0",
                                        "architecture": "x86",
                                        "model": "",
                                        "mobile": False,
                                        "bitness": "64",
                                        "wow64": False,
                                    },
                                },
                            )
                    except Exception as exc:
                        log.debug("CDP headless UA override skipped: %s", exc)

                nav_timeout = int(max(12000, min(45000, (solve_deadline - time.monotonic()) * 1000)))
                try:
                    page.goto(target_url, wait_until="domcontentloaded", timeout=nav_timeout)
                except Exception as nav_exc:
                    log.warning("page.goto warning for %s: %s", target_url, nav_exc)

                settle_start = time.monotonic()
                cf_deadline = min(solve_deadline, settle_start + 30.0)
                while time.monotonic() < cf_deadline:
                    cookies = context.cookies([target_url])
                    has_cf = any(str(c.get("name") or "") == "cf_clearance" and str(c.get("value") or "") for c in cookies)
                    in_challenge = is_cloudflare_challenge(page)
                    ready_complete = False
                    try:
                        ready_complete = page.evaluate("() => document.readyState") == "complete"
                    except Exception:
                        pass
                    if ready_complete and has_cf and not in_challenge:
                        break
                    if ready_complete and not in_challenge and (time.monotonic() - settle_start) >= 3.0:
                        break
                    time.sleep(0.8)

                if not is_cloudflare_challenge(page):
                    wait_document_complete(page, timeout_sec=12.0)

                if auto_login and resolved_email and "chatgpt.com" in target_url:
                    sess = verify_logged_in_before_relogin(page, context)
                    if sess.get("logged_in"):
                        log.info("Existing session active for %s -> skipping login_with", resolved_email)
                        login_status = {"attempted": False, **sess}
                    elif is_cloudflare_challenge(page):
                        try:
                            cf_diag = page.evaluate(
                                """() => ({
                                    title: document.title || "",
                                    url: location.href || "",
                                    ready: document.readyState || "",
                                    turnstile: Boolean(document.querySelector('iframe[src*="challenges.cloudflare.com"]')),
                                })"""
                            )
                        except Exception as diag_exc:
                            cf_diag = {"err": str(diag_exc)}
                        log.warning(
                            "Cloudflare challenge still active for %s (%s) -> skipping re-login to preserve profile session",
                            resolved_email,
                            cf_diag,
                        )
                        login_status = {"attempted": False, "logged_in": False, "reason": "cloudflare_challenge_active"}
                    else:
                        login_status = auto_login_chatgpt(
                            page,
                            resolved_email,
                            acct.get("password", ""),
                            acct.get("two_factor_secret", ""),
                        )

                cookies = context.cookies([target_url])
                if not cookies:
                    cookies = context.cookies()
                nav_meta = page.evaluate(
                    """() => {
                        const ua = navigator.userAgent || "";
                        const ud = navigator.userAgentData;
                        let brands = "";
                        let plat = navigator.platform || "";
                        if (ud) {
                            if (Array.isArray(ud.brands) && ud.brands.length) {
                                brands = ud.brands.map(b => `"${b.brand}";v="${b.version}"`).join(", ");
                            }
                            if (ud.platform) plat = `"${ud.platform}"`;
                        }
                        return { ua, brands, plat };
                    }"""
                )
                user_agent = str((nav_meta or {}).get("ua") or "").strip()
                sec_ch_ua = str((nav_meta or {}).get("brands") or "").strip()
                platform_val = str((nav_meta or {}).get("plat") or "").strip()
                final_url = str(page.url or target_url)
                if is_persistent and resolved_email:
                    save_gpm_profile_to_db(
                        email=resolved_email,
                        profile_id=profile_id,
                        profile_name=profile_name,
                        user_agent=user_agent,
                        sec_ch_ua=sec_ch_ua,
                        platform=platform_val,
                        logged_in=bool(login_status.get("logged_in")),
                        cookies=cookies,
                        access_token=str(login_status.get("accessToken") or ""),
                        last_error=str(login_status.get("reason") or ""),
                        new_password=str(login_status.get("new_password") or ""),
                        error_code=str(login_status.get("error_code") or ""),
                        account_locked=bool(login_status.get("dead")),
                        recovery_method=str(login_status.get("recovery_method") or ""),
                        detail_message=str(login_status.get("detail_message") or ""),
                    )
            finally:
                try:
                    browser.close()
                except Exception:
                    pass
                try:
                    send_cdp_browser_close(local_port)
                except Exception:
                    pass

        return {
            "status": "ok",
            "message": "Challenge solved!",
            "solution": {
                "url": final_url,
                "status": 200,
                "cookies": cookies,
                "userAgent": user_agent,
                "profile_name": profile_name,
                "profile_id": profile_id,
                "login_status": {
                    "attempted": bool(login_status.get("attempted")),
                    "logged_in": bool(login_status.get("logged_in")),
                    "dead": bool(login_status.get("dead")),
                    "reason": login_status.get("reason", ""),
                    "error_code": login_status.get("error_code", ""),
                    "password_updated": bool(login_status.get("password_updated")),
                    "recovery_method": login_status.get("recovery_method", ""),
                    "detail_message": login_status.get("detail_message", ""),
                } if login_status else None,
            },
        }
    finally:
        if resolved_email:
            _LAST_ACCOUNT_RUN_AT = time.monotonic()
        if tunnel_proc is not None:
            try:
                tunnel_proc.terminate()
                tunnel_proc.wait(timeout=3)
            except Exception:
                try:
                    tunnel_proc.kill()
                except Exception:
                    pass
        if profile_id:
            try:
                gpm_close_profile(profile_id)
            except Exception as exc:
                log.warning("Close profile %s warning: %s", profile_id, exc)
            if not is_persistent:
                time.sleep(1.0)
                delete_profile_with_retry(profile_id, attempts=4)


def solve_with_gpm(
    target_url: str,
    proxy_url: str,
    max_timeout_ms: int,
    account_email: str = "",
    auto_login: bool = True,
    headless_override: bool | None = None,
    override_password: str = "",
    override_two_factor_secret: str = "",
) -> dict[str, Any]:
    with _SERIAL_LOCK:
        res = _solve_with_gpm_locked(
            target_url=target_url,
            proxy_url=proxy_url,
            max_timeout_ms=max_timeout_ms,
            account_email=account_email,
            auto_login=auto_login,
            headless_override=headless_override,
            override_password=override_password,
            override_two_factor_secret=override_two_factor_secret,
        )
        sol = res.get("solution") or {}
        lstat = sol.get("login_status") or {}
        # If headless hit Cloudflare ("Chờ một chút..." / "Just a moment...") or login failed at CF/email gate, retry once in headed mode
        reason_lc = str(lstat.get("reason") or "").lower()
        need_headed_retry = (
            headless_override is None
            and ALWAYS_HEADLESS
            and auto_login
            and account_email
            and not lstat.get("logged_in")
            and not lstat.get("dead")
            and (
                reason_lc == "cloudflare_challenge_active"
                or "chờ một chút" in reason_lc
                or "just a moment" in reason_lc
                or "email_step_error" in reason_lc
            )
        )
        if need_headed_retry:
            log.info("Headless blocked (%s) for %s -> retrying in headed Chrome mode", reason_lc, account_email)
            time.sleep(1.5)
            res = _solve_with_gpm_locked(
                target_url=target_url,
                proxy_url=proxy_url,
                max_timeout_ms=max_timeout_ms,
                account_email=account_email,
                auto_login=True,
                headless_override=False,
                skip_pacing=True,
                override_password=override_password,
                override_two_factor_secret=override_two_factor_secret,
            )
        return res


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        log.info("%s - %s", self.address_string(), format % args)

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path in ("/", "/health"):
            self._send_json(200, {"status": "ok", "msg": "FlareSolverr-GPM is ready!"})
            return
        self._send_json(404, {"status": "error", "message": "Not found"})

    def do_POST(self) -> None:
        if self.path not in ("/v1", "/sync-account"):
            self._send_json(404, {"status": "error", "message": "Not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            req = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            self._send_json(400, {"status": "error", "message": f"Invalid JSON: {exc}"})
            return

        if self.path == "/sync-account":
            email = str(req.get("email") or req.get("account_email") or "").strip()
            if not email:
                self._send_json(400, {"status": "error", "message": "Missing email"})
                return
            try:
                h_ov = req.get("headless")
                result = solve_with_gpm(
                    target_url="https://chatgpt.com/",
                    proxy_url=str(req.get("proxy") or "").strip(),
                    max_timeout_ms=int(req.get("maxTimeout") or 90000),
                    account_email=email,
                    auto_login=True,
                    headless_override=(bool(h_ov) if isinstance(h_ov, bool) else None),
                    override_password=str(req.get("password") or "").strip(),
                    override_two_factor_secret=str(req.get("two_factor_secret") or "").strip(),
                )
                self._send_json(200, result)
            except Exception as exc:
                log.exception("Sync account error for %s", email)
                self._send_json(500, {"status": "error", "message": str(exc)})
            return

        cmd = str(req.get("cmd") or "").strip().lower()
        if cmd != "request.get":
            self._send_json(400, {"status": "error", "message": f"Unsupported cmd: {cmd}"})
            return

        target_url = str(req.get("url") or "").strip()
        if not target_url:
            self._send_json(400, {"status": "error", "message": "Missing url"})
            return

        proxy_obj = req.get("proxy")
        proxy_url = str(proxy_obj.get("url") or "").strip() if isinstance(proxy_obj, dict) else ""
        account_email = str(req.get("account_email") or "").strip()
        auto_login = req.get("auto_login", True) is not False
        try:
            max_timeout_ms = int(req.get("maxTimeout") or 90000)
        except Exception:
            max_timeout_ms = 90000

        try:
            result = solve_with_gpm(
                target_url,
                proxy_url,
                max_timeout_ms,
                account_email=account_email,
                auto_login=auto_login,
            )
            self._send_json(200, result)
        except Exception as exc:
            log.exception("Solve error for %s", target_url)
            self._send_json(500, {"status": "error", "message": str(exc)})


def _parse_utc_ts(stamp: str) -> float:
    clean = str(stamp or "").strip()
    if not clean:
        return 0.0
    try:
        from datetime import datetime, timezone
        return datetime.strptime(clean, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except Exception:
        return 0.0


def _list_due_sync_emails() -> list[str]:
    if not os.path.exists(ACCOUNTS_DB_PATH):
        return []
    now_ts = time.time()
    never_attempted: list[str] = []
    retry_failed: list[tuple[float, str]] = []
    stale: list[tuple[float, str]] = []
    try:
        con = sqlite3.connect(f"file:{ACCOUNTS_DB_PATH}?mode=ro", uri=True, timeout=5)
        try:
            rows = con.execute("SELECT email, data FROM accounts ORDER BY id ASC").fetchall()
        finally:
            con.close()
        for email, raw in rows:
            em = str(email or "").strip()
            if not em:
                continue
            d = json.loads(raw) if raw else {}
            if d.get("trashed_at") or d.get("status") == "禁用":
                continue
            pw = str(d.get("password") or "").strip()
            mfa = str(d.get("two_factor_secret") or d.get("mfa_secret") or "").strip()
            if not pw or not mfa:
                c_pw, c_mfa = _load_codex_credentials(em.lower())
                pw = pw or c_pw
                mfa = mfa or c_mfa
            if not (pw and mfa):
                continue

            has_cookies = bool(d.get("browser_cookies"))
            synced_ts = _parse_utc_ts(str(d.get("gpm_synced_at") or ""))
            attempt_ts = _parse_utc_ts(str(d.get("gpm_last_attempt_at") or ""))

            if not str(d.get("gpm_profile_name") or "").strip():
                if attempt_ts <= 0:
                    never_attempted.append(em)
                elif (now_ts - attempt_ts) >= FAILED_RETRY_INTERVAL_SEC:
                    retry_failed.append((attempt_ts, em))
                continue

            if not has_cookies or synced_ts <= 0:
                last_try = attempt_ts or synced_ts
                if (now_ts - last_try) >= FAILED_RETRY_INTERVAL_SEC:
                    retry_failed.append((last_try, em))
                continue

            if (now_ts - synced_ts) >= PROFILE_SYNC_INTERVAL_SEC:
                stale.append((synced_ts, em))
    except Exception as exc:
        log.warning("_list_due_sync_emails error: %s", exc)
    retry_failed.sort(key=lambda x: x[0])
    stale.sort(key=lambda x: x[0])
    return never_attempted + [em for _, em in retry_failed] + [em for _, em in stale]


def gpm_profile_sync_worker() -> None:
    time.sleep(10.0)
    log.info("GPM background profile/cookie sync worker started (interval=%.0fs, pacing=%.0fs)", PROFILE_SYNC_INTERVAL_SEC, ACCOUNT_INTERVAL_SEC)
    while True:
        try:
            due = _list_due_sync_emails()
            if not due:
                time.sleep(60.0)
                continue
            log.info("GPM sync queue: %d accounts due", len(due))
            for em in due:
                try:
                    res = solve_with_gpm(
                        target_url="https://chatgpt.com/",
                        proxy_url="",
                        max_timeout_ms=120000,
                        account_email=em,
                        auto_login=True,
                    )
                    sol = res.get("solution") or {}
                    lstat = sol.get("login_status") or {}
                    log.info(
                        "GPM sync done for %s -> logged_in=%s cookies=%d",
                        sol.get("profile_name") or em,
                        lstat.get("logged_in"),
                        len(sol.get("cookies") or []),
                    )
                except Exception as exc:
                    log.warning("GPM sync failed for %s: %s", em, exc)
        except Exception as exc:
            log.warning("GPM sync worker loop error: %s", exc)
            time.sleep(30.0)


def main() -> None:
    threading.Thread(target=cleanup_orphan_profiles, daemon=True).start()
    if AUTO_SYNC_ENABLED:
        threading.Thread(target=gpm_profile_sync_worker, name="gpm-profile-sync-worker", daemon=True).start()
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    log.info(
        "FlareSolverr-GPM listening on http://%s:%d (group=%s, headless=%s, interval=%.0fs)",
        LISTEN_HOST,
        LISTEN_PORT,
        GPM_GROUP_NAME,
        ALWAYS_HEADLESS,
        ACCOUNT_INTERVAL_SEC,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
