import os
import time
import ipaddress
import sqlite3
import subprocess
import threading
import secrets
import hmac
from pathlib import Path
from contextlib import contextmanager

from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, Field

BASE = Path(os.getenv("WELTRAUM_VPN_DATA", "/opt/weltraumvpn"))
DB_PATH = BASE / "simplevpn.db"
WG_INTERFACE = os.getenv("WG_INTERFACE", "wg0")
WG_CONFIG = Path(os.getenv("WG_CONFIG", f"/etc/wireguard/{WG_INTERFACE}.conf"))
VPN_NETWORK = ipaddress.ip_network(os.getenv("VPN_NETWORK", "10.77.0.0/24"))
SERVER_ENDPOINT = os.environ["VPN_ENDPOINT"] 
SERVER_PUBLIC_KEY_FILE = Path(os.getenv("WG_SERVER_PUBLIC_KEY", "/etc/wireguard/server.pub"))
SECURITY_CODE = os.environ["VPN_SECURITY_CODE"]
ADMIN_TOKEN = os.environ["SIMPLEVPN_ADMIN_TOKEN"]
DNS = os.getenv("VPN_DNS", "1.1.1.1")
TOKEN_TTL = int(os.getenv("TOKEN_TTL_SECONDS", "300"))
LOCK = threading.RLock()

app = FastAPI(title="SimpleVPN API", version="1.0.0")

class RequestBody(BaseModel):
    security_code: str = Field(min_length=1, max_length=256)


class ConnectBody(BaseModel):
    code: str = Field(min_length=16, max_length=256)
    public_key: str = Field(min_length=40, max_length=64)


def run(*args, input_text=None):
    return subprocess.run(
        list(args), input=input_text, text=True, capture_output=True, check=True
    )


def ensure_paths():
    BASE.mkdir(parents=True, exist_ok=True)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)


@contextmanager
def db():
    ensure_paths()
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA journal_mode=WAL")
        yield con
        con.commit()
    finally:
        con.close()


def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS tokens (
            token_hash TEXT PRIMARY KEY, expires INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS peers (
            ip TEXT PRIMARY KEY, public_key TEXT UNIQUE NOT NULL,
            created INTEGER NOT NULL, label TEXT NOT NULL DEFAULT 'client'
        )""")


def token_hash(token: str) -> str:
    return __import__("hashlib").sha256(token.encode()).hexdigest()


def create_token() -> str:
    token = secrets.token_urlsafe(32)
    with db() as con:
        con.execute(
            "INSERT INTO tokens(token_hash, expires, created) VALUES (?, ?, ?)",
            (token_hash(token), int(time.time()) + TOKEN_TTL, int(time.time()))
        )
    return token

def admin_required(value: str | None):
    if not value or not hmac.compare_digest(value, ADMIN_TOKEN):
        raise HTTPException(401, "Unauthorized")

def next_ip(con):
    used = {r["ip"] for r in con.execute("SELECT ip FROM peers")}
    for address in VPN_NETWORK.hosts():
        if str(address).endswith(".1"):
            continue
        candidate = str(address)
        if candidate not in used:
            return candidate
    raise HTTPException(409, "VPN address pool exhausted")

def server_public_key():
    try:
        return SERVER_PUBLIC_KEY_FILE.read_text().strip()
    except OSError:
        raise HTTPException(500, "Server public key is missing; check WireGuard installation")

def persist_peer(public_key: str, ip: str):
    WG_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    # Store peer blocks separately in an include file. wg-quick supports SaveConfig,
    # but we deliberately keep the main config stable and append managed peer blocks.
    block = f"\n# SimpleVPN managed peer {ip}\n[Peer]\nPublicKey = {public_key}\nAllowedIPs = {ip}/32\n"
    with open(WG_CONFIG, "a", encoding="utf-8") as f:
        f.write(block)
        f.flush()
        os.fsync(f.fileno())

def add_peer(public_key: str, ip: str):
    run("wg", "set", WG_INTERFACE, "peer", public_key, "allowed-ips", f"{ip}/32")
    try:
        persist_peer(public_key, ip)
    except Exception:
        subprocess.run(["wg", "set", WG_INTERFACE, "peer", public_key, "remove"],
                       capture_output=True, text=True)
        raise


def remove_peer(public_key: str, ip: str):
    run("wg", "set", WG_INTERFACE, "peer", public_key, "remove")
    # Rewrite config without this peer's managed block.
    if WG_CONFIG.exists():
        text = WG_CONFIG.read_text(encoding="utf-8")
        marker = f"# SimpleVPN managed peer {ip}\n"
        parts = text.split(marker)
        if len(parts) == 2:
            rest = parts[1]
            end = rest.find("\n[Peer]")
            if end == -1:
                text = parts[0].rstrip() + "\n"
            else:
                text = parts[0] + rest[end+1:]
            WG_CONFIG.write_text(text, encoding="utf-8")


@app.on_event("startup")
def startup():
    init_db()


@app.get("/health")
def health():
    return {"status": "ok", "service": "simplevpn"}


@app.post("/request")
def request_code(data: RequestBody):
    if not hmac.compare_digest(data.security_code, SECURITY_CODE):
        raise HTTPException(403, "Invalid security code")
    return {"success": True, "connection_code": create_token(), "expires_in": TOKEN_TTL}


@app.post("/connect")
def connect(data: ConnectBody):
    # A client generates its private key locally and sends only its public key.
    try:
        run("wg", "pubkey", input_text=data.public_key)  # validate wg tool exists
    except Exception:
        # Validate key syntax with a strict base64-like character check as fallback.
        import re
        if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", data.public_key):
            raise HTTPException(400, "Invalid WireGuard public key")

    with LOCK:
        with db() as con:
            row = con.execute(
                "SELECT expires, used FROM tokens WHERE token_hash = ?",
                (token_hash(data.code),)
            ).fetchone()
            if row is None or row["used"] or row["expires"] < int(time.time()):
                raise HTTPException(403, "Invalid, expired or already used code")
            if con.execute("SELECT 1 FROM peers WHERE public_key = ?", (data.public_key,)).fetchone():
                raise HTTPException(409, "This public key is already registered")
            ip = next_ip(con)
            try:
                add_peer(data.public_key, ip)
            except subprocess.CalledProcessError as e:
                raise HTTPException(500, f"WireGuard failed: {e.stderr.strip() or e}")
            con.execute("INSERT INTO peers(ip, public_key, created) VALUES (?, ?, ?)",
                        (ip, data.public_key, int(time.time())))
            con.execute("UPDATE tokens SET used = 1 WHERE token_hash = ?",
                        (token_hash(data.code),))

    config = (
        "[Interface]\n"
        "# Insert the locally generated private key here\n"
        f"Address = {ip}/32\n"
        f"DNS = {DNS}\n\n"
        "[Peer]\n"
        f"PublicKey = {server_public_key()}\n"
        f"Endpoint = {SERVER_ENDPOINT}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "PersistentKeepalive = 25\n"
    )
    return {"success": True, "ip": ip, "config": config,
            "note": "Keep your private key locally; insert it into the Interface section."}


@app.get("/admin/status")
def status(authorization: str | None = Header(default=None)):
    admin_required(authorization)
    try:
        wg = run("wg", "show", WG_INTERFACE, "dump").stdout.strip().splitlines()
        active = max(0, len(wg) - 1)
    except Exception:
        active = 0
    with db() as con:
        total = con.execute("SELECT COUNT(*) FROM peers").fetchone()[0]
    return {"interface": WG_INTERFACE, "configured_peers": total, "wireguard_peer_rows": active}


@app.get("/admin/peers")
def peers(authorization: str | None = Header(default=None)):
    admin_required(authorization)
    with db() as con:
        rows = con.execute("SELECT ip, public_key, created, label FROM peers ORDER BY created").fetchall()
    return [dict(r) for r in rows]


@app.post("/admin/tokens")
def admin_token(authorization: str | None = Header(default=None)):
    admin_required(authorization)
    return {"connection_code": create_token(), "expires_in": TOKEN_TTL}


@app.delete("/admin/peers/{ip}")
def revoke(ip: str, authorization: str | None = Header(default=None)):
    admin_required(authorization)
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, "Invalid IP")
    with LOCK:
        with db() as con:
            row = con.execute("SELECT public_key FROM peers WHERE ip = ?", (ip,)).fetchone()
            if row is None:
                raise HTTPException(404, "Peer not found")
            try:
                remove_peer(row["public_key"], ip)
            except subprocess.CalledProcessError as e:
                raise HTTPException(500, f"WireGuard failed: {e.stderr.strip() or e}")
            con.execute("DELETE FROM peers WHERE ip = ?", (ip,))
    return {"success": True, "revoked": ip}
