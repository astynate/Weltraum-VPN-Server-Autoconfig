import os
import time
import json
import sqlite3
import secrets
import subprocess
import threading
import hmac
from fastapi import FastAPI, HTTPException
from pathlib import Path
from pydantic import BaseModel
from dotenv import load_dotenv

app = FastAPI(title="Weltraum VPN")

BASE_DIR = Path(__file__).resolve().parent.parent
DB = str(BASE_DIR / "vpn.db")
INTERFACE = "wg0"

ENV_FILE = BASE_DIR / "config" / ".env"
load_dotenv(ENV_FILE)

SECURITY_CODE = os.environ["VPN_SECURITY_CODE"]
SERVER_ENDPOINT = os.environ["VPN_ENDPOINT"]

if os.name == "nt":
    SERVER_PUBLIC_KEY = ""
else:
    SERVER_PUBLIC_KEY = Path(
        "/etc/wireguard/server.pub"
    ).read_text().strip()

lock = threading.Lock()

def db():
    Path(DB).parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS tokens (
            token TEXT PRIMARY KEY,
            expires INTEGER,
            used INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS clients (
            ip TEXT PRIMARY KEY,
            public_key TEXT
        )
    """)
    return conn

class RequestData(BaseModel):
    security_code: str

class ConnectData(BaseModel):
    code: str

@app.post("/request")
def request_code(data: RequestData):
    if not hmac.compare_digest(data.security_code, SECURITY_CODE):
        raise HTTPException(403, "Invalid security code")

    token = secrets.token_urlsafe(32)

    conn = db()
    conn.execute(
        "INSERT INTO tokens(token, expires) VALUES (?, ?)",
        (token, int(time.time()) + 300)
    )
    conn.commit()
    conn.close()

    return {
        "success": True,
        "connection_code": token,
        "expires_in": 300
    }

@app.post("/connect")
def connect(data: ConnectData):
    with lock:
        conn = db()

        row = conn.execute(
            "SELECT expires, used FROM tokens WHERE token = ?",
            (data.code,)
        ).fetchone()

        if not row:
            conn.close()
            raise HTTPException(403, "Invalid code")

        expires, used = row

        if used or expires < int(time.time()):
            conn.close()
            raise HTTPException(403, "Code expired or already used")

        private_key = subprocess.check_output(
            ["wg", "genkey"], text=True
        ).strip()

        public_key = subprocess.check_output(
            ["wg", "pubkey"],
            input=private_key,
            text=True
        ).strip()

        used_ips = {
            row[0] for row in conn.execute(
                "SELECT ip FROM clients"
            ).fetchall()
        }

        client_ip = None

        for i in range(2, 255):
            candidate = f"10.8.0.{i}"
            if candidate not in used_ips:
                client_ip = candidate
                break

        if not client_ip:
            conn.close()
            raise HTTPException(500, "No free IP addresses")

        try:
            subprocess.run(
                [
                    "wg", "set", INTERFACE,
                    "peer", public_key,
                    "allowed-ips", client_ip + "/32"
                ],
                check=True
            )

            with open("/etc/wireguard/wg0.conf", "a") as f:
                f.write(
                    f"\n[Peer]\n"
                    f"PublicKey = {public_key}\n"
                    f"AllowedIPs = {client_ip}/32\n"
                )

            conn.execute(
                "INSERT INTO clients VALUES (?, ?)",
                (client_ip, public_key)
            )

            conn.execute(
                "UPDATE tokens SET used = 1 WHERE token = ?",
                (data.code,)
            )

            conn.commit()

        except Exception as e:
            conn.close()
            raise HTTPException(500, str(e))

        conn.close()

        config = f"""[Interface]
            PrivateKey = {private_key}
            Address = {client_ip}/32
            PostUp = iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE
            PostDown = iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE
            DNS = 1.1.1.1

            [Peer]
            PublicKey = {SERVER_PUBLIC_KEY}
            Endpoint = {SERVER_ENDPOINT}
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25
            """

        return {
            "success": True,
            "ip": client_ip,
            "config": config
        }


@app.get("/health")
def health():
    return {"status": "ok"}

if __name__ == "__main__":
    import sys
    import uvicorn

    host = "0.0.0.0" if sys.platform.startswith("linux") else "127.0.0.1"

    uvicorn.run(
        app,
        host=host,
        port=8000
    )