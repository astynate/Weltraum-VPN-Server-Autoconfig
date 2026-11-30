import argparse
import base64
import os
import platform
import secrets
import subprocess
import sys
import urllib.request
import json
from pathlib import Path

def call_api(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=20) as response:
        return json.loads(response.read())

def main():
    p = argparse.ArgumentParser(description="SimpleVPN WireGuard client enrollment")
    p.add_argument("--server", required=True, help="https://vpn.example.com")
    p.add_argument("--security-code", help="Shared security code")
    p.add_argument("--token", help="One-time code issued by administrator")
    p.add_argument("--name", default=platform.node())
    p.add_argument("--output", default="simplevpn.conf")
    args = p.parse_args()

    if not args.token:
        code = args.security_code or input("Security code: ")
        result = call_api(args.server.rstrip("/") + "/request", {"security_code": code})
        args.token = result["connection_code"]

    private = subprocess.check_output(["wg", "genkey"], text=True).strip()
    public = subprocess.check_output(["wg", "pubkey"], input=private, text=True).strip()
    result = call_api(args.server.rstrip("/") + "/connect", {
        "code": args.token, "public_key": public
    })

    config = result["config"].replace(
        "# Insert the locally generated private key here",
        f"PrivateKey = {private}"
    )
    Path(args.output).write_text(config, encoding="utf-8")
    try:
        os.chmod(args.output, 0o600)
    except OSError:
        pass
    print(f"Configuration saved to {args.output}")
    print(f"Assigned VPN address: {result['ip']}")
    print("Import this file into the WireGuard app. Keep it private.")

if __name__ == "__main__":
    main()
