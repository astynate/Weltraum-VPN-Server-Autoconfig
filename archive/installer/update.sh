#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run as root"; exit 1; fi
cd /opt/simplevpn
git pull --ff-only
./venv/bin/pip install -r requirements.txt
systemctl restart simplevpn-api simplevpn-bot
echo "SimpleVPN updated."
