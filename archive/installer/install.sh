#!/usr/bin/env bash
set -euo pipefail

REPO="${SIMPLEVPN_REPO:-https://github.com/astynate/Weltraum-VPN-Server-Autoconfig}"
BRANCH="${SIMPLEVPN_BRANCH:-main}"
INSTALL_DIR="/opt/simplevpn"
ENV_FILE="/etc/simplevpn/simplevpn.env"

if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: curl ... | sudo bash"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y git python3 python3-venv python3-pip wireguard wireguard-tools iptables curl openssl

mkdir -p "$INSTALL_DIR" /etc/simplevpn /etc/wireguard
if [[ -d "$INSTALL_DIR/.git" ]]; then
  git -C "$INSTALL_DIR" fetch origin "$BRANCH"
  git -C "$INSTALL_DIR" reset --hard "origin/$BRANCH"
else
  git clone --branch "$BRANCH" "$REPO" "$INSTALL_DIR"
fi

python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt"

if [[ ! -f "$ENV_FILE" ]]; then
  install -m 600 "$INSTALL_DIR/.env.example" "$ENV_FILE"
  sed -i "s|CHANGE_TO_A_LONG_RANDOM_SECRET|$(openssl rand -hex 32)|" "$ENV_FILE"
  sed -i "s|CHANGE_TO_ANOTHER_LONG_RANDOM_SECRET|$(openssl rand -hex 32)|" "$ENV_FILE"
  echo
  echo "Created $ENV_FILE. Edit VPN_ENDPOINT, TELEGRAM_BOT_TOKEN and TELEGRAM_ADMIN_IDS."
fi

if [[ ! -f /etc/wireguard/server.key ]]; then
  umask 077
  wg genkey | tee /etc/wireguard/server.key | wg pubkey > /etc/wireguard/server.pub
fi

if [[ ! -f /etc/wireguard/wg0.conf ]]; then
  SERVER_PRIV="$(cat /etc/wireguard/server.key)"
  IFACE="$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
  cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.77.0.1/24
ListenPort = 51820
PrivateKey = ${SERVER_PRIV}
EOF
  if [[ -n "$IFACE" ]]; then
    cat >> /etc/wireguard/wg0.conf <<EOF
PostUp = iptables -t nat -A POSTROUTING -s 10.77.0.0/24 -o ${IFACE} -j MASQUERADE
PostDown = iptables -t nat -D POSTROUTING -s 10.77.0.0/24 -o ${IFACE} -j MASQUERADE
EOF
  fi
  chmod 600 /etc/wireguard/wg0.conf
fi

cat >/etc/sysctl.d/99-weltraumvpn.conf <<EOF
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
EOF
sysctl --system >/dev/null

cat >/etc/systemd/system/weltraumvpn-api.service <<EOF
[Unit]
Description=WeltraumVPN API
After=network-online.target wg-quick@wg0.service
Wants=network-online.target
Requires=wg-quick@wg0.service

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${INSTALL_DIR}/venv/bin/uvicorn server.app:app --host 127.0.0.1 --port 8000
Restart=on-failure
User=root
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/weltraumvpn-bot.service <<EOF
[Unit]
Description=WeltraumVPN Telegram Manager
After=network-online.target weltraumvpn-api.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${INSTALL_DIR}/venv/bin/python ${INSTALL_DIR}/server/bot.py
Restart=on-failure
User=root

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable wg-quick@wg0
systemctl restart wg-quick@wg0
systemctl enable simplevpn-api simplevpn-bot
systemctl restart simplevpn-api

echo
echo "WeltraumVPN installed."
echo "1) Edit $ENV_FILE and set VPN_ENDPOINT, TELEGRAM_BOT_TOKEN, TELEGRAM_ADMIN_IDS."
echo "2) Then run: systemctl restart simplevpn-api simplevpn-bot"
echo "3) Open UDP 51820 in your VPS firewall/security group."
echo "4) API is bound to localhost; put HTTPS reverse proxy in front before public exposure."