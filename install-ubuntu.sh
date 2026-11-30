#!/usr/bin/env bash
set -e

# Установщик нужно запускать от имени администратора
if [ "$EUID" -ne 0 ]; then
    echo "Запусти командой: sudo bash install-ubuntu.sh"
    exit 1
fi

# Папка проекта
APP_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "Устанавливаем необходимые программы..."

apt update
apt install -y python3 python3-venv python3-pip wireguard wireguard-tools iptables

echo "Устанавливаем Python-библиотеки..."

python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --upgrade pip
"$APP_DIR/venv/bin/pip" install fastapi uvicorn pydantic

echo "Создаём ключи WireGuard..."

mkdir -p /etc/wireguard

if [ ! -f /etc/wireguard/server.key ]; then
    umask 077
    wg genkey | tee /etc/wireguard/server.key | wg pubkey > /etc/wireguard/server.pub
fi

# Определяем сетевой интерфейс сервера
NETWORK_INTERFACE=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')

# Создаём конфигурацию WireGuard
if [ ! -f /etc/wireguard/wg0.conf ]; then
    SERVER_KEY=$(cat /etc/wireguard/server.key)

    cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = $SERVER_KEY
PostUp = iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o $NETWORK_INTERFACE -j MASQUERADE
PostDown = iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o $NETWORK_INTERFACE -j MASQUERADE
EOF

    chmod 600 /etc/wireguard/wg0.conf
fi

# Разрешаем пересылку интернет-трафика
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-weltraumvpn.conf
sysctl --system

# Создаём службу для Python API
cat > /etc/systemd/system/weltraumvpn.service <<EOF
[Unit]
Description=WeltraumVPN API
After=network.target wg-quick@wg0.service
Requires=wg-quick@wg0.service

[Service]
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/venv/bin/uvicorn server.app:app --host 127.0.0.1 --port 8000
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF

# Запускаем VPN и API
systemctl daemon-reload
systemctl enable wg-quick@wg0
systemctl restart wg-quick@wg0

systemctl enable weltraumvpn
systemctl restart weltraumvpn

echo ""
echo "SimpleVPN установлен!"
echo "API: http://127.0.0.1:8000"
echo "Публичный ключ сервера:"
cat /etc/wireguard/server.pub

echo ""
echo "Не забудь открыть UDP-порт 51820 в firewall VPS."