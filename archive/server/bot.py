import os
import logging
import requests
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

API = os.environ.get("WELTRAUM_VPN_API", "http://127.0.0.1:8000")
TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
ADMIN_IDS = {int(x.strip()) for x in os.environ["TELEGRAM_ADMIN_IDS"].split(",") if x.strip()}
ADMIN_TOKEN = os.environ["WELTRAUM_VPN_ADMIN_TOKEN"]

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("simplevpn-bot")


def allowed(update: Update) -> bool:
    return bool(update.effective_user and update.effective_user.id in ADMIN_IDS)


async def deny(update):
    await update.effective_message.reply_text("Access denied.")


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return await deny(update)
    await update.message.reply_text(
        "WeltraumVPN Manager\n"
        "/status — server status\n"
        "/users — configured VPN peers\n"
        "/issue — create one-time connection code\n"
        "/revoke IP — revoke a peer"
    )


async def status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return await deny(update)
    try:
        r = requests.get(f"{API}/admin/status", headers={"Authorization": ADMIN_TOKEN}, timeout=8)
        r.raise_for_status()
        d = r.json()
        await update.message.reply_text(
            f"Interface: {d['interface']}\nConfigured peers: {d['configured_peers']}\n"
            f"WireGuard peer rows: {d['wireguard_peer_rows']}"
        )
    except Exception as e:
        await update.message.reply_text(f"API error: {e}")


async def users(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return await deny(update)
    try:
        r = requests.get(f"{API}/admin/peers", headers={"Authorization": ADMIN_TOKEN}, timeout=8)
        r.raise_for_status()
        rows = r.json()
        if not rows:
            return await update.message.reply_text("No VPN peers.")
        lines = [f"{x['ip']} — {x['label']} — {x['public_key'][:12]}…" for x in rows]
        await update.message.reply_text("\n".join(lines))
    except Exception as e:
        await update.message.reply_text(f"API error: {e}")


async def issue(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return await deny(update)
    try:
        r = requests.post(f"{API}/admin/tokens", headers={"Authorization": ADMIN_TOKEN}, timeout=8)
        r.raise_for_status()
        d = r.json()
        await update.message.reply_text(
            f"One-time code (valid {d['expires_in']} sec):\n{d['connection_code']}"
        )
    except Exception as e:
        await update.message.reply_text(f"API error: {e}")


async def revoke(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return await deny(update)
    if len(context.args) != 1:
        return await update.message.reply_text("Usage: /revoke 10.77.0.2")
    try:
        r = requests.delete(
            f"{API}/admin/peers/{context.args[0]}",
            headers={"Authorization": ADMIN_TOKEN}, timeout=8
        )
        r.raise_for_status()
        await update.message.reply_text("Peer revoked.")
    except Exception as e:
        await update.message.reply_text(f"API error: {e}")


def main():
    app = Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("status", status))
    app.add_handler(CommandHandler("users", users))
    app.add_handler(CommandHandler("issue", issue))
    app.add_handler(CommandHandler("revoke", revoke))
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()