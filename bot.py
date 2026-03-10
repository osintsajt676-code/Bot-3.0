"""
OSINT Telegram Bot v4.0
Движок: curl_cffi (обход Cloudflare/TLS) + aiohttp fallback
"""
import subprocess, sys

# ── Автоустановка зависимостей ─────────────────────────
_DEPS = [
    "aiogram==3.13.1",
    "aiohttp==3.10.10",
    "python-dotenv==1.0.1",
    "curl_cffi==0.7.3",
    "phonenumbers==8.13.39",
    "asyncwhois==1.4.1",
]
for _p in _DEPS:
    _mod = _p.split("==")[0].replace("-", "_")
    try:
        __import__(_mod)
    except ImportError:
        print(f"[BOOT] Installing {_p}...", flush=True)
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", _p])

import asyncio, logging, re
from pathlib import Path
from aiogram import Bot, Dispatcher, Router
from aiogram.filters import Command
from aiogram.types import Message
from aiogram.fsm.storage.memory import MemoryStorage

import config
import scanner
import email_osint
import domain_osint
import ip_osint
import social_osint
import phone_osint
import fmt

Path("logs").mkdir(exist_ok=True)
Path("data").mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("logs/bot.log", encoding="utf-8"),
    ],
)
log = logging.getLogger(__name__)
router = Router()


# ── Утилита: отправить длинный текст ──────────────────
async def send_all(msg: Message, text: str):
    for chunk in fmt.split(text):
        try:
            await msg.answer(chunk, parse_mode="Markdown",
                             disable_web_page_preview=True)
        except Exception:
            await msg.answer(chunk, disable_web_page_preview=True)


# ══════════════════════════════════════════════════════
#  /start
# ══════════════════════════════════════════════════════
@router.message(Command("start"))
async def cmd_start(msg: Message):
    await msg.answer(
        "🕵 *OSINT Bot v4.0 — онлайн!*\n\n"
        "*Команди:*\n"
        "`/nick <username>` — пошук на 2000+ сайтах\n"
        "`/email <email>` — розвідка по пошті\n"
        "`/domain <domain>` — розвідка домену\n"
        "`/ip <ip>` — геолокація, ASN, загрози\n"
        "`/social <username>` — соцмережі\n"
        "`/phone <+380...>` — пошук по номеру\n"
        "`/status` — статус API ключів\n"
        "`/help` — довідка",
        parse_mode="Markdown",
    )


# ══════════════════════════════════════════════════════
#  /help
# ══════════════════════════════════════════════════════
@router.message(Command("help"))
async def cmd_help(msg: Message):
    await msg.answer(
        "🕵 *OSINT Bot v4.0 — Довідка*\n\n"
        "*Команди:*\n"
        "`/nick johndoe` — 2000+ сайтів (WMN + Sherlock + builtin)\n"
        "`/email user@gmail.com` — витоки, Gravatar, репутація\n"
        "`/domain example.com` — WHOIS, DNS, сертифікати, субдомени\n"
        "`/ip 8.8.8.8` — гео, ASN, VPN, загрози\n"
        "`/social johndoe` — GitHub, Reddit, VK, Steam, TG і ін.\n"
        "`/phone +380XXXXXXXXX` — оператор, Telegram, WhatsApp\n"
        "`/status` — показати які API ключі налаштовано\n\n"
        "*Рушій:*\n"
        "curl\\_cffi — обхід Cloudflare/TLS fingerprint\n"
        "phonenumbers — бібліотека Google\n"
        "asyncwhois — WHOIS через протокол\n\n"
        "*Опціональні API ключі (.env):*\n"
        "`NUMVERIFY_KEY` — apilayer.com\n"
        "`ABUSEIPDB_KEY` — abuseipdb.com (1000/день)\n"
        "`SHODAN_KEY` — shodan.io\n"
        "`IPINFO_TOKEN` — ipinfo.io (50k/міс)\n"
        "`WHOIS_KEY` — whoisxmlapi.com (500/міс)\n"
        "`HUNTER_KEY` — hunter.io (25/міс)\n"
        "`HIBP_KEY` — haveibeenpwned.com\n"
        "`VT_KEY` — virustotal.com (500/день)\n"
        "`INTELX_KEY` — intelx.io",
        parse_mode="Markdown",
        disable_web_page_preview=True,
    )


# ══════════════════════════════════════════════════════
#  /status — статус всіх ключів
# ══════════════════════════════════════════════════════
@router.message(Command("status"))
async def cmd_status(msg: Message):
    # curl_cffi
    try:
        from curl_cffi.requests import AsyncSession
        curl_status = "✅ встановлено"
    except ImportError:
        curl_status = "⬜ не встановлено (fallback: aiohttp)"

    try:
        import phonenumbers
        pn_status = "✅ встановлено"
    except ImportError:
        pn_status = "⬜ не встановлено"

    try:
        import asyncwhois
        aw_status = "✅ встановлено"
    except ImportError:
        aw_status = "⬜ не встановлено"

    await msg.answer(
        "⚙️ *OSINT Bot v4.0 — Статус*\n\n"
        "*Бібліотеки (обхід захисту):*\n"
        f"  curl\\_cffi: {curl_status}\n"
        f"  phonenumbers: {pn_status}\n"
        f"  asyncwhois: {aw_status}\n\n"
        "*API Ключі:*\n"
        f"{config.key_status()}\n\n"
        "💡 Ключі без ✅ — бот працює без них,\n"
        "але з ключами результати будуть кращі.\n"
        "Додай у Railway: Settings → Variables",
        parse_mode="Markdown",
    )


# ══════════════════════════════════════════════════════
#  /nick
# ══════════════════════════════════════════════════════
@router.message(Command("nick"))
async def cmd_nick(msg: Message):
    parts = msg.text.strip().split(maxsplit=1)
    if len(parts) < 2:
        await msg.answer(
            "❌ Використання: `/nick <username>`\nПриклад: `/nick johndoe`",
            parse_mode="Markdown",
        )
        return
    username = parts[1].strip().lower()
    if not re.match(r'^[a-z0-9._\-]{2,50}$', username):
        await msg.answer("❌ Username: 2–50 символів (букви, цифри, \\_ \\- \\.)")
        return

    pm = await msg.answer(
        f"🔍 Сканую `{username}`...\n"
        "⏳ Завантажую базу (WMN + Sherlock + builtin)...",
        parse_mode="Markdown",
    )
    total_ref = [0]

    async def progress(checked, total, found_count):
        total_ref[0] = total
        pct = int(checked / total * 100) if total else 0
        bar = "█" * (pct // 10) + "░" * (10 - pct // 10)
        try:
            await pm.edit_text(
                f"🔍 Сканую `{username}`...\n"
                f"[{bar}] {pct}%\n"
                f"Перевірено: {checked}/{total} | ✅ Знайдено: {found_count}",
                parse_mode="Markdown",
            )
        except Exception:
            pass

    found = await scanner.scan(username, progress)
    text  = fmt.nick(username, found, total_ref[0])
    try:
        await pm.edit_text(text, parse_mode="Markdown",
                           disable_web_page_preview=True)
    except Exception:
        pass
    for chunk in fmt.split(text)[1:]:
        await msg.answer(chunk, parse_mode="Markdown",
                         disable_web_page_preview=True)


# ══════════════════════════════════════════════════════
#  /email
# ══════════════════════════════════════════════════════
@router.message(Command("email"))
async def cmd_email(msg: Message):
    parts = msg.text.strip().split(maxsplit=1)
    if len(parts) < 2 or not re.match(
        r'^[^@\s]+@[^@\s]+\.[^@\s]+$', parts[1].strip()
    ):
        await msg.answer(
            "❌ Використання: `/email user@example.com`",
            parse_mode="Markdown",
        )
        return
    addr = parts[1].strip().lower()
    pm = await msg.answer(
        f"🔍 Email OSINT: `{addr}`...", parse_mode="Markdown"
    )
    results = await email_osint.scan(addr)
    text    = fmt.email(addr, results)
    try:
        await pm.edit_text(text, parse_mode="Markdown",
                           disable_web_page_preview=True)
    except Exception:
        pass
    for chunk in fmt.split(text)[1:]:
        await msg.answer(chunk, parse_mode="Markdown",
                         disable_web_page_preview=True)


# ══════════════════════════════════════════════════════
#  /domain
# ══════════════════════════════════════════════════════
@router.message(Command("domain"))
async def cmd_domain(msg: Message):
    parts = msg.text.strip().split(maxsplit=1)
    if len(parts) < 2:
        await msg.answer(
            "❌ Використання: `/domain example.com`",
            parse_mode="Markdown",
        )
        return
    dom = parts[1].strip().lower()
    dom = dom.replace("https://", "").replace("http://", "").split("/")[0]
    if not re.match(r'^[a-z0-9][a-z0-9\-\.]+\.[a-z]{2,}$', dom):
        await msg.answer("❌ Невірний домен.")
        return
    pm = await msg.answer(
        f"🔍 Domain OSINT: `{dom}`...", parse_mode="Markdown"
    )
    results = await domain_osint.scan(dom)
    text    = fmt.domain(dom, results)
    try:
        await pm.edit_text(text, parse_mode="Markdown",
                           disable_web_page_preview=True)
    except Exception:
        pass
    for chunk in fmt.split(text)[1:]:
        await msg.answer(chunk, parse_mode="Markdown",
                         disable_web_page_preview=True)


# ══════════════════════════════════════════════════════
#  /ip
# ══════════════════════════════════════════════════════
@router.message(Command("ip"))
async def cmd_ip(msg: Message):
    parts = msg.text.strip().split(maxsplit=1)
    if len(parts) < 2 or not re.match(
        r'^\d{1,3}(\.\d{1,3}){3}$', parts[1].strip()
    ):
        await msg.answer(
            "❌ Використання: `/ip 8.8.8.8`",
            parse_mode="Markdown",
        )
        return
    addr = parts[1].strip()
    # Блокируем приватные IP
    private = ["192.168.", "10.", "127.", "172.16.", "172.17.",
               "172.18.", "172.19.", "172.20.", "172.30.", "172.31."]
    if any(addr.startswith(p) for p in private):
        await msg.answer("⚠️ Приватний IP — публічних даних немає.")
        return
    pm = await msg.answer(
        f"🔍 IP OSINT: `{addr}`...", parse_mode="Markdown"
    )
    results = await ip_osint.scan(addr)
    text    = fmt.ip(addr, results)
    try:
        await pm.edit_text(text, parse_mode="Markdown",
                           disable_web_page_preview=True)
    except Exception:
        pass
    for chunk in fmt.split(text)[1:]:
        await msg.answer(chunk, parse_mode="Markdown",
                         disable_web_page_preview=True)


# ══════════════════════════════════════════════════════
#  /social
# ══════════════════════════════════════════════════════
@router.message(Command("social"))
async def cmd_social(msg: Message):
    parts = msg.text.strip().split(maxsplit=1)
    if len(parts) < 2:
        await msg.answer(
            "❌ Використання: `/social <username>`",
            parse_mode="Markdown",
        )
        return
    username = parts[1].strip()
    if not 2 <= len(username) <= 50:
        await msg.answer("❌ Username: 2–50 символів.")
        return
    pm = await msg.answer(
        f"🔍 Social OSINT: `{username}`...\n"
        "⏳ GitHub · GitLab · Reddit · Twitter · Instagram\n"
        "   TikTok · Telegram · VK · Steam · YouTube · Twitch · Mastodon",
        parse_mode="Markdown",
    )
    results = await social_osint.scan(username)
    text    = fmt.social(username, results)
    try:
        await pm.edit_text(text, parse_mode="Markdown",
                           disable_web_page_preview=True)
    except Exception:
        pass
    for chunk in fmt.split(text)[1:]:
        await msg.answer(chunk, parse_mode="Markdown",
                         disable_web_page_preview=True)


# ══════════════════════════════════════════════════════
#  /phone
# ══════════════════════════════════════════════════════
@router.message(Command("phone"))
async def cmd_phone(msg: Message):
    parts = msg.text.strip().split(maxsplit=1)
    if len(parts) < 2:
        await msg.answer(
            "❌ Використання: `/phone +380XXXXXXXXX`\n"
            "Формат: з кодом країни (+380, +7, +1 і т.д.)",
            parse_mode="Markdown",
        )
        return
    p = parts[1].strip()
    if not re.match(r'^\+?[\d\s\-\(\)]{7,16}$', p):
        await msg.answer(
            "❌ Невірний формат. Приклад: `/phone +380XXXXXXXXX`",
            parse_mode="Markdown",
        )
        return
    if not p.startswith("+"):
        p = "+" + p
    pm = await msg.answer(
        f"🔍 Phone OSINT: `{p}`...", parse_mode="Markdown"
    )
    results = await phone_osint.scan(p)
    text    = fmt.phone(p, results)
    try:
        await pm.edit_text(text, parse_mode="Markdown",
                           disable_web_page_preview=True)
    except Exception:
        pass
    for chunk in fmt.split(text)[1:]:
        await msg.answer(chunk, parse_mode="Markdown",
                         disable_web_page_preview=True)


# ══════════════════════════════════════════════════════
#  Запуск
# ══════════════════════════════════════════════════════
async def main():
    if not config.BOT_TOKEN:
        log.error("❌ BOT_TOKEN не задан! Добавь в Railway: Settings → Variables")
        sys.exit(1)

    # Проверяем curl_cffi
    try:
        from curl_cffi.requests import AsyncSession
        log.info("✅ curl_cffi активна — обход TLS fingerprint включён")
    except ImportError:
        log.warning("⚠️  curl_cffi не установлена — используется aiohttp")

    bot = Bot(token=config.BOT_TOKEN)
    dp  = Dispatcher(storage=MemoryStorage())
    dp.include_router(router)
    log.info("🤖 OSINT Bot v4.0 запущен!")
    await dp.start_polling(bot, skip_updates=True)


if __name__ == "__main__":
    asyncio.run(main())
