import os
try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

# ── Бот ────────────────────────────────────────
BOT_TOKEN     = os.getenv("BOT_TOKEN", "")

# ── Phone ──────────────────────────────────────
NUMVERIFY_KEY = os.getenv("NUMVERIFY_KEY", "")

# ── IP ─────────────────────────────────────────
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")
SHODAN_KEY    = os.getenv("SHODAN_KEY", "")
IPINFO_TOKEN  = os.getenv("IPINFO_TOKEN", "")

# ── Domain ─────────────────────────────────────
WHOIS_KEY     = os.getenv("WHOIS_KEY", "")

# ── Email ──────────────────────────────────────
HUNTER_KEY    = os.getenv("HUNTER_KEY", "")
HIBP_KEY      = os.getenv("HIBP_KEY", "")

# ── Files / Scan ───────────────────────────────
VT_KEY        = os.getenv("VT_KEY", "")

# ── Intel ──────────────────────────────────────
INTELX_KEY    = os.getenv("INTELX_KEY", "")

# ── Proxy ──────────────────────────────────────
PROXY         = os.getenv("PROXY_URL") or None

# ── HTTP ───────────────────────────────────────
TIMEOUT       = 15
TASKS         = 50
UA            = "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0"
HEADERS       = {
    "User-Agent":      UA,
    "Accept-Language": "en-US,en;q=0.5",
    "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Encoding": "gzip, deflate, br",
    "DNT":             "1",
    "Connection":      "keep-alive",
}

# ── Статус ключей для /status ──────────────────
def key_status() -> str:
    keys = {
        "NUMVERIFY":  NUMVERIFY_KEY,
        "ABUSEIPDB":  ABUSEIPDB_KEY,
        "SHODAN":     SHODAN_KEY,
        "IPINFO":     IPINFO_TOKEN,
        "WHOIS XML":  WHOIS_KEY,
        "HUNTER":     HUNTER_KEY,
        "HIBP":       HIBP_KEY,
        "VIRUSTOTAL": VT_KEY,
        "INTELX":     INTELX_KEY,
    }
    lines = []
    for name, val in keys.items():
        icon = "✅" if val else "⬜"
        lines.append(f"  {icon} {name}")
    return "\n".join(lines)
