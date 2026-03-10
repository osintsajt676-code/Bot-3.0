import asyncio, hashlib, aiohttp, re
import config

def _s():
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=False),
        timeout=aiohttp.ClientTimeout(total=config.TIMEOUT),
    )

async def scan(email: str) -> list:
    async with _s() as s:
        results = await asyncio.gather(
            _emailrep(s, email),
            _gravatar(s, email),
            _hibp(s, email),
            _hunter(s, email),
            _breach_dir(s, email),
            _dns_mx(s, email),
            _intelx(s, email),
            _tw_holehe(s, email),
            _gh_holehe(s, email),
            return_exceptions=False,
        )
    return [r for r in results if r]


async def _emailrep(s, email):
    try:
        async with s.get(
            f"https://emailrep.io/{email}",
            headers={"User-Agent": "osint-bot"},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                dt = d.get("details", {})
                return {
                    "src":        "EmailRep.io",
                    "reputation": d.get("reputation"),
                    "suspicious": d.get("suspicious", False),
                    "references": d.get("references", 0),
                    "breached":   dt.get("data_breach", False),
                    "leaked":     dt.get("credentials_leaked", False),
                    "disposable": dt.get("disposable", False),
                    "spam":       dt.get("spam", False),
                    "free":       dt.get("free_provider", False),
                    "profiles":   dt.get("profiles", []),
                    "first_seen": dt.get("first_seen", ""),
                    "last_seen":  dt.get("last_seen", ""),
                }
    except Exception as e:
        return {"src": "EmailRep.io", "error": str(e)}


async def _gravatar(s, email):
    try:
        h = hashlib.md5(email.strip().lower().encode()).hexdigest()
        async with s.get(
            f"https://www.gravatar.com/{h}.json", proxy=config.PROXY
        ) as r:
            if r.status == 200:
                e = (await r.json(content_type=None)).get("entry", [{}])[0]
                return {
                    "src":      "Gravatar",
                    "found":    True,
                    "name":     e.get("displayName", ""),
                    "url":      e.get("profileUrl", ""),
                    "avatar":   f"https://www.gravatar.com/avatar/{h}?s=200",
                    "accounts": [a.get("shortname") for a in e.get("accounts", [])],
                    "bio":      e.get("aboutMe", "")[:120],
                    "location": e.get("currentLocation", ""),
                }
            return {"src": "Gravatar", "found": False}
    except Exception as e:
        return {"src": "Gravatar", "error": str(e)}


async def _hibp(s, email):
    if not config.HIBP_KEY:
        return {"src": "HaveIBeenPwned", "no_key": True}
    try:
        async with s.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            headers={"hibp-api-key": config.HIBP_KEY, "User-Agent": "osint-bot"},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                return {
                    "src":     "HaveIBeenPwned",
                    "found":   True,
                    "count":   len(d),
                    "breaches": [{"name": b["Name"],
                                  "date": b.get("BreachDate", ""),
                                  "pwn":  b.get("PwnCount", 0)} for b in d],
                }
            if r.status == 404:
                return {"src": "HaveIBeenPwned", "found": False}
    except Exception as e:
        return {"src": "HaveIBeenPwned", "error": str(e)}


async def _hunter(s, email):
    if not config.HUNTER_KEY:
        return {"src": "Hunter.io", "no_key": True}
    try:
        async with s.get(
            "https://api.hunter.io/v2/email-verifier",
            params={"email": email, "api_key": config.HUNTER_KEY},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = (await r.json(content_type=None)).get("data", {})
                return {
                    "src":        "Hunter.io",
                    "result":     d.get("result", ""),
                    "score":      d.get("score", 0),
                    "disposable": d.get("disposable", False),
                    "webmail":    d.get("webmail", False),
                    "mx":         d.get("mx_records", False),
                }
    except Exception as e:
        return {"src": "Hunter.io", "error": str(e)}


async def _breach_dir(s, email):
    try:
        async with s.get(
            "https://breachdirectory.org/api",
            params={"func": "auto", "term": email},
            headers={"User-Agent": "Mozilla/5.0",
                     "Referer":    "https://breachdirectory.org/"},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                if d.get("found"):
                    return {"src": "BreachDirectory", "found": True,
                            "count": d.get("result", {}).get("count", 0)}
                return {"src": "BreachDirectory", "found": False}
    except Exception as e:
        return {"src": "BreachDirectory", "error": str(e)}


async def _dns_mx(s, email):
    try:
        domain = email.split("@")[-1]
        async with s.get(
            f"https://dns.google/resolve?name={domain}&type=MX",
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d    = await r.json(content_type=None)
                recs = [a.get("data", "") for a in d.get("Answer", [])]
                return {"src": "DNS/MX", "domain": domain,
                        "has_mx": bool(recs), "records": recs[:5]}
    except Exception as e:
        return {"src": "DNS/MX", "error": str(e)}


async def _intelx(s, email):
    if not config.INTELX_KEY:
        return {"src": "IntelX", "no_key": True}
    try:
        async with s.post(
            "https://2.intelx.io/intelligent/search",
            json={"term": email, "maxresults": 5, "timeout": 5,
                  "sort": 2, "media": 0, "terminate": []},
            headers={"x-key": config.INTELX_KEY},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                return {"src": "IntelX", "id": d.get("id", "")}
    except Exception as e:
        return {"src": "IntelX", "error": str(e)}


async def _tw_holehe(s, email):
    try:
        async with s.get(
            "https://api.twitter.com/i/users/email_available.json",
            params={"email": email},
            headers={"User-Agent": config.UA},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                return {"src": "Twitter (holehe)", "registered": not d.get("valid", True)}
    except Exception:
        return None


async def _gh_holehe(s, email):
    try:
        async with s.post(
            "https://github.com/password_reset",
            data={"email": email},
            headers={"User-Agent": config.UA,
                     "Referer":    "https://github.com/password_reset"},
            proxy=config.PROXY,
        ) as r:
            txt = await r.text()
            return {"src": "GitHub (holehe)",
                    "registered": "we found" in txt.lower()}
    except Exception:
        return None
