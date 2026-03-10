from typing import List, Dict


def split(text: str, n=4000) -> List[str]:
    parts = []
    while text:
        chunk = text[:n]
        nl = chunk.rfind("\n")
        if nl > n // 2:
            chunk = chunk[:nl]
        parts.append(chunk.strip())
        text = text[len(chunk):]
    return [p for p in parts if p]


def nick(username: str, found: List[Dict], total: int) -> str:
    lines = [
        "🕵 *OSINT — Username Search*",
        f"🎯 `{username}` | Сайтов: {total} | ✅ Найдено: {len(found)}",
        "",
    ]
    if not found:
        lines.append("❌ Аккаунты не найдены.")
    else:
        lines.append("*Найденные аккаунты:*")
        for f in found:
            lines.append(f"• [{f['name']}]({f['url']})")
    return "\n".join(lines)


def email(addr: str, results: List[Dict]) -> str:
    lines = ["🕵 *OSINT — Email*", f"📧 `{addr}`", ""]
    for r in results:
        if not r: continue
        src = r.get("src", "")
        if r.get("no_key"):  lines.append(f"🔑 *{src}*: нужен API ключ"); continue
        if r.get("error"):   continue

        if src == "EmailRep.io":
            susp = "⚠️ ПОДОЗРИТЕЛЬНЫЙ" if r.get("suspicious") else "✅ Норм"
            lines += ["", f"📋 *EmailRep.io* — {susp}",
                      f"  Репутация: `{r.get('reputation')}` | Ссылок: {r.get('references',0)}"]
            if r.get("breached"):   lines.append("  🔴 Утечка данных: ДА")
            if r.get("leaked"):     lines.append("  🔴 Пароли утекли: ДА")
            if r.get("disposable"): lines.append("  ⚠️ Одноразовый адрес")
            if r.get("spam"):       lines.append("  ⚠️ Спам жалобы")
            if r.get("profiles"):   lines.append(f"  🌐 Профили: {', '.join(r['profiles'][:6])}")
            if r.get("first_seen"): lines.append(f"  📅 Первый раз: {r['first_seen']}")

        elif src == "Gravatar":
            if r.get("found"):
                n = r.get("name") or "профиль"
                lines += ["", f"🟢 *Gravatar*: [{n}]({r.get('url','')})"]
                if r.get("location"): lines.append(f"  📍 {r['location']}")
                if r.get("accounts"): lines.append(f"  🌐 {', '.join(a for a in r['accounts'] if a)[:5]}")
                if r.get("bio"):      lines.append(f"  Bio: {r['bio']}")
                lines.append(f"  🖼 {r.get('avatar','')}")
            else:
                lines.append("⚪ *Gravatar*: не найден")

        elif src == "HaveIBeenPwned":
            if r.get("found"):
                lines += ["", f"🔴 *HaveIBeenPwned*: {r.get('count',0)} утечек"]
                for b in r.get("breaches", [])[:8]:
                    lines.append(f"  ⚠️ {b['name']} ({b.get('date','')}) — {b.get('pwn',0):,} записей")
            else:
                lines.append("🟢 *HaveIBeenPwned*: чист")

        elif src == "Hunter.io":
            lines += ["", f"🔍 *Hunter.io*: `{r.get('result')}` score={r.get('score',0)}"]
            if r.get("disposable"): lines.append("  ⚠️ Одноразовый")
            if r.get("webmail"):    lines.append("  ℹ️ Webmail")
            if r.get("mx"):         lines.append("  ✅ MX есть")

        elif src == "BreachDirectory":
            if r.get("found"):
                lines.append(f"🔴 *BreachDirectory*: {r.get('count','?')} записей")
            else:
                lines.append("🟢 *BreachDirectory*: чисто")

        elif src == "DNS/MX":
            lines.append(f"🌐 *DNS/MX*: {'✅' if r.get('has_mx') else '❌'} | {r.get('domain','')}")
            for rec in r.get("records", [])[:3]: lines.append(f"  → {rec[:70]}")

        elif src == "IntelX":
            lines.append(f"🔍 *IntelX*: ID: `{r.get('id','')}`")

        elif "holehe" in src.lower():
            reg = r.get("registered")
            if reg is True:    lines.append(f"🔴 *{src}*: ЗАРЕГИСТРИРОВАН")
            elif reg is False: lines.append(f"🟢 *{src}*: не найден")

    return "\n".join(lines)


def domain(dom: str, results: List[Dict]) -> str:
    lines = ["🕵 *OSINT — Domain*", f"🌐 `{dom}`", ""]
    for r in results:
        if not r: continue
        src = r.get("src", "")
        if r.get("no_key"):      lines.append(f"🔑 *{src}*: нужен API ключ"); continue
        if r.get("rate_limited"):lines.append(f"⏳ *{src}*: rate limit"); continue
        if r.get("error"):       continue

        if src == "WHOIS (asyncwhois)":
            lines += ["", "📋 *WHOIS (asyncwhois):*"]
            if r.get("registrar"):   lines.append(f"  Registrar: {r['registrar']}")
            if r.get("created"):     lines.append(f"  Created: {r['created'][:19]}")
            if r.get("expires"):     lines.append(f"  Expires: {r['expires'][:19]}")
            if r.get("updated"):     lines.append(f"  Updated: {r['updated'][:19]}")
            if r.get("nameservers"): lines.append(f"  NS: {', '.join(r['nameservers'][:3])}")
            if r.get("status"):      lines.append(f"  Status: {', '.join(r['status'][:2]) if isinstance(r['status'], list) else r['status']}")

        elif src == "WhoisXML API":
            lines += ["", "📋 *WhoisXML API:*"]
            if r.get("registrar"):       lines.append(f"  Registrar: {r['registrar']}")
            if r.get("created"):         lines.append(f"  Created: {r['created']}")
            if r.get("expires"):         lines.append(f"  Expires: {r['expires']}")
            if r.get("contact_email"):   lines.append(f"  Contact: {r['contact_email']}")
            if r.get("nameservers"):     lines.append(f"  NS: {', '.join(r['nameservers'][:3])}")

        elif src == "WHOIS (HT)":
            lines += ["", "📋 *WHOIS:*"]
            kws = ["Registrar:", "Creation Date:", "Expiry Date:", "Name Server:"]
            for line in r.get("data", "").split("\n"):
                for kw in kws:
                    if kw.lower() in line.lower() and ":" in line:
                        lines.append(f"  {line.strip()[:90]}")
                        break

        elif src == "DNS":
            lines += ["", "🔢 *DNS:*"]
            for t, vals in r.get("records", {}).items():
                for v in vals[:2]: lines.append(f"  {t}: {v[:80]}")

        elif src == "crt.sh":
            subs = r.get("subdomains", [])
            lines += ["", f"📜 *crt.sh*: {r.get('cert_count',0)} сертификатов | {len(subs)} субдоменов"]
            if r.get("issuers"): lines.append(f"  CA: {', '.join(r['issuers'][:3])}")
            for sub in subs[:20]: lines.append(f"  • {sub}")

        elif src == "Subdomains":
            hosts = r.get("hosts", [])
            lines += ["", f"🔎 *Субдомены*: {len(hosts)}"]
            for h in hosts[:20]: lines.append(f"  • {h['host']} → {h['ip']}")

        elif src == "HTTP Headers":
            lines += ["", f"🌍 *HTTP*: {r.get('status','')} | {r.get('url','')}"]
            for k, v in r.get("headers", {}).items(): lines.append(f"  {k}: {v[:70]}")

        elif src == "URLScan.io":
            lines += ["", f"🔍 *URLScan.io*: {r.get('total',0)} сканирований"]
            for sc in r.get("scans", [])[:3]:
                lines.append(f"  IP: {sc.get('ip')} | {sc.get('country')} | {sc.get('server','')}")

        elif src == "Wayback Machine":
            if r.get("available"):
                lines += ["", f"📦 *Wayback Machine*: снимок {r.get('date','')}"]
                lines.append(f"  {r.get('url','')[:100]}")

        elif src == "Robots/Sitemap":
            for fname in r.get("files", {}): lines.append(f"📄 /{fname} — найден")

        elif src == "VirusTotal":
            mal  = r.get("malicious", 0)
            flag = "🔴" if mal > 0 else "🟢"
            lines += ["", f"{flag} *VirusTotal Domain*: mal={mal} susp={r.get('suspicious',0)}"]
            if r.get("registrar"):  lines.append(f"  Registrar: {r['registrar']}")
            if r.get("categories"): lines.append(f"  Категории: {', '.join(r['categories'][:3])}")

    return "\n".join(lines)


def ip(addr: str, results: List[Dict]) -> str:
    lines = ["🕵 *OSINT — IP Intelligence*", f"🖥 `{addr}`", ""]
    for r in results:
        if not r: continue
        src = r.get("src", "")
        if r.get("no_key"):      lines.append(f"🔑 *{src}*: нужен API ключ"); continue
        if r.get("not_indexed"): lines.append("⚪ *Shodan*: не проиндексирован"); continue
        if r.get("error"):       continue

        if src == "ipinfo.io":
            lines += ["", "📍 *ipinfo.io*:"]
            lines.append(f"  🌍 {r.get('city','')}, {r.get('region','')}, {r.get('country','')}")
            lines.append(f"  🏢 {r.get('org','')}")
            lines.append(f"  🖥 Hostname: {r.get('hostname','')}")
            lines.append(f"  📌 {r.get('loc','')} | TZ: {r.get('timezone','')}")
            if r.get("bogon"): lines.append("  ⚠️ Bogon IP")

        elif src == "ip-api.com":
            p = "🔴 PROXY/VPN" if r.get("proxy")   else "✅ Чистый"
            h = " ☁️ Хостинг"  if r.get("hosting") else ""
            m = " 📱 Mobile"   if r.get("mobile")   else ""
            lines += ["", f"🗺 *ip-api.com*: {p}{h}{m}"]
            lines.append(f"  ISP: {r.get('isp','')} | ASN: {r.get('asn','')}")
            lines.append(f"  rDNS: {r.get('rdns','')} | {r.get('city','')}, {r.get('country','')} [{r.get('cc','')}]")

        elif src == "BGPView.io":
            lines += ["", f"🔗 *BGPView*: PTR: {r.get('ptr','') or 'нет'} | RIR: {r.get('rir','')}"]
            for a in r.get("asns", [])[:3]:
                lines.append(f"  AS{a.get('asn')} {a.get('name','')} [{a.get('country','')}]")

        elif src == "AlienVault OTX":
            p    = r.get("pulse_count", 0)
            flag = "🔴" if p > 0 else "🟢"
            lines += ["", f"{flag} *AlienVault OTX*: {p} угроз"]
            if r.get("tags"): lines.append(f"  Теги: {', '.join(t for t in r['tags'] if t)[:80]}")

        elif src in ("AbuseIPDB", "AbuseIPDB (free)"):
            score = r.get("score", 0)
            flag  = "🔴" if score > 50 else ("⚠️" if score > 10 else "🟢")
            lines += ["", f"{flag} *AbuseIPDB*: score {score}/100 | Жалоб: {r.get('reports',0)}"]
            lines.append(f"  ISP: {r.get('isp','')} | {r.get('country','')} {'🔴 TOR' if r.get('is_tor') else ''}")
            for lr in r.get("last_reports", [])[:2]:
                lines.append(f"  └ {lr.get('date','')} — {lr.get('comment','')[:60]}")

        elif src == "GreyNoise":
            noise = r.get("noise", False)
            cl    = r.get("classification", "")
            flag  = "🔴" if (noise and cl == "malicious") else ("⚠️" if noise else "🟢")
            lines += ["", f"{flag} *GreyNoise*: {cl or 'unknown'} | name: {r.get('name','')}"]

        elif src == "VirusTotal":
            mal  = r.get("malicious", 0)
            flag = "🔴" if mal > 0 else "🟢"
            lines += ["", f"{flag} *VirusTotal*: mal={mal} | AS: {r.get('asn','')} {r.get('as_owner','')}"]

        elif src == "Shodan":
            lines += ["", "🔍 *Shodan*:"]
            lines.append(f"  OS: {r.get('os','?')} | Org: {r.get('org','')}")
            if r.get("ports"):     lines.append(f"  Порты: {', '.join(str(p) for p in r['ports'][:15])}")
            if r.get("hostnames"): lines.append(f"  Hostnames: {', '.join(r['hostnames'][:3])}")
            if r.get("vulns"):     lines.append(f"  🔴 CVE: {', '.join(r['vulns'][:5])}")
            for svc in r.get("services", [])[:5]:
                lines.append(f"  {svc.get('port')}/{svc.get('proto','')}: {svc.get('product','')} {svc.get('version','')}")

        elif src == "Reverse DNS":
            lines += ["", f"🔄 *Reverse DNS*: {r.get('data','')}"]

        elif src == "Port Scan":
            lines += ["", "🔌 *Port Scan:*"]
            for line in r.get("data", "").split("\n"):
                if "open" in line or "PORT" in line:
                    lines.append(f"  {line.strip()[:80]}")

    return "\n".join(lines)


def social(username: str, results: List[Dict]) -> str:
    found     = [r for r in results if r.get("found") is True]
    not_found = [r for r in results if r.get("found") is False]
    lines = [
        "🕵 *OSINT — Social Networks*",
        f"🎯 `{username}` | ✅ {len(found)} | ❌ {len(not_found)}",
        "",
    ]
    for r in found:
        p   = r.get("platform", "")
        url = r.get("url", "")
        lines.append(f"🟢 *{p}*: {url}")
        if p == "GitHub":
            if r.get("name"):     lines.append(f"  👤 {r['name']}")
            if r.get("bio"):      lines.append(f"  Bio: {r['bio'][:80]}")
            if r.get("location"): lines.append(f"  📍 {r['location']}")
            if r.get("email"):    lines.append(f"  📧 {r['email']}")
            if r.get("company"):  lines.append(f"  🏢 {r['company']}")
            if r.get("blog"):     lines.append(f"  🔗 {r['blog']}")
            lines.append(f"  Repos: {r.get('repos',0)} | Followers: {r.get('followers',0)}")
            if r.get("twitter"):  lines.append(f"  🐦 @{r['twitter']}")
            if r.get("created"):  lines.append(f"  📅 {r['created']}")
            for repo in r.get("top_repos", [])[:3]:
                lines.append(f"  ⭐{repo.get('stars',0)} [{repo['name']}]({repo.get('url','')}) {repo.get('lang','') or ''}")
        elif p == "GitLab":
            if r.get("name"):     lines.append(f"  👤 {r['name']}")
            if r.get("bio"):      lines.append(f"  Bio: {r['bio'][:80]}")
            if r.get("location"): lines.append(f"  📍 {r['location']}")
        elif p == "Reddit":
            lines.append(f"  Karma: {r.get('post_karma',0)}+{r.get('comment_karma',0)}={r.get('total_karma',0)}")
            if r.get("is_mod"):   lines.append("  🛡 Mod")
            if r.get("gold"):     lines.append("  ⭐ Gold")
        elif p == "Telegram":
            if r.get("name"):        lines.append(f"  📛 {r['name']}")
            if r.get("subscribers"): lines.append(f"  👥 {r['subscribers']}")
            if r.get("description"): lines.append(f"  📝 {r['description'][:80]}")
        elif p == "Mastodon":
            if r.get("name"):      lines.append(f"  👤 {r['name']} @ {r.get('instance','')}")
            lines.append(f"  Followers: {r.get('followers',0)} | Posts: {r.get('posts',0)}")
        elif p == "Steam":
            if r.get("name"):  lines.append(f"  👤 {r['name']}")
            if r.get("level"): lines.append(f"  🎮 Level: {r['level']}")
        elif p == "YouTube":
            if r.get("name"):        lines.append(f"  👤 {r['name']}")
            if r.get("subscribers"): lines.append(f"  👥 {r['subscribers']}")
        elif p in ("Twitter/X", "TikTok"):
            if r.get("bio"):   lines.append(f"  Bio: {r.get('bio','')[:80]}")
        elif p == "VK":
            if r.get("name"): lines.append(f"  👤 {r['name']}")
            if r.get("desc"): lines.append(f"  📝 {r['desc'][:60]}")
        lines.append("")
    if not_found:
        lines.append(f"*Не найден:* {', '.join(r.get('platform','') for r in not_found)}")
    return "\n".join(lines)


def phone(number: str, results: List[Dict]) -> str:
    lines = ["🕵 *OSINT — Phone*", f"📱 `{number}`", ""]
    for r in results:
        if not r: continue
        src = r.get("src", "")
        if r.get("no_key"):  lines.append(f"🔑 *{src}*: нужен API ключ"); continue
        if r.get("no_lib"):  lines.append(f"📦 *{src}*: библиотека не установлена"); continue
        if r.get("error"):   continue

        if src == "phonenumbers (Google)":
            valid = r.get("valid")
            flag  = "✅" if valid else "❌"
            lines += ["", f"{flag} *phonenumbers (Google)*:"]
            lines.append(f"  Формат: {r.get('international','')}")
            lines.append(f"  Тип линии: {r.get('number_type','')}")
            if r.get("country"):    lines.append(f"  🌍 Страна: {r['country']}")
            if r.get("carrier"):    lines.append(f"  📡 Оператор: {r['carrier']}")
            if r.get("timezones"):  lines.append(f"  🕐 TZ: {', '.join(r['timezones'][:2])}")

        elif src == "NumVerify":
            lines += ["", f"📞 *NumVerify*:"]
            if r.get("country"):      lines.append(f"  🌍 {r['country']}")
            if r.get("location"):     lines.append(f"  📍 {r['location']}")
            if r.get("carrier"):      lines.append(f"  📡 {r['carrier']}")
            if r.get("line_type"):    lines.append(f"  Тип: {r['line_type']}")

        elif src == "Telegram (Fragment)":
            free   = r.get("phone_free")
            status = "🟢 Свободен" if free else "🔴 Занят (зарегистрирован)"
            lines += ["", f"✈️ *Telegram*: {status}"]
            if r.get("price_ton"): lines.append(f"  💎 {r['price_ton']} TON")
            lines.append(f"  🔗 {r.get('url','')}")

        elif src == "WhatsApp":
            lines += ["", f"💬 *WhatsApp*: {r.get('url','')}"]
            lines.append(f"  ℹ️ {r.get('note','')}")

        elif src == "Viber":
            lines += ["", f"📲 *Viber*: {r.get('url','')}"]
            lines.append(f"  ℹ️ {r.get('note','')}")

        elif src == "Prefix DB":
            lines.append(f"📡 *Оператор (prefix)*: {r.get('carrier_guess','')} ({r.get('prefix','')})")

        elif src == "Country Prefix":
            lines.append(f"🌍 *Страна (prefix)*: {r.get('country','')}")

    return "\n".join(lines)
