import asyncio, aiohttp, re
import config

try:
    import asyncwhois
    ASYNCWHOIS_OK = True
except ImportError:
    ASYNCWHOIS_OK = False

def _s():
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=False),
        timeout=aiohttp.ClientTimeout(total=config.TIMEOUT),
    )

async def scan(domain: str) -> list:
    async with _s() as s:
        results = await asyncio.gather(
            _whois_asyncwhois(domain),
            _whois_xmlapi(s, domain),
            _whois_ht(s, domain),
            _dns(s, domain),
            _crtsh(s, domain),
            _subdomains(s, domain),
            _headers(s, domain),
            _urlscan(s, domain),
            _wayback(s, domain),
            _robots(s, domain),
            _virustotal_domain(s, domain),
            return_exceptions=False,
        )
    return [r for r in results if r]


async def _whois_asyncwhois(domain):
    """asyncwhois — самый точный WHOIS через стандартный протокол."""
    if not ASYNCWHOIS_OK:
        return None
    try:
        result = await asyncwhois.aio_whois_domain(domain)
        q = result.query_output or ""
        p = result.parser_output or {}
        return {
            "src":       "WHOIS (asyncwhois)",
            "raw":       q[:2000],
            "registrar": p.get("registrar", ""),
            "created":   str(p.get("created", "")),
            "expires":   str(p.get("expires", "")),
            "updated":   str(p.get("updated", "")),
            "status":    p.get("status", []),
            "nameservers": p.get("name_servers", []),
        }
    except Exception as e:
        return {"src": "WHOIS (asyncwhois)", "error": str(e)}


async def _whois_xmlapi(s, domain):
    """WhoisXML API — 500 запросов/мес бесплатно."""
    if not config.WHOIS_KEY:
        return {"src": "WhoisXML API", "no_key": True}
    try:
        async with s.get(
            "https://www.whoisxmlapi.com/whoisserver/WhoisService",
            params={
                "apiKey":        config.WHOIS_KEY,
                "domainName":    domain,
                "outputFormat":  "JSON",
                "da":            "2",
            },
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d  = await r.json(content_type=None)
                wr = d.get("WhoisRecord", {})
                ri = wr.get("registrarInfo", {})
                ci = wr.get("registryData", {})
                return {
                    "src":         "WhoisXML API",
                    "registrar":   ri.get("name", ""),
                    "created":     ci.get("createdDateNormalized", ""),
                    "expires":     ci.get("expiresDateNormalized", ""),
                    "updated":     ci.get("updatedDateNormalized", ""),
                    "status":      wr.get("status", ""),
                    "nameservers": [ns.get("name", "") for ns in wr.get("nameServers", {}).get("nameServer", [])[:4]],
                    "contact_email": wr.get("contactEmail", ""),
                }
    except Exception as e:
        return {"src": "WhoisXML API", "error": str(e)}


async def _whois_ht(s, domain):
    """HackerTarget WHOIS — fallback бесплатный."""
    try:
        async with s.get(
            f"https://api.hackertarget.com/whois/?q={domain}",
            headers=config.HEADERS, proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                return {"src": "WHOIS (HT)", "data": await r.text()}
    except Exception as e:
        return {"src": "WHOIS (HT)", "error": str(e)}


async def _dns(s, domain):
    records = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]:
        try:
            async with s.get(
                f"https://dns.google/resolve?name={domain}&type={rtype}",
                proxy=config.PROXY,
            ) as r:
                if r.status == 200:
                    d   = await r.json(content_type=None)
                    ans = [a.get("data", "") for a in d.get("Answer", [])]
                    if ans:
                        records[rtype] = ans
        except Exception:
            pass
    return {"src": "DNS", "records": records} if records else None


async def _crtsh(s, domain):
    try:
        async with s.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            proxy=config.PROXY,
            timeout=aiohttp.ClientTimeout(total=25),
        ) as r:
            if r.status == 200:
                data = await r.json(content_type=None)
                subs, issuers = set(), set()
                for c in data[:400]:
                    for n in c.get("name_value", "").split("\n"):
                        n = n.strip().lstrip("*.")
                        if domain in n:
                            subs.add(n)
                    m = re.search(r"CN=([^,]+)", c.get("issuer_name", ""))
                    if m:
                        issuers.add(m.group(1))
                return {"src": "crt.sh",
                        "cert_count": len(data),
                        "subdomains": sorted(subs)[:60],
                        "issuers":    list(issuers)[:5]}
    except Exception as e:
        return {"src": "crt.sh", "error": str(e)}


async def _subdomains(s, domain):
    try:
        async with s.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            headers=config.HEADERS, proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                txt = await r.text()
                if "error" in txt.lower() or "API count" in txt:
                    return {"src": "Subdomains", "rate_limited": True}
                lines = [l.split(",") for l in txt.strip().split("\n") if "," in l]
                return {"src": "Subdomains",
                        "hosts": [{"host": l[0], "ip": l[1]} for l in lines[:50]]}
    except Exception as e:
        return {"src": "Subdomains", "error": str(e)}


async def _headers(s, domain):
    try:
        async with s.get(
            f"https://{domain}", headers=config.HEADERS,
            proxy=config.PROXY, allow_redirects=True,
        ) as r:
            keys = ["Server", "X-Powered-By", "X-Generator", "CF-Ray",
                    "X-CDN", "Via", "X-Varnish", "X-Frame-Options",
                    "Strict-Transport-Security", "Content-Security-Policy",
                    "X-WP-Version", "X-Drupal-Cache", "X-AspNet-Version"]
            hdrs = {k: v for k, v in r.headers.items() if k in keys}
            return {"src": "HTTP Headers", "status": r.status,
                    "url": str(r.url)[:120], "headers": hdrs}
    except Exception as e:
        return {"src": "HTTP Headers", "error": str(e)}


async def _urlscan(s, domain):
    try:
        async with s.get(
            f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=5",
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d     = await r.json(content_type=None)
                scans = [{"ip":      x.get("page", {}).get("ip", ""),
                          "country": x.get("page", {}).get("country", ""),
                          "server":  x.get("page", {}).get("server", "")}
                         for x in d.get("results", [])]
                return {"src": "URLScan.io", "total": d.get("total", 0), "scans": scans}
    except Exception as e:
        return {"src": "URLScan.io", "error": str(e)}


async def _wayback(s, domain):
    try:
        async with s.get(
            f"https://archive.org/wayback/available?url={domain}",
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d    = await r.json(content_type=None)
                snap = d.get("archived_snapshots", {}).get("closest", {})
                if snap:
                    ts = snap.get("timestamp", "")
                    return {"src": "Wayback Machine",
                            "available": snap.get("available"),
                            "url":  snap.get("url", ""),
                            "date": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts}
    except Exception as e:
        return {"src": "Wayback Machine", "error": str(e)}


async def _robots(s, domain):
    found = {}
    for path in ["robots.txt", "sitemap.xml", ".well-known/security.txt",
                 ".well-known/assetlinks.json", "crossdomain.xml", "humans.txt"]:
        try:
            async with s.get(f"https://{domain}/{path}", proxy=config.PROXY,
                             allow_redirects=False) as r:
                if r.status == 200:
                    found[path] = (await r.text())[:500]
        except Exception:
            pass
    return {"src": "Robots/Sitemap", "files": found} if found else None


async def _virustotal_domain(s, domain):
    """VirusTotal анализ домена — 500/день бесплатно с ключом."""
    if not config.VT_KEY:
        return {"src": "VirusTotal Domain", "no_key": True}
    try:
        async with s.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": config.VT_KEY},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d     = (await r.json(content_type=None)).get("data", {})
                attrs = d.get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                cats  = attrs.get("categories", {})
                return {
                    "src":        "VirusTotal",
                    "malicious":  stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless":   stats.get("harmless", 0),
                    "rep_score":  attrs.get("reputation", 0),
                    "categories": list(cats.values())[:5],
                    "registrar":  attrs.get("registrar", ""),
                    "created":    attrs.get("creation_date", ""),
                }
    except Exception as e:
        return {"src": "VirusTotal", "error": str(e)}
