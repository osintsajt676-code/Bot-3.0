import asyncio, aiohttp
import config

try:
    from ipwhois import IPWhois
    IPWHOIS_OK = True
except ImportError:
    IPWHOIS_OK = False

def _s():
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=False),
        timeout=aiohttp.ClientTimeout(total=config.TIMEOUT),
    )

async def scan(ip: str) -> list:
    async with _s() as s:
        results = await asyncio.gather(
            _ipinfo(s, ip),
            _ip_api(s, ip),
            _bgpview(s, ip),
            _otx(s, ip),
            _shodan(s, ip),
            _abuseipdb(s, ip),
            _greynoise(s, ip),
            _virustotal_ip(s, ip),
            _rdns(s, ip),
            _portscan(s, ip),
            return_exceptions=False,
        )
    return [r for r in results if r]


async def _ipinfo(s, ip):
    try:
        url = f"https://ipinfo.io/{ip}/json"
        if config.IPINFO_TOKEN:
            url += f"?token={config.IPINFO_TOKEN}"
        async with s.get(url, headers=config.HEADERS, proxy=config.PROXY) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                return {"src": "ipinfo.io",
                        "ip": d.get("ip"), "hostname": d.get("hostname"),
                        "city": d.get("city"), "region": d.get("region"),
                        "country": d.get("country"), "loc": d.get("loc"),
                        "org": d.get("org"), "timezone": d.get("timezone"),
                        "postal": d.get("postal"), "bogon": d.get("bogon", False)}
    except Exception as e:
        return {"src": "ipinfo.io", "error": str(e)}


async def _ip_api(s, ip):
    try:
        fields = ("status,country,countryCode,regionName,city,zip,"
                  "lat,lon,isp,org,as,asname,reverse,mobile,proxy,hosting,query")
        async with s.get(
            f"http://ip-api.com/json/{ip}?fields={fields}",
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                return {"src": "ip-api.com",
                        "country": d.get("country"), "cc": d.get("countryCode"),
                        "region": d.get("regionName"), "city": d.get("city"),
                        "lat": d.get("lat"), "lon": d.get("lon"),
                        "isp": d.get("isp"), "org": d.get("org"),
                        "asn": d.get("as"), "asname": d.get("asname"),
                        "rdns": d.get("reverse"),
                        "proxy": d.get("proxy", False),
                        "hosting": d.get("hosting", False),
                        "mobile": d.get("mobile", False)}
    except Exception as e:
        return {"src": "ip-api.com", "error": str(e)}


async def _bgpview(s, ip):
    try:
        async with s.get(f"https://api.bgpview.io/ip/{ip}", proxy=config.PROXY) as r:
            if r.status == 200:
                d    = (await r.json(content_type=None)).get("data", {})
                asns = []
                for px in d.get("prefixes", [])[:4]:
                    for a in px.get("asns", []):
                        asns.append({"asn": a.get("asn"), "name": a.get("name"),
                                     "country": a.get("country_code"),
                                     "desc": a.get("description", "")[:60]})
                rir = d.get("rir_allocation", {})
                return {"src": "BGPView.io",
                        "ptr": d.get("ptr_record", ""),
                        "asns": asns,
                        "rir": rir.get("rir_name", ""),
                        "prefix": rir.get("prefix", "")}
    except Exception as e:
        return {"src": "BGPView.io", "error": str(e)}


async def _otx(s, ip):
    try:
        async with s.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d      = await r.json(content_type=None)
                pulses = d.get("pulse_info", {}).get("pulses", [])
                return {"src": "AlienVault OTX",
                        "pulse_count": d.get("pulse_info", {}).get("count", 0),
                        "reputation":  d.get("reputation", 0),
                        "country":     d.get("country_name", ""),
                        "asn":         d.get("asn", ""),
                        "tags":        [p.get("name") for p in pulses[:5]]}
    except Exception as e:
        return {"src": "AlienVault OTX", "error": str(e)}


async def _shodan(s, ip):
    if not config.SHODAN_KEY:
        return {"src": "Shodan", "no_key": True}
    try:
        async with s.get(
            f"https://api.shodan.io/shodan/host/{ip}?key={config.SHODAN_KEY}",
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                return {"src": "Shodan",
                        "os": d.get("os"), "org": d.get("org"), "isp": d.get("isp"),
                        "ports": d.get("ports", []),
                        "hostnames": d.get("hostnames", []),
                        "vulns": list(d.get("vulns", {}).keys())[:10],
                        "country": d.get("country_name"), "city": d.get("city"),
                        "tags": d.get("tags", []),
                        "services": [{"port": b.get("port"), "proto": b.get("transport"),
                                      "product": b.get("product", ""),
                                      "version": b.get("version", "")}
                                     for b in d.get("data", [])[:8]]}
            if r.status == 404:
                return {"src": "Shodan", "not_indexed": True}
    except Exception as e:
        return {"src": "Shodan", "error": str(e)}


async def _abuseipdb(s, ip):
    """AbuseIPDB — 1000 запросов/день бесплатно с ключом."""
    if not config.ABUSEIPDB_KEY:
        # Попытка без ключа
        try:
            async with s.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": "free", "Accept": "application/json"},
                proxy=config.PROXY,
            ) as r:
                if r.status == 200:
                    d = (await r.json(content_type=None)).get("data", {})
                    return {"src": "AbuseIPDB (free)",
                            "score": d.get("abuseConfidenceScore", 0),
                            "reports": d.get("totalReports", 0),
                            "country": d.get("countryCode", ""),
                            "isp": d.get("isp", ""),
                            "is_tor": d.get("isTor", False)}
        except Exception:
            pass
        return {"src": "AbuseIPDB", "no_key": True}

    try:
        async with s.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            headers={"Key": config.ABUSEIPDB_KEY, "Accept": "application/json"},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = (await r.json(content_type=None)).get("data", {})
                reports = d.get("reports", [])
                return {"src": "AbuseIPDB",
                        "score":    d.get("abuseConfidenceScore", 0),
                        "reports":  d.get("totalReports", 0),
                        "country":  d.get("countryCode", ""),
                        "isp":      d.get("isp", ""),
                        "domain":   d.get("domain", ""),
                        "is_tor":   d.get("isTor", False),
                        "is_white": d.get("isWhitelisted", False),
                        "last_reports": [{"comment": r.get("comment", "")[:80],
                                          "date":    r.get("reportedAt", "")[:10]}
                                         for r in reports[:3]]}
    except Exception as e:
        return {"src": "AbuseIPDB", "error": str(e)}


async def _greynoise(s, ip):
    try:
        async with s.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={"key": "community", **config.HEADERS},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                return {"src": "GreyNoise",
                        "noise":          d.get("noise", False),
                        "riot":           d.get("riot", False),
                        "classification": d.get("classification", ""),
                        "name":           d.get("name", ""),
                        "link":           d.get("link", "")}
    except Exception:
        return None


async def _virustotal_ip(s, ip):
    """VirusTotal IP — 500/день с ключом."""
    if not config.VT_KEY:
        return {"src": "VirusTotal", "no_key": True}
    try:
        async with s.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": config.VT_KEY},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d     = (await r.json(content_type=None)).get("data", {})
                attrs = d.get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                return {"src": "VirusTotal",
                        "malicious":  stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless":   stats.get("harmless", 0),
                        "country":    attrs.get("country", ""),
                        "asn":        attrs.get("asn", 0),
                        "as_owner":   attrs.get("as_owner", ""),
                        "rep_score":  attrs.get("reputation", 0)}
    except Exception as e:
        return {"src": "VirusTotal", "error": str(e)}


async def _rdns(s, ip):
    try:
        async with s.get(
            f"https://api.hackertarget.com/reversedns/?q={ip}",
            headers=config.HEADERS, proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                return {"src": "Reverse DNS", "data": (await r.text()).strip()}
    except Exception as e:
        return {"src": "Reverse DNS", "error": str(e)}


async def _portscan(s, ip):
    try:
        async with s.get(
            f"https://api.hackertarget.com/nmap/?q={ip}",
            headers=config.HEADERS, proxy=config.PROXY,
            timeout=aiohttp.ClientTimeout(total=30),
        ) as r:
            if r.status == 200:
                txt = await r.text()
                if "error" not in txt.lower() and "API count" not in txt:
                    return {"src": "Port Scan", "data": txt[:1500]}
    except Exception as e:
        return {"src": "Port Scan", "error": str(e)}
