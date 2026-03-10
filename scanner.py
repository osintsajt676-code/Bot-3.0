"""
Сканер username — использует curl_cffi для обхода Cloudflare.
Реальная проверка: статус 200 + тело НЕ содержит m_string.
"""
import asyncio
import logging
from typing import List, Dict, Optional, Callable

from sites_db import get_sites
import config

log = logging.getLogger(__name__)

# curl_cffi для обхода TLS fingerprinting
try:
    from curl_cffi.requests import AsyncSession as CurlSession
    CURL_OK = True
except ImportError:
    CURL_OK = False
    import aiohttp


async def _check_curl(sem, site: dict, username: str) -> Optional[Dict]:
    url      = site["url"].replace("{}", username)
    m_string = (site.get("m_string") or "").lower()
    async with sem:
        try:
            async with CurlSession(impersonate="chrome120") as s:
                r = await s.get(
                    url,
                    headers=config.HEADERS,
                    proxies={"https": config.PROXY, "http": config.PROXY} if config.PROXY else None,
                    timeout=config.TIMEOUT,
                    allow_redirects=True,
                )
                if r.status_code != 200:
                    return None
                if m_string and m_string in r.text.lower():
                    return None
                return {"name": site["name"], "url": url}
        except Exception:
            return None


async def _check_aio(session, sem, site: dict, username: str) -> Optional[Dict]:
    url      = site["url"].replace("{}", username)
    m_string = (site.get("m_string") or "").lower()
    async with sem:
        try:
            async with session.get(
                url,
                headers=config.HEADERS,
                proxy=config.PROXY,
                allow_redirects=True,
                ssl=False,
                timeout=aiohttp.ClientTimeout(total=config.TIMEOUT),
            ) as r:
                if r.status != 200:
                    return None
                if m_string:
                    body = await r.text(errors="ignore")
                    if m_string in body.lower():
                        return None
                return {"name": site["name"], "url": url}
        except Exception:
            return None


async def scan(
    username: str,
    on_progress: Optional[Callable] = None,
) -> List[Dict]:
    sites = await get_sites()
    total = len(sites)
    found: List[Dict] = []
    sem   = asyncio.Semaphore(config.TASKS)
    batch = 100

    if CURL_OK:
        # curl_cffi: параллельные сессии с TLS fingerprint
        log.info(f"Сканирую {username} через curl_cffi ({total} сайтов)")
        for i in range(0, total, batch):
            chunk = sites[i : i + batch]
            tasks = [_check_curl(sem, s, username) for s in chunk]
            for res in await asyncio.gather(*tasks, return_exceptions=True):
                if isinstance(res, dict):
                    found.append(res)
            if on_progress:
                try:
                    await on_progress(min(i + batch, total), total, len(found))
                except Exception:
                    pass
    else:
        # Fallback: aiohttp
        log.info(f"Сканирую {username} через aiohttp ({total} сайтов)")
        conn = aiohttp.TCPConnector(ssl=False, limit=150, ttl_dns_cache=300)
        async with aiohttp.ClientSession(connector=conn) as session:
            for i in range(0, total, batch):
                chunk = sites[i : i + batch]
                tasks = [_check_aio(session, sem, s, username) for s in chunk]
                for res in await asyncio.gather(*tasks, return_exceptions=True):
                    if isinstance(res, dict):
                        found.append(res)
                if on_progress:
                    try:
                        await on_progress(min(i + batch, total), total, len(found))
                    except Exception:
                        pass

    return found
