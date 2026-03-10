"""
HTTP клиент с обходом защиты через curl_cffi.
Имитирует TLS/JA3 fingerprint реального браузера.
"""
import asyncio
import logging
from typing import Optional

log = logging.getLogger(__name__)

# Пытаемся использовать curl_cffi (обход Cloudflare/TLS fingerprint)
try:
    from curl_cffi.requests import AsyncSession
    CURL_AVAILABLE = True
    log.info("curl_cffi доступна — обход TLS fingerprint активен")
except ImportError:
    CURL_AVAILABLE = False
    log.warning("curl_cffi недоступна — используем aiohttp")

import aiohttp
import config


class SmartSession:
    """
    Умный HTTP клиент:
    - curl_cffi если доступна (обход Cloudflare, TLS fingerprint)
    - aiohttp как fallback
    """

    def __init__(self, impersonate: str = "chrome120"):
        self._impersonate = impersonate
        self._curl: Optional[object] = None
        self._aio:  Optional[aiohttp.ClientSession] = None

    async def __aenter__(self):
        if CURL_AVAILABLE:
            self._curl = AsyncSession(
                impersonate=self._impersonate,
                timeout=config.TIMEOUT,
            )
        else:
            conn = aiohttp.TCPConnector(ssl=False, limit=150, ttl_dns_cache=300)
            self._aio = aiohttp.ClientSession(
                connector=conn,
                timeout=aiohttp.ClientTimeout(total=config.TIMEOUT),
            )
        return self

    async def __aexit__(self, *_):
        if self._curl:
            await self._curl.close()
        if self._aio:
            await self._aio.close()

    async def get(self, url: str, **kwargs) -> "SmartResponse":
        proxy = kwargs.pop("proxy", config.PROXY)
        headers = kwargs.pop("headers", config.HEADERS)

        if self._curl:
            try:
                resp = await self._curl.get(
                    url,
                    headers=headers,
                    proxies={"https": proxy, "http": proxy} if proxy else None,
                    **kwargs,
                )
                return SmartResponse(
                    status=resp.status_code,
                    _text=resp.text,
                    _json_func=resp.json,
                    _bytes=resp.content,
                )
            except Exception as e:
                log.debug(f"curl_cffi error {url}: {e}")
                # Fallback to aiohttp
                pass

        # aiohttp path
        try:
            aio = self._aio or aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=config.TIMEOUT)
            )
            async with aio.get(url, headers=headers, proxy=proxy,
                               ssl=False, **kwargs) as r:
                text  = await r.text(errors="ignore")
                ctype = r.headers.get("Content-Type", "")
                data  = None
                if "json" in ctype:
                    try:
                        import json
                        data = json.loads(text)
                    except Exception:
                        pass
                return SmartResponse(
                    status=r.status,
                    _text=text,
                    _json_func=lambda: data,
                    _bytes=None,
                )
        except Exception as e:
            log.debug(f"aiohttp error {url}: {e}")
            return SmartResponse(status=0, _text="", _json_func=lambda: None, _bytes=None)

    async def post(self, url: str, **kwargs) -> "SmartResponse":
        proxy  = kwargs.pop("proxy", config.PROXY)
        headers = kwargs.pop("headers", config.HEADERS)

        if self._curl:
            try:
                resp = await self._curl.post(
                    url,
                    headers=headers,
                    proxies={"https": proxy} if proxy else None,
                    **kwargs,
                )
                return SmartResponse(
                    status=resp.status_code,
                    _text=resp.text,
                    _json_func=resp.json,
                    _bytes=resp.content,
                )
            except Exception as e:
                log.debug(f"curl_cffi POST error {url}: {e}")

        try:
            aio = self._aio or aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=config.TIMEOUT)
            )
            async with aio.post(url, headers=headers, proxy=proxy,
                                ssl=False, **kwargs) as r:
                text = await r.text(errors="ignore")
                import json
                try:
                    data = json.loads(text)
                except Exception:
                    data = None
                return SmartResponse(
                    status=r.status,
                    _text=text,
                    _json_func=lambda: data,
                    _bytes=None,
                )
        except Exception as e:
            log.debug(f"aiohttp POST error {url}: {e}")
            return SmartResponse(status=0, _text="", _json_func=lambda: None, _bytes=None)


class SmartResponse:
    def __init__(self, status: int, _text: str, _json_func, _bytes):
        self.status  = status
        self._text   = _text
        self._json_f = _json_func
        self._bytes  = _bytes

    async def text(self, **_) -> str:
        return self._text or ""

    async def json(self, **_):
        try:
            if callable(self._json_f):
                result = self._json_f()
                if asyncio.iscoroutine(result):
                    return await result
                return result
        except Exception:
            pass
        try:
            import json
            return json.loads(self._text or "{}")
        except Exception:
            return {}

    @property
    def content(self):
        return self._bytes or b""


def new_session(impersonate: str = "chrome120") -> SmartSession:
    """Создать новую умную сессию."""
    return SmartSession(impersonate=impersonate)
