import asyncio, aiohttp, re
import config

try:
    import phonenumbers
    from phonenumbers import geocoder, carrier, timezone
    PN_OK = True
except ImportError:
    PN_OK = False

def _s():
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=False),
        timeout=aiohttp.ClientTimeout(total=config.TIMEOUT),
    )

async def scan(phone: str) -> list:
    clean = re.sub(r"[^\d+]", "", phone)
    async with _s() as s:
        results = await asyncio.gather(
            _phonenumbers_lib(clean),
            _numverify(s, clean),
            _fragment(s, clean),
            _whatsapp(clean),
            _viber(clean),
            _carrier_prefix(clean),
            return_exceptions=False,
        )
    return [r for r in results if r]


async def _phonenumbers_lib(phone: str):
    """Google libphonenumber — страна, оператор, регион."""
    if not PN_OK:
        return {"src": "phonenumbers", "no_lib": True}
    try:
        parsed = phonenumbers.parse(phone, None)
        valid  = phonenumbers.is_valid_number(parsed)
        return {
            "src":          "phonenumbers (Google)",
            "valid":        valid,
            "possible":     phonenumbers.is_possible_number(parsed),
            "country_code": parsed.country_code,
            "national":     phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
            "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "e164":         phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "country":      geocoder.description_for_number(parsed, "ru"),
            "carrier":      carrier.name_for_number(parsed, "ru"),
            "timezones":    list(timezone.time_zones_for_number(parsed)),
            "number_type":  str(phonenumbers.number_type(parsed)).split(".")[-1],
        }
    except Exception as e:
        return {"src": "phonenumbers (Google)", "error": str(e)}


async def _numverify(s, phone: str):
    """NumVerify API — расширенные данные оператора."""
    if not config.NUMVERIFY_KEY:
        return {"src": "NumVerify", "no_key": True}
    try:
        clean = phone.lstrip("+")
        async with s.get(
            "https://apilayer.net/api/validate",
            params={"access_key": config.NUMVERIFY_KEY,
                    "number": clean, "format": 1},
            proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                d = await r.json(content_type=None)
                if d.get("error"):
                    return {"src": "NumVerify", "error": d["error"].get("info", "")}
                return {
                    "src":            "NumVerify",
                    "valid":          d.get("valid"),
                    "country":        d.get("country_name"),
                    "country_code":   d.get("country_code"),
                    "country_prefix": d.get("country_prefix"),
                    "location":       d.get("location"),
                    "carrier":        d.get("carrier"),
                    "line_type":      d.get("line_type"),
                    "national":       d.get("national_format"),
                    "intl":           d.get("international_format"),
                }
    except Exception as e:
        return {"src": "NumVerify", "error": str(e)}


async def _fragment(s, phone: str):
    try:
        clean = phone.lstrip("+").replace(" ", "")
        async with s.get(
            f"https://fragment.com/number/{clean}",
            headers=config.HEADERS, proxy=config.PROXY,
        ) as r:
            if r.status == 200:
                txt      = await r.text()
                free     = "available" in txt.lower() and "unavailable" not in txt.lower()
                price    = re.search(r"TON\s*([\d.]+)", txt)
                return {
                    "src":        "Telegram (Fragment)",
                    "phone_free": free,
                    "price_ton":  price.group(1) if price else "",
                    "url":        f"https://fragment.com/number/{clean}",
                    "note":       ("Свободен = не зарегистрирован" if free
                                   else "Занят = зарегистрирован в Telegram"),
                }
    except Exception as e:
        return {"src": "Telegram (Fragment)", "error": str(e)}


async def _whatsapp(phone: str):
    clean = re.sub(r"[^\d]", "", phone)
    return {"src": "WhatsApp",
            "url":  f"https://wa.me/{clean}",
            "note": "Открой ссылку — если чат открылся, номер зарегистрирован"}


async def _viber(phone: str):
    return {"src":  "Viber",
            "url":  f"viber://contact?number={phone}",
            "note": "Открой на телефоне — если открылся чат, номер зарегистрирован"}


async def _carrier_prefix(phone: str):
    """Определение оператора по префиксу (UA/RU/BY)."""
    prefixes_ua = {
        "380 50": "Vodafone UA", "380 95": "Vodafone UA", "380 99": "Vodafone UA",
        "380 63": "Kyivstar",    "380 67": "Kyivstar",    "380 68": "Kyivstar",
        "380 73": "lifecell",    "380 93": "lifecell",    "380 97": "lifecell",
        "380 91": "Trimob",      "380 92": "PEOPLEnet",   "380 94": "Intertelecom",
        "380 89": "Vodafone UA", "380 66": "Kyivstar",    "380 98": "Kyivstar",
    }
    prefixes_ru = {
        "7 900": "Beeline",  "7 903": "Beeline",  "7 905": "Beeline",
        "7 906": "Beeline",  "7 909": "Beeline",  "7 916": "MTS",
        "7 915": "MTS",      "7 926": "MTS",       "7 910": "MTS",
        "7 920": "MTS",      "7 925": "MTS",       "7 929": "MTS",
        "7 912": "Megafon",  "7 918": "Megafon",   "7 919": "Megafon",
        "7 921": "Megafon",  "7 923": "Megafon",   "7 950": "Megafon",
        "7 951": "Megafon",  "7 952": "Megafon",   "7 961": "Tele2",
        "7 962": "Tele2",    "7 963": "Tele2",     "7 964": "Tele2",
        "7 965": "Tele2",    "7 966": "Tele2",     "7 977": "Tele2",
    }
    clean = phone.replace("+", "").replace("-", "").replace(" ", "")
    for prefix, op in {**prefixes_ua, **prefixes_ru}.items():
        key = prefix.replace(" ", "")
        if clean.startswith(key):
            return {"src": "Prefix DB", "carrier_guess": op, "prefix": prefix}

    country_map = {
        "1": "США/Канада",      "7": "Россия/Казахстан",
        "380": "Украина",       "375": "Беларусь",
        "44": "Великобритания", "49": "Германия",
        "33": "Франция",        "86": "Китай",
        "81": "Япония",         "82": "Южная Корея",
        "91": "Индия",          "55": "Бразилия",
        "48": "Польша",         "90": "Турция",
        "966": "Саудовская Аравия", "971": "ОАЭ",
        "972": "Израиль",       "998": "Узбекистан",
        "996": "Кыргызстан",    "992": "Таджикистан",
        "994": "Азербайджан",   "995": "Грузия",
        "374": "Армения",       "373": "Молдова",
    }
    country = "Неизвестно"
    for prefix, name in sorted(country_map.items(), key=lambda x: -len(x[0])):
        if clean.startswith(prefix):
            country = name
            break
    return {"src": "Country Prefix", "country": country}
