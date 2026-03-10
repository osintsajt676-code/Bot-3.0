"""
База сайтов для /nick.
Формат: (name, url, not_found_string)
not_found_string — если эта строка ЕСТЬ в ответе → профиль НЕ существует.
"""
import aiohttp, asyncio, json, logging, time
from pathlib import Path

log = logging.getLogger(__name__)
CACHE_FILE   = Path("data/sites_cache.json")
WMN_URL      = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
SHERLOCK_URL = "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock/resources/data.json"

BUILTIN: list = [
    # ── Соцсети ──────────────────────────────────────────────
    ("GitHub",           "https://github.com/{}",                                 "Not Found"),
    ("GitLab",           "https://gitlab.com/{}",                                 "404"),
    ("Bitbucket",        "https://bitbucket.org/{}",                              "404"),
    ("Twitter/X",        "https://x.com/{}",                                      "This account doesn't exist"),
    ("Instagram",        "https://www.instagram.com/{}/",                         "Sorry, this page"),
    ("TikTok",           "https://www.tiktok.com/@{}",                            "Couldn't find this account"),
    ("YouTube",          "https://www.youtube.com/@{}",                           ""),
    ("Reddit",           "https://www.reddit.com/user/{}/",                       "page not found"),
    ("LinkedIn",         "https://www.linkedin.com/in/{}",                        ""),
    ("Pinterest",        "https://www.pinterest.com/{}/",                         ""),
    ("Snapchat",         "https://www.snapchat.com/add/{}",                       ""),
    ("Telegram",         "https://t.me/{}",                                       "If you have Telegram"),
    ("VK",               "https://vk.com/{}",                                     ""),
    ("OK.ru",            "https://ok.ru/{}",                                      ""),
    ("Twitch",           "https://www.twitch.tv/{}",                              ""),
    ("Steam",            "https://steamcommunity.com/id/{}",                      "The specified profile"),
    ("Facebook",         "https://www.facebook.com/{}",                           ""),
    ("Threads",          "https://www.threads.net/@{}",                           ""),
    ("Bluesky",          "https://bsky.app/profile/{}",                           ""),
    ("Mastodon Social",  "https://mastodon.social/@{}",                           ""),
    ("Mastodon Online",  "https://mastodon.online/@{}",                           ""),
    ("Fosstodon",        "https://fosstodon.org/@{}",                             ""),
    ("Infosec.exchange", "https://infosec.exchange/@{}",                          ""),
    ("Hachyderm",        "https://hachyderm.io/@{}",                              ""),
    ("Gab",              "https://gab.com/{}",                                    ""),
    ("Minds",            "https://www.minds.com/{}",                              ""),
    ("Parler",           "https://parler.com/{}",                                 ""),
    ("MeWe",             "https://mewe.com/i/{}",                                 ""),
    ("TruthSocial",      "https://truthsocial.com/@{}",                           ""),
    ("Rumble",           "https://rumble.com/user/{}",                            ""),
    ("Odysee",           "https://odysee.com/@{}",                                ""),
    ("BitChute",         "https://www.bitchute.com/channel/{}/",                  ""),
    ("Dailymotion",      "https://www.dailymotion.com/{}",                        ""),
    ("Vimeo",            "https://vimeo.com/{}",                                  ""),
    ("Cohost",           "https://cohost.org/{}",                                 ""),
    ("CounterSocial",    "https://counter.social/@{}",                            ""),
    ("Pixelfed Social",  "https://pixelfed.social/@{}",                           ""),
    ("Misskey IO",       "https://misskey.io/@{}",                                ""),
    ("Lemmy World",      "https://lemmy.world/u/{}",                              ""),
    ("Kick.com",         "https://kick.com/{}",                                   ""),
    ("Trovo",            "https://trovo.live/{}",                                 ""),
    ("Nimo.tv",          "https://www.nimo.tv/{}",                                ""),
    ("Bigo Live",        "https://www.bigo.tv/{}",                                ""),
    ("Afreeca",          "https://bj.afreecatv.com/{}",                           ""),
    ("DLive",            "https://dlive.tv/{}",                                   ""),
    ("Caffeine.tv",      "https://www.caffeine.tv/{}",                            ""),
    # ── Разработка ───────────────────────────────────────────
    ("Medium",           "https://medium.com/@{}",                                "404"),
    ("Dev.to",           "https://dev.to/{}",                                     "404"),
    ("HackerNews",       "https://news.ycombinator.com/user?id={}",               "No such user"),
    ("CodePen",          "https://codepen.io/{}",                                 "404"),
    ("Replit",           "https://replit.com/@{}",                                "404"),
    ("HackerRank",       "https://www.hackerrank.com/{}",                         "404"),
    ("LeetCode",         "https://leetcode.com/{}",                               ""),
    ("Codeforces",       "https://codeforces.com/profile/{}",                     ""),
    ("AtCoder",          "https://atcoder.jp/users/{}",                           ""),
    ("Kaggle",           "https://www.kaggle.com/{}",                             ""),
    ("npm",              "https://www.npmjs.com/~{}",                             ""),
    ("PyPI",             "https://pypi.org/user/{}/",                             "404"),
    ("DockerHub",        "https://hub.docker.com/u/{}",                           "404"),
    ("SourceForge",      "https://sourceforge.net/u/{}/profile",                  ""),
    ("Launchpad",        "https://launchpad.net/~{}",                             ""),
    ("HuggingFace",      "https://huggingface.co/{}",                             ""),
    ("Gist GitHub",      "https://gist.github.com/{}",                            ""),
    ("Hashnode",         "https://hashnode.com/@{}",                              ""),
    ("freeCodeCamp",     "https://www.freecodecamp.org/{}",                       ""),
    ("Codecademy",       "https://www.codecademy.com/profiles/{}",                ""),
    ("Exercism",         "https://exercism.io/profiles/{}",                       ""),
    ("Codeberg",         "https://codeberg.org/{}",                               ""),
    ("Sourcehut",        "https://sr.ht/~{}",                                     ""),
    ("JSFiddle",         "https://jsfiddle.net/user/{}",                          ""),
    ("CodeSandbox",      "https://codesandbox.io/u/{}",                           ""),
    ("StackBlitz",       "https://stackblitz.com/@{}",                            ""),
    ("Glitch",           "https://glitch.com/@{}",                                ""),
    ("Observable",       "https://observablehq.com/@{}",                          ""),
    ("HuggingFace Hub",  "https://huggingface.co/spaces/{}",                      ""),
    ("Weights & Biases", "https://wandb.ai/{}",                                   ""),
    ("NuGet",            "https://www.nuget.org/profiles/{}",                     ""),
    ("RubyGems",         "https://rubygems.org/profiles/{}",                      ""),
    ("Packagist",        "https://packagist.org/users/{}/",                       ""),
    ("Crates.io",        "https://crates.io/users/{}",                            ""),
    ("Hex.pm",           "https://hex.pm/users/{}",                               ""),
    ("Cocoapods",        "https://cocoapods.org/owners/{}",                       ""),
    ("AUR",              "https://aur.archlinux.org/account/{}",                  ""),
    ("Fedora",           "https://accounts.fedoraproject.org/user/{}/",           ""),
    ("GNOME GitLab",     "https://gitlab.gnome.org/{}",                           ""),
    ("KDE Invent",       "https://invent.kde.org/{}",                             ""),
    ("Drupal",           "https://www.drupal.org/u/{}",                           ""),
    ("WordPress.org",    "https://profiles.wordpress.org/{}/",                    ""),
    ("Stack Overflow",   "https://stackoverflow.com/users/{}",                    ""),
    ("Super User",       "https://superuser.com/users/{}",                        ""),
    ("Server Fault",     "https://serverfault.com/users/{}",                      ""),
    ("Ask Ubuntu",       "https://askubuntu.com/users/{}",                        ""),
    ("Security SE",      "https://security.stackexchange.com/users/{}",           ""),
    ("HackerOne",        "https://hackerone.com/{}",                              ""),
    ("Bugcrowd",         "https://bugcrowd.com/{}",                               ""),
    ("Intigriti",        "https://app.intigriti.com/profile/{}",                  ""),
    ("YesWeHack",        "https://yeswehack.com/hunters/{}",                      ""),
    ("HackerEarth",      "https://www.hackerearth.com/@{}",                       ""),
    ("CTFtime",          "https://ctftime.org/user/{}",                           ""),
    # ── Фото / Дизайн / Арт ──────────────────────────────────
    ("Flickr",           "https://www.flickr.com/people/{}",                      ""),
    ("500px",            "https://500px.com/p/{}",                                ""),
    ("Unsplash",         "https://unsplash.com/@{}",                              ""),
    ("VSCO",             "https://vsco.co/{}",                                    ""),
    ("Behance",          "https://www.behance.net/{}",                            ""),
    ("Dribbble",         "https://dribbble.com/{}",                               ""),
    ("DeviantArt",       "https://www.deviantart.com/{}",                         ""),
    ("ArtStation",       "https://www.artstation.com/{}",                         ""),
    ("Newgrounds",       "https://{}.newgrounds.com",                             ""),
    ("Fur Affinity",     "https://www.furaffinity.net/user/{}/",                  ""),
    ("Weasyl",           "https://www.weasyl.com/~{}",                            ""),
    ("Ello",             "https://ello.co/{}",                                    ""),
    ("Cara",             "https://cara.app/{}",                                   ""),
    ("Artfight",         "https://artfight.net/~{}",                              ""),
    ("Toyhouse",         "https://toyhou.se/{}",                                  ""),
    ("Pixiv",            "https://www.pixiv.net/en/users/{}",                     ""),
    ("Sketchfab",        "https://sketchfab.com/{}",                              ""),
    ("NicoNico",         "https://nicovideo.jp/user/{}",                          ""),
    # ── Музыка ───────────────────────────────────────────────
    ("SoundCloud",       "https://soundcloud.com/{}",                             ""),
    ("Spotify",          "https://open.spotify.com/user/{}",                      ""),
    ("Last.fm",          "https://www.last.fm/user/{}",                           "User not found"),
    ("Mixcloud",         "https://www.mixcloud.com/{}/",                          ""),
    ("Bandcamp",         "https://bandcamp.com/{}",                               ""),
    ("ReverbNation",     "https://www.reverbnation.com/{}",                       ""),
    ("Audiomack",        "https://audiomack.com/{}",                              ""),
    ("Musescore",        "https://musescore.com/{}",                              ""),
    ("Discogs",          "https://www.discogs.com/user/{}",                       ""),
    ("MusicBrainz",      "https://musicbrainz.org/user/{}",                       ""),
    ("Freesound",        "https://freesound.org/people/{}/",                      ""),
    # ── Блоги / Тексты ───────────────────────────────────────
    ("Tumblr",           "https://{}.tumblr.com",                                 "There's nothing here"),
    ("WordPress",        "https://{}.wordpress.com",                              ""),
    ("Blogger",          "https://{}.blogspot.com",                               ""),
    ("Substack",         "https://{}.substack.com",                               ""),
    ("LiveJournal",      "https://{}.livejournal.com",                            ""),
    ("Wattpad",          "https://www.wattpad.com/user/{}",                       ""),
    ("AO3",              "https://archiveofourown.org/users/{}",                  ""),
    ("Fanfiction.net",   "https://www.fanfiction.net/u/{}",                       ""),
    ("Pastebin",         "https://pastebin.com/u/{}",                             ""),
    ("Quora",            "https://www.quora.com/profile/{}",                      ""),
    ("Scribd",           "https://www.scribd.com/{}",                             ""),
    ("SlideShare",       "https://www.slideshare.net/{}",                         ""),
    ("Academia.edu",     "https://independent.academia.edu/{}",                   ""),
    ("ResearchGate",     "https://www.researchgate.net/profile/{}",               ""),
    ("Goodreads",        "https://www.goodreads.com/{}",                          ""),
    ("Write.as",         "https://write.as/{}",                                   ""),
    ("Micro.blog",       "https://micro.blog/{}",                                 ""),
    ("Ghost",            "https://{}.ghost.io",                                   ""),
    ("Bearblog",         "https://{}.bearblog.dev",                               ""),
    # ── Игры ─────────────────────────────────────────────────
    ("Steam Community",  "https://steamcommunity.com/id/{}",                      "The specified profile"),
    ("itch.io",          "https://{}.itch.io",                                    ""),
    ("Roblox",           "https://www.roblox.com/user.aspx?username={}",          ""),
    ("NameMC",           "https://namemc.com/profile/{}",                         ""),
    ("Chess.com",        "https://www.chess.com/member/{}",                       "Oops"),
    ("Lichess",          "https://lichess.org/@/{}",                              ""),
    ("PSN Profiles",     "https://psnprofiles.com/{}",                            ""),
    ("TwitchTracker",    "https://twitchtracker.com/{}",                          ""),
    ("osu!",             "https://osu.ppy.sh/users/{}",                           ""),
    ("Trakt",            "https://trakt.tv/users/{}",                             ""),
    ("Letterboxd",       "https://letterboxd.com/{}",                             ""),
    ("RAWG",             "https://rawg.io/@{}",                                   ""),
    ("GameBanana",       "https://gamebanana.com/members/{}",                     ""),
    ("Nexusmods",        "https://www.nexusmods.com/users/{}",                    ""),
    ("Modrinth",         "https://modrinth.com/user/{}",                          ""),
    ("SpigotMC",         "https://www.spigotmc.org/members/{}.1/",                ""),
    ("Speedrun.com",     "https://www.speedrun.com/user/{}",                      ""),
    ("Faceit",           "https://www.faceit.com/en/players/{}",                  ""),
    ("ESEA",             "https://play.esea.net/users/{}",                        ""),
    ("Warcraft Logs",    "https://www.warcraftlogs.com/character/{}",             ""),
    ("Raider.io",        "https://raider.io/characters/{}",                       ""),
    ("Dotabuff",         "https://www.dotabuff.com/players/{}",                   ""),
    ("OP.GG",            "https://op.gg/summoners/kr/{}",                         ""),
    ("MyAnimeList",      "https://myanimelist.net/profile/{}",                    ""),
    ("AniList",          "https://anilist.co/user/{}",                            ""),
    ("Kitsu",            "https://kitsu.io/users/{}",                             ""),
    # ── Фриланс / Бизнес ─────────────────────────────────────
    ("Fiverr",           "https://www.fiverr.com/{}",                             ""),
    ("Upwork",           "https://www.upwork.com/freelancers/~{}",                ""),
    ("Freelancer",       "https://www.freelancer.com/u/{}",                       ""),
    ("Guru",             "https://www.guru.com/freelancers/{}",                   ""),
    ("AngelList",        "https://angel.co/u/{}",                                 ""),
    ("Crunchbase",       "https://www.crunchbase.com/person/{}",                  ""),
    ("Xing",             "https://www.xing.com/profile/{}",                       ""),
    ("Codementor",       "https://www.codementor.io/@{}",                         ""),
    ("Contra",           "https://contra.com/{}",                                 ""),
    # ── Магазины / Донаты ────────────────────────────────────
    ("Etsy",             "https://www.etsy.com/shop/{}",                          ""),
    ("eBay",             "https://www.ebay.com/usr/{}",                           ""),
    ("Gumroad",          "https://{}.gumroad.com",                                ""),
    ("Patreon",          "https://www.patreon.com/{}",                            ""),
    ("BuyMeACoffee",     "https://www.buymeacoffee.com/{}",                       ""),
    ("Ko-fi",            "https://ko-fi.com/{}",                                  ""),
    ("Kickstarter",      "https://www.kickstarter.com/profile/{}",                ""),
    ("OpenCollective",   "https://opencollective.com/{}",                         ""),
    ("Redbubble",        "https://www.redbubble.com/people/{}/shop",              ""),
    # ── Линки / Профили ──────────────────────────────────────
    ("Linktree",         "https://linktr.ee/{}",                                  ""),
    ("Carrd",            "https://{}.carrd.co",                                   ""),
    ("About.me",         "https://about.me/{}",                                   ""),
    ("Gravatar",         "https://en.gravatar.com/{}",                            ""),
    ("Keybase",          "https://keybase.io/{}",                                 "Not a Keybase user"),
    ("Allmylinks",       "https://allmylinks.com/{}",                             ""),
    ("Beacons",          "https://beacons.ai/{}",                                 ""),
    ("Solo.to",          "https://solo.to/{}",                                    ""),
    ("Bento",            "https://bento.me/{}",                                   ""),
    ("Bio.link",         "https://bio.link/{}",                                   ""),
    ("Taplink",          "https://taplink.cc/{}",                                 ""),
    ("Mssg.me",          "https://mssg.me/{}",                                    ""),
    # ── Крипто ───────────────────────────────────────────────
    ("Bitcointalk",      "https://bitcointalk.org/index.php?action=profile;u={}",""),
    ("CoinMarketCap",    "https://coinmarketcap.com/community/profile/{}",        ""),
    ("Mirror.xyz",       "https://mirror.xyz/{}",                                 ""),
    ("Lens Protocol",    "https://lenster.xyz/u/{}",                              ""),
    # ── Форумы / Разное ──────────────────────────────────────
    ("Habr",             "https://habr.com/en/users/{}/",                         ""),
    ("Ask.fm",           "https://ask.fm/{}",                                     ""),
    ("ProductHunt",      "https://www.producthunt.com/@{}",                       ""),
    ("Disqus",           "https://disqus.com/by/{}/",                             ""),
    ("Wikipedia",        "https://en.wikipedia.org/wiki/User:{}",                 ""),
    ("Wikidata",         "https://www.wikidata.org/wiki/User:{}",                 ""),
    ("Imgur",            "https://imgur.com/user/{}",                             ""),
    ("Giphy",            "https://giphy.com/{}",                                  ""),
    ("Fandom",           "https://www.fandom.com/u/{}",                           ""),
    ("Amino Apps",       "https://aminoapps.com/u/{}",                            ""),
    ("Weibo",            "https://weibo.com/{}",                                  ""),
    ("Bilibili",         "https://space.bilibili.com/{}",                         ""),
    ("Pikabu",           "https://pikabu.ru/@{}",                                 ""),
    ("vc.ru",            "https://vc.ru/u/{}",                                    ""),
    ("DTF",              "https://dtf.ru/u/{}",                                   ""),
    ("Яндекс Дзен",      "https://dzen.ru/{}",                                    ""),
    ("4PDA",             "https://4pda.to/forum/index.php?showuser={}",           ""),
    ("Strava",           "https://www.strava.com/athletes/{}",                    ""),
    ("Duolingo",         "https://www.duolingo.com/profile/{}",                   ""),
    ("Flipboard",        "https://flipboard.com/@{}",                             ""),
    ("Instructables",    "https://www.instructables.com/member/{}",               ""),
    ("Thingiverse",      "https://www.thingiverse.com/{}",                        ""),
    ("Printables",       "https://www.printables.com/@{}",                        ""),
    ("OpenStreetMap",    "https://www.openstreetmap.org/user/{}",                 ""),
    ("Geocaching",       "https://www.geocaching.com/p/?u={}",                    ""),
    ("AllTrails",        "https://www.alltrails.com/members/{}",                  ""),
    ("Streamlabs",       "https://streamlabs.com/{}",                             ""),
    ("StreamElements",   "https://streamelements.com/{}/tips",                    ""),
]


async def _fetch_wmn(session) -> list:
    try:
        async with session.get(WMN_URL, timeout=aiohttp.ClientTimeout(total=20)) as r:
            if r.status == 200:
                data = await r.json(content_type=None)
                sites = []
                for s in data.get("sites", []):
                    uri = s.get("uri_check", "")
                    if "{account}" not in uri:
                        continue
                    sites.append({
                        "name":     s.get("name", ""),
                        "url":      uri.replace("{account}", "{}"),
                        "m_string": s.get("m_string", ""),
                    })
                log.info(f"WMN: {len(sites)} сайтов")
                return sites
    except Exception as e:
        log.warning(f"WMN error: {e}")
    return []


async def _fetch_sherlock(session) -> list:
    try:
        async with session.get(SHERLOCK_URL, timeout=aiohttp.ClientTimeout(total=20)) as r:
            if r.status == 200:
                data = await r.json(content_type=None)
                sites = []
                for name, info in data.items():
                    url = info.get("url", "")
                    claimed = info.get("username_claimed", "XXXXXXXX")
                    if "{}" not in url:
                        url = url.replace(claimed, "{}")
                    if "{}" not in url:
                        continue
                    m_string = ""
                    if info.get("errorType") == "message":
                        m_str = info.get("errorMsg", "")
                        m_string = m_str[0] if isinstance(m_str, list) else m_str
                    sites.append({"name": name, "url": url, "m_string": m_string})
                log.info(f"Sherlock: {len(sites)} сайтов")
                return sites
    except Exception as e:
        log.warning(f"Sherlock error: {e}")
    return []


async def get_sites() -> list:
    Path("data").mkdir(exist_ok=True)
    if CACHE_FILE.exists():
        try:
            if time.time() - CACHE_FILE.stat().st_mtime < 86400:
                cached = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
                if len(cached) > 300:
                    log.info(f"Сайты из кеша: {len(cached)}")
                    return cached
        except Exception:
            pass

    conn = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=conn) as session:
        wmn, sherlock = await asyncio.gather(
            _fetch_wmn(session), _fetch_sherlock(session)
        )

    seen, combined = set(), []
    for s in wmn:
        k = s["url"].lower()
        if k not in seen:
            seen.add(k); combined.append(s)
    for s in sherlock:
        k = s["url"].lower()
        if k not in seen:
            seen.add(k); combined.append(s)
    for name, url, m_str in BUILTIN:
        k = url.lower()
        if k not in seen:
            seen.add(k); combined.append({"name": name, "url": url, "m_string": m_str})

    log.info(f"Итого сайтов: {len(combined)}")
    try:
        CACHE_FILE.write_text(json.dumps(combined, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass
    return combined
