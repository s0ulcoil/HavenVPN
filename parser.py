import os, base64, json, urllib.parse, requests
from datetime import datetime, timezone, timedelta

GITHUB_TOKEN = os.getenv("GH_TOKEN", "")
REPO_OWNER, REPO_NAME = "s0ulcoil", "HavenVPN"
MANUAL_FILE, AUTO_FILE = "Haven", "HavenAuto"
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "")
TG_CHANNEL_ID = os.getenv("TG_CHANNEL_ID", "")
TG_MESSAGE_ID = os.getenv("TG_MESSAGE_ID", "")
LIMIT_PER_COUNTRY = 3
LIMIT_BS = 10

RAW_HOST = ".".join(["raw", "githubusercontent", "com"])
API_HOST = ".".join(["api", "github", "com"])
TG_HOST = ".".join(["api", "telegram", "org"])
DONATE_HOST = ".".join(["pay", "cloudtips", "ru"])
PING_HOST = ".".join(["cp", "cloudflare", "com"])
SOURCE_URLS = [
    f"https://{RAW_HOST}/Remiuc0ff/vpn-hiddifycode/refs/heads/main/allhiddifyvpn",
    "https://pozor.bond/sub/unlisted-vpn-free?clckid=20a5a6f3",
    f"https://{RAW_HOST}/Remiuc0ff/vpn-hiddifycode/refs/heads/main/wtf-vpn-v2"
]

WHITELIST_SNI_KW = [
    "whitelist", "yandex", "vk.com", "mail.ru", "sber",
    "rutube", "ok.ru", "dzen", "ozon", "wildberries", "gosuslugi", "avito",
    "tinkoff", "mts", "megafon", "beeline", "tele2", "rostel", "hhcdn"
]

COUNTRIES = {
    "Белые списки": {"flag": "🇷🇺", "code": "bs", "kw": ["бел. списков", "белых списков", "whitelist", "обход бел", "lte", "глушилок"]},
    "Германия": {"flag": "🇩🇪", "code": "de", "kw": ["DE", "Germany", "Frankfurt", "🇩🇪"]},
    "Польша": {"flag": "🇵🇱", "code": "pl", "kw": ["PL", "Poland", "Warsaw", "🇵🇱"]},
    "Финляндия": {"flag": "🇫🇮", "code": "fi", "kw": ["FI", "Finland", "Helsinki", "🇫🇮"]},
    "Эстония": {"flag": "🇪🇪", "code": "ee", "kw": ["EE", "Estonia", "Tallinn", "🇪🇪"]},
    "Нидерланды": {"flag": "🇳🇱", "code": "nl", "kw": ["NL", "Netherlands", "Amsterdam", "🇳🇱"]},
    "Швеция": {"flag": "🇸🇪", "code": "se", "kw": ["SE", "Sweden", "Stockholm", "🇸🇪"]},
    "Великобритания": {"flag": "🇬🇧", "code": "gb", "kw": ["GB", "UK", "United Kingdom", "London", "🇬🇧"]},
    "США": {"flag": "🇺🇸", "code": "us", "kw": ["US", "United States", "USA", "🇺🇸"]},
    "Турция": {"flag": "🇹🇷", "code": "tr", "kw": ["TR", "Turkey", "Istanbul", "🇹🇷"]},
}

HEADERS = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github.v3+json"}

def gh_api_url(fn: str) -> str:
    return f"https://{API_HOST}/repos/{REPO_OWNER}/{REPO_NAME}/contents/{fn}"

def detect_category(link: str, name: str) -> str | None:
    nl = name.lower()
    if any(kw in nl for kw in COUNTRIES["Белые списки"]["kw"]):
        return "Белые списки"
    try:
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(link).query))
        for val in (q.get("sni", "").lower().strip(), q.get("host", "").lower().strip()):
            if val.endswith((".ru", ".su", ".рф")) or any(kw in val for kw in WHITELIST_SNI_KW):
                return "Белые списки"
    except Exception:
        pass
    for c, info in COUNTRIES.items():
        if c != "Белые списки" and any(kw.lower() in nl for kw in info["kw"]):
            return c
    return None

def split_headers_and_body(raw: str) -> tuple[list[str], str]:
    h, b, started = [], [], False
    for line in raw.splitlines():
        if not started and line.strip().startswith("#"):
            if not line.strip().startswith("#announce:"):
                h.append(line)
        else:
            started = True
            b.append(line)
    return h, "\n".join(b).strip()

def decode_links(text: str) -> list[str]:
    text = text.strip()
    if not text:
        return []
    if "://" not in text:
        text += "=" * (-len(text) % 4)
        text = base64.b64decode(text).decode("utf-8", errors="ignore")
    return [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]

def get_github_file(fn: str) -> tuple[str, str | None]:
    r = requests.get(gh_api_url(fn), headers=HEADERS, timeout=10)
    if r.status_code == 200:
        d = r.json()
        return base64.b64decode(d["content"]).decode("utf-8", errors="ignore"), d["sha"]
    return "", None

def put_github_file(fn: str, content: str, sha: str | None, msg: str) -> bool:
    payload = {"message": msg, "content": base64.b64encode(content.encode("utf-8")).decode("utf-8")}
    if sha:
        payload["sha"] = sha
    return requests.put(gh_api_url(fn), headers=HEADERS, json=payload, timeout=15).status_code in (200, 201)

def link_to_xray_outbound(link: str, tag: str) -> dict | None:
    p = urllib.parse.urlparse(link)
    if p.scheme not in ("vless", "hysteria2", "hy2") or not p.hostname or not p.username:
        return None
    q = dict(urllib.parse.parse_qsl(p.query))
    port = p.port or 443
    if p.scheme in ("hysteria2", "hy2"):
        tls = {"serverName": q.get("sni", p.hostname), "alpn": ["h3"]}
        if q.get("pinSHA256"):
            tls["pinnedPeerCertSha256"] = q["pinSHA256"]
        return {
            "tag": tag,
            "protocol": "hysteria",
            "settings": {"address": p.hostname, "port": port, "version": 2},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": tls,
                "hysteriaSettings": {"auth": urllib.parse.unquote(p.username), "version": 2}
            }
        }
    if q.get("encryption", "none") != "none":
        return None
    u = {"id": p.username, "encryption": "none"}
    if q.get("flow"):
        u["flow"] = q["flow"]
    net, sec = q.get("type", "tcp"), q.get("security", "none")
    if net not in ("tcp", "ws", "grpc"):
        return None
    stream = {"network": net, "security": sec}
    if sec == "tls":
        stream["tlsSettings"] = {"serverName": q.get("sni", p.hostname), "fingerprint": q.get("fp", "chrome"), "allowInsecure": False}
    elif sec == "reality":
        stream["realitySettings"] = {
            "serverName": q.get("sni", ""),
            "fingerprint": q.get("fp", "chrome"),
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", "/")
        }
    if net == "ws":
        stream["wsSettings"] = {"path": q.get("path", "/"), "headers": {"Host": q.get("host", q.get("sni", p.hostname))}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("serviceName", "")}
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": p.hostname, "port": port, "users": [u]}]},
        "streamSettings": stream
    }
def build_announce_header() -> str:
    now_str = datetime.now(timezone(timedelta(hours=3))).strftime("%d.%m.%Y %H:%M МСК")
    txt = f"   последнее обновление : {now_str}\n     перед подключением проверяйте пинг - ⏱️ \n            не работает? обновите - 🔄️\n             тг канал @hiddenwikipedia"
    return "#announce:  base64: " + base64.b64encode(txt.encode("utf-8")).decode("utf-8")

def update_telegram_status(counts: dict[str, int], wl_count: int):
    if not TG_BOT_TOKEN or not TG_CHANNEL_ID:
        return
    now_str = datetime.now(timezone(timedelta(hours=3))).strftime("%d.%m.%Y %H:%M МСК")
    sorted_c = sorted([(c, cnt) for c, cnt in counts.items() if cnt > 0], key=lambda x: x[1], reverse=True)
    c_block = "\n".join(f"{COUNTRIES[c]['flag']} {c} — {cnt}" for c, cnt in sorted_c)
    msg = (
        f"<b>HAVEN · СТАТУС СЕРВЕРОВ</b>\n<i>Обновлено: {now_str}</i>\n\n— Активные локации —\n\n"
        f"{c_block}\n\n— Статус —\nБелые списки: работают ({wl_count} шт.)\nАвтообновление: каждый час\n\n"
        "Чтобы применить свежие ключи, просто нажмите «Обновить подписку» в приложении.\n\n<blockquote>"
        "Получить подписки в боте:\n@HavenVPNrobot\n\nПоддержать проект донатом:\n"
        f"https://{DONATE_HOST}/p/5d840674\n\nПоддержать криптой (Tonkeeper):\n"
        "<code>UQCU_NLnOAZOVdjVMQWQISjjjG2xxvuNP</code></blockquote>"
    )
    payload = {"chat_id": TG_CHANNEL_ID, "text": msg, "parse_mode": "HTML", "disable_web_page_preview": True}
    if TG_MESSAGE_ID:
        payload["message_id"] = int(TG_MESSAGE_ID)
        requests.post(f"https://{TG_HOST}/bot{TG_BOT_TOKEN}/editMessageText", json=payload, timeout=10)
    else:
        requests.post(f"https://{TG_HOST}/bot{TG_BOT_TOKEN}/sendMessage", json=payload, timeout=10)

def update_subscriptions():
    m_raw, m_sha = get_github_file(MANUAL_FILE)
    a_raw, a_sha = get_github_file(AUTO_FILE)
    if not a_raw:
        return
    m_hdr, m_body = split_headers_and_body(m_raw)
    a_hdr, a_body = split_headers_and_body(a_raw)
    cfg = json.loads(a_body)
    all_links = [l for l in decode_links(m_body) if "vip" in urllib.parse.unquote(l).lower()]
    for url in SOURCE_URLS:
        try:
            r = requests.get(url, timeout=15)
            r.raise_for_status()
            all_links.extend(decode_links(r.text))
        except Exception:
            continue
    seen, counts, obs, tags, ready = set(), {c: 0 for c in COUNTRIES}, [], [], []
    for link in all_links:
        if all(cnt >= (LIMIT_BS if k == "Белые списки" else LIMIT_PER_COUNTRY) for k, cnt in counts.items()):
            break
        if not link.startswith(("vless://", "hysteria2://", "hy2://")):
            continue
        base, name_enc = link.split("#", 1) if "#" in link else (link, "")
        if base in seen:
            continue
        c = detect_category(link, urllib.parse.unquote(name_enc))
        limit = LIMIT_BS if c == "Белые списки" else LIMIT_PER_COUNTRY
        if not c or counts[c] >= limit:
            continue
        seen.add(base)
        counts[c] += 1
        num = counts[c]
        flag = COUNTRIES[c]["flag"]
        ready.append(f"{base}#{urllib.parse.quote(f'HavenVPN | {flag} {c} #{num}')}")
        ob = link_to_xray_outbound(link, f"{COUNTRIES[c]['code']}{num}")
        if ob:
            obs.append(ob)
            tags.append(f"{COUNTRIES[c]['code']}{num}")
    if not obs:
        return

    country_order = {c: idx for idx, c in enumerate(COUNTRIES) if c != "Белые списки"}

    def sort_key(link_str: str):
        label = urllib.parse.unquote(link_str.split("#", 1)[1])
        if "Белые списки" in label:
            num = int(label.rsplit("#", 1)[1]) if "#" in label else 0
            return (1, 999, num)
        for c, idx in country_order.items():
            if f" {c} #" in label:
                num = int(label.rsplit("#", 1)[1])
                return (0, idx, num)
        return (0, 998, 0)

    ready.sort(key=sort_key)

    ann = build_announce_header()
    m_hdr.append(ann)
    ok_m = put_github_file(MANUAL_FILE, "\n".join(m_hdr) + "\n\n" + "\n".join(ready), m_sha, "Auto-update Haven")
    a_hdr.append(ann)
    cfg["inbounds"] = [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"accounts": [{"pass": "MlQC5PptQmoR", "user": "happ-socks"}], "auth": "password", "udp": True}, "sniffing": {"destOverride": ["http", "tls", "quic"], "enabled": True}, "tag": "socks"}]
    cfg["outbounds"] = obs + [ob for ob in cfg.get("outbounds", []) if ob.get("protocol") in ("freedom", "blackhole", "dns")]
    cfg.pop("observatory", None)
    cfg["burstObservatory"] = {"pingConfig": {"destination": f"http://{PING_HOST}/generate_204", "interval": "1m", "sampling": 3, "timeout": "5s"}, "subjectSelector": tags}
    for b in cfg.get("routing", {}).get("balancers", []):
        b["selector"] = tags
        b["fallbackTag"] = "direct"
    ok_a = put_github_file(AUTO_FILE, "\n".join(a_hdr) + "\n\n" + json.dumps(cfg, ensure_ascii=False, indent=2), a_sha, "Auto-update HavenAuto")
    if ok_m and ok_a:
        update_telegram_status(counts, counts["Белые списки"])

if __name__ == "__main__":
    update_subscriptions()

