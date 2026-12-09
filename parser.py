import os
import base64
import json
import urllib.parse
from datetime import datetime, timezone, timedelta
import requests

GITHUB_TOKEN = os.getenv("GH_TOKEN", "")
REPO_OWNER = "s0ulcoil"
REPO_NAME = "HavenVPN"
MANUAL_FILE = "Haven"
AUTO_FILE = "HavenAuto"

TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "")
TG_CHANNEL_ID = os.getenv("TG_CHANNEL_ID", "")
LIMIT_PER_COUNTRY = 3

SOURCE_URLS = [
    "https://github.com",
]

COUNTRIES = {
    "Германия": {"flag": "🇩🇪", "kw": ["DE", "Germany", "Frankfurt", "🇩🇪"]},
    "Польша": {"flag": "🇵🇱", "kw": ["PL", "Poland", "Warsaw", "🇵🇱"]},
    "Финляндия": {"flag": "🇫🇮", "kw": ["FI", "Finland", "Helsinki", "🇫🇮"]},
    "Эстония": {"flag": "🇪🇪", "kw": ["EE", "Estonia", "Tallinn", "🇪🇪"]},
    "Нидерланды": {"flag": "🇳🇱", "kw": ["NL", "Netherlands", "Amsterdam", "🇳🇱"]},
    "Швеция": {"flag": "🇸🇪", "kw": ["SE", "Sweden", "Stockholm", "🇸🇪"]},
    "Великобритания": {"flag": "🇬🇧", "kw": ["GB", "UK", "United Kingdom", "London", "🇬🇧"]},
    "США": {"flag": "🇺🇸", "kw": ["US", "United States", "USA", "🇺🇸"]},
    "Турция": {"flag": "🇹🇷", "kw": ["TR", "Turkey", "Istanbul", "🇹🇷"]},
}

HEADERS = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github.v3+json"}

def detect_country(name: str) -> str | None:
    nl = name.lower()
    for country, info in COUNTRIES.items():
        if any(kw.lower() in nl for kw in info["kw"]):
            return country
    return None

def decode_any(text: str) -> list[str]:
    text = text.strip()
    if not text:
        return []
    if "://" not in text:
        text += "=" * (-len(text) % 4)
        text = base64.b64decode(text).decode("utf-8", errors="ignore")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]

def get_github_file(filename: str) -> tuple[str, str | None]:
    url = f"https://github.com{REPO_OWNER}/{REPO_NAME}/contents/{filename}"
    resp = requests.get(url, headers=HEADERS, timeout=10)
    if resp.status_code == 200:
        data = resp.json()
        return base64.b64decode(data["content"]).decode("utf-8", errors="ignore"), data["sha"]
    return "", None

def link_to_xray_outbound(link: str, tag: str) -> dict | None:
    p = urllib.parse.urlparse(link)
    if p.scheme not in ("vless", "trojan") or not p.hostname or not p.username:
        return None
    q = dict(urllib.parse.parse_qsl(p.query))
    port = p.port or 443

    if p.scheme == "vless":
        u = {"id": p.username, "encryption": q.get("encryption", "none")}
        if q.get("flow"):
            u["flow"] = q["flow"]
        settings = {"vnext": [{"address": p.hostname, "port": port, "users": [u]}]}
    else:
        settings = {"servers": [{"address": p.hostname, "port": port, "password": p.username}]}

    net, sec = q.get("type", "tcp"), q.get("security", "none")
    stream = {"network": net, "security": sec}
    if sec == "tls":
        stream["tlsSettings"] = {"serverName": q.get("sni", p.hostname), "fingerprint": q.get("fp", "chrome"), "allowInsecure": False}
    elif sec == "reality":
        stream["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"), "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""), "spiderX": q.get("spx", "/")}

    if net == "ws":
        stream["wsSettings"] = {"path": q.get("path", "/"), "headers": {"Host": q.get("host", q.get("sni", p.hostname))}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("serviceName", "")}

    return {"tag": tag, "protocol": p.scheme, "settings": settings, "streamSettings": stream}

def build_announce_header() -> str:
    now_str = datetime.now(timezone(timedelta(hours=3))).strftime("%d.%m.%Y %H:%M МСК")
    announce_text = (
        f"   последнее обновление : {now_str}\n"
        "     перед подключением проверяйте пинг - ⏱️ \n"
        "            не работает? обновите - 🔄️\n"
        "             тг канал @hiddenwikipedia"
    )
    return "#announce:  base64: " + base64.b64encode(announce_text.encode("utf-8")).decode("utf-8")

def send_telegram_report(country_counts: dict[str, int], manual_count: int):
    if not TG_BOT_TOKEN or not TG_CHANNEL_ID:
        return
    sorted_c = sorted([(c, cnt) for c, cnt in country_counts.items() if cnt > 0], key=lambda x: x[1], reverse=True)
    countries_block = "\n".join(f"{COUNTRIES[c]['flag']} {c} — {cnt}" for c, cnt in sorted_c)

    msg = (
        "<b>HAVEN · ОБНОВЛЕНИЕ</b>\n\n"
        "Серверы обновлены, добавлены новые локации.\n\n"
        "— Новые серверы —\n\n"
        f"{countries_block}\n\n"
        "— Статус —\n"
        "Белые списки: обновил\n"
        f"Доступно сейчас: {manual_count} шт.\n\n"
        "Обновите подписку, чтобы получить актуальные конфигурации.\n\n"
        "<blockquote>"
        "Наш бот в котором можно получить подписки\n"
        "@HavenVPNrobot\n\n"
        "Поддержать проект донатом\n"
        "https://cloudtips.ru"
        "Поддержать криптой (Tonkeeper)\n"
        "<code>UQCU_NLnOAZOVdjVMQWQISjjjG2xxvuNP</code>"
        "</blockquote>\n"
        "Как вам обновление?\n"
        "❤️ имба   🗿 норм\n"
        "👎 ужасно"
    )
    tg_url = f"https://telegram.org{TG_BOT_TOKEN}/sendMessage"
    requests.post(tg_url, json={"chat_id": TG_CHANNEL_ID, "text": msg, "parse_mode": "HTML", "disable_web_page_preview": True}, timeout=10)

def update_subscription():
    auto_raw, auto_sha = get_github_file(AUTO_FILE)
    if not auto_raw:
        return

    headers_list, json_lines, started = [], [], False
    for line in auto_raw.splitlines():
        if not started and line.strip().startswith("#"):
            if not line.strip().startswith("#announce:"):
                headers_list.append(line)
        else:
            started = True
            json_lines.append(line)

    xray_config = json.loads("\n".join(json_lines))
    manual_raw, _ = get_github_file(MANUAL_FILE)
    manual_links = decode_any(manual_raw)
    all_links = list(manual_links)

    for url in SOURCE_URLS:
        try:
            r = requests.get(url, timeout=10)
            r.raise_for_status()
            all_links.extend(decode_any(r.text))
        except Exception:
            continue

    seen, counts, outbounds, tags, idx = set(), {c: 0 for c in COUNTRIES}, [], [], 1
    for link in all_links:
        if all(c >= LIMIT_PER_COUNTRY for c in counts.values()):
            break
        if not link.startswith(("vless://", "trojan://")):
            continue
        base_part, name_enc = link.split("#", 1) if "#" in link else (link, "")
        if base_part in seen:
            continue
        country = detect_country(urllib.parse.unquote(name_enc))
        if not country or counts[country] >= LIMIT_PER_COUNTRY:
            continue
        tag = f"HavenVPN | {country} #{idx}"
        ob = link_to_xray_outbound(link, tag)
        if ob:
            seen.add(base_part)
            counts[country] += 1
            outbounds.append(ob)
            tags.append(tag)
            idx += 1

    if not outbounds:
        return

    headers_list.append(build_announce_header())
    sys_obs = [ob for ob in xray_config.get("outbounds", []) if ob.get("protocol") in ("freedom", "blackhole", "dns")]
    xray_config["outbounds"] = outbounds + sys_obs

    if isinstance(xray_config.get("observatory"), dict):
        xray_config["observatory"]["subjectSelector"] = tags
    for b in xray_config.get("routing", {}).get("balancers", []):
        b["selector"] = tags

    final_text = "\n".join(headers_list) + "\n\n" + json.dumps(xray_config, ensure_ascii=False, indent=2)
    encoded = base64.b64encode(final_text.encode("utf-8")).decode("utf-8")

    api_url = f"https://github.com{REPO_OWNER}/{REPO_NAME}/contents/{AUTO_FILE}"
    res = requests.put(api_url, headers=HEADERS, json={"message": "Auto-update HavenAuto", "content": encoded, "sha": auto_sha})
    if res.status_code in (200, 201):
        send_telegram_report(counts, len(manual_links))

if __name__ == "__main__":
    update_subscription()
