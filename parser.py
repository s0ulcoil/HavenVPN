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

RAW_HOST = ".".join(["raw", "githubusercontent", "com"])
API_HOST = ".".join(["api", "github", "com"])
TG_HOST = ".".join(["api", "telegram", "org"])
DONATE_HOST = ".".join(["pay", "cloudtips", "ru"])

SOURCE_URLS = [
    f"https://{RAW_HOST}/Remiuc0ff/vpn-hiddifycode/refs/heads/main/sigridforum",
]

COUNTRIES = {
    "Белые списки": {"flag": "🇷🇺", "kw": ["бел. списков", "белых списков", "whitelist", "обход бел"]},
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

def gh_api_url(filename: str) -> str:
    return f"https://{API_HOST}/repos/{REPO_OWNER}/{REPO_NAME}/contents/{filename}"

def detect_country(name: str) -> str | None:
    nl = name.lower()
    for country, info in COUNTRIES.items():
        if any(kw.lower() in nl for kw in info["kw"]):
            return country
    return None

def split_headers_and_body(raw_text: str) -> tuple[list[str], str]:
    headers_list, body_lines, started = [], [], False
    for line in raw_text.splitlines():
        if not started and line.strip().startswith("#"):
            if not line.strip().startswith("#announce:"):
                headers_list.append(line)
        else:
            started = True
            body_lines.append(line)
    return headers_list, "\n".join(body_lines).strip()

def decode_links(body_text: str) -> list[str]:
    text = body_text.strip()
    if not text:
        return []
    if "://" not in text:
        text += "=" * (-len(text) % 4)
        text = base64.b64decode(text).decode("utf-8", errors="ignore")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]

def get_github_file(filename: str) -> tuple[str, str | None]:
    resp = requests.get(gh_api_url(filename), headers=HEADERS, timeout=10)
    if resp.status_code == 200:
        data = resp.json()
        return base64.b64decode(data["content"]).decode("utf-8", errors="ignore"), data["sha"]
    return "", None

def put_github_file(filename: str, text_content: str, sha: str | None, msg: str) -> bool:
    encoded = base64.b64encode(text_content.encode("utf-8")).decode("utf-8")
    payload = {"message": msg, "content": encoded}
    if sha:
        payload["sha"] = sha
    resp = requests.put(gh_api_url(filename), headers=HEADERS, json=payload, timeout=15)
    return resp.status_code in (200, 201)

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
    elif net == "xhttp":
        stream["xhttpSettings"] = {"path": q.get("path", "/"), "host": q.get("host", q.get("sni", p.hostname)), "mode": q.get("mode", "auto")}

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

def send_telegram_report(country_counts: dict[str, int], whitelist_count: int):
    if not TG_BOT_TOKEN or not TG_CHANNEL_ID:
        return
    sorted_c = sorted([(c, cnt) for c, cnt in country_counts.items() if cnt > 0], key=lambda x: x[1], reverse=True)
    countries_block = "\n".join(f"{COUNTRIES[c]['flag']} {c} — {cnt}" for c, cnt in sorted_c)
    donate_url = f"https://{DONATE_HOST}/p/5d840674"

    msg = (
        "<b>HAVEN · ОБНОВЛЕНИЕ</b>\n\n"
        "Серверы обновлены, добавлены новые локации.\n\n"
        "— Новые серверы —\n\n"
        f"{countries_block}\n\n"
        "— Статус —\n"
        "Белые списки: обновил\n"
        f"Доступно сейчас: {whitelist_count} шт.\n\n"
        "Обновите подписку, чтобы получить актуальные конфигурации.\n\n"
        "<blockquote>"
        "Наш бот в котором можно получить подписки\n"
        "@HavenVPNrobot\n\n"
        "Поддержать проект донатом\n"
        f"{donate_url}\n\n"
        "Поддержать криптой (Tonkeeper)\n"
        "<code>UQCU_NLnOAZOVdjVMQWQISjjjG2xxvuNP</code>"
        "</blockquote>\n"
        "Как вам обновление?\n"
        "❤️ имба   🗿 норм\n"
        "👎 ужасно"
    )
    tg_url = f"https://{TG_HOST}/bot{TG_BOT_TOKEN}/sendMessage"
    requests.post(tg_url, json={"chat_id": TG_CHANNEL_ID, "text": msg, "parse_mode": "HTML", "disable_web_page_preview": True}, timeout=10)

def update_subscriptions():
    manual_raw, manual_sha = get_github_file(MANUAL_FILE)
    auto_raw, auto_sha = get_github_file(AUTO_FILE)
    if not auto_raw:
        print("Не удалось загрузить HavenAuto")
        return

    manual_headers, manual_body = split_headers_and_body(manual_raw)
    auto_headers, auto_body = split_headers_and_body(auto_raw)
    xray_config = json.loads(auto_body)

    existing_links = decode_links(manual_body)
    vip_links = [l for l in existing_links if "vip" in urllib.parse.unquote(l).lower()]
    all_links = list(vip_links)

    for url in SOURCE_URLS:
        try:
            r = requests.get(url, timeout=15)
            r.raise_for_status()
            all_links.extend(decode_links(r.text))
        except Exception as e:
            print(f"Ошибка загрузки {url}: {e}")

    seen, counts, outbounds, tags, ready_links = set(), {c: 0 for c in COUNTRIES}, [], [], []

    for link in all_links:
        if all(c >= LIMIT_PER_COUNTRY for c in counts.values()):
            break
        if not link.startswith(("vless://", "trojan://", "hysteria2://")):
            continue
        base_part, name_enc = link.split("#", 1) if "#" in link else (link, "")
        if base_part in seen:
            continue
        country = detect_country(urllib.parse.unquote(name_enc))
        if not country or counts[country] >= LIMIT_PER_COUNTRY:
            continue

        seen.add(base_part)
        counts[country] += 1
        num = counts[country]
        flag = COUNTRIES[country]["flag"]
        tag = f"HavenVPN | {flag} {country} #{num}"

        ready_links.append(f"{base_part}#{urllib.parse.quote(tag)}")

        ob = link_to_xray_outbound(link, tag)
        if ob:
            outbounds.append(ob)
            tags.append(tag)

    if not ready_links:
        print("Подходящих ключей не найдено.")
        return

    announce_line = build_announce_header()

    manual_headers.append(announce_line)
    new_manual_text = "\n".join(manual_headers) + "\n\n" + "\n".join(ready_links)
    ok_manual = put_github_file(MANUAL_FILE, new_manual_text, manual_sha, "Auto-update Haven")

    auto_headers.append(announce_line)
    sys_obs = [ob for ob in xray_config.get("outbounds", []) if ob.get("protocol") in ("freedom", "blackhole", "dns")]
    xray_config["outbounds"] = outbounds + sys_obs

    for obs_key in ("observatory", "burstObservatory"):
        if isinstance(xray_config.get(obs_key), dict):
            xray_config[obs_key]["subjectSelector"] = tags

    for b in xray_config.get("routing", {}).get("balancers", []):
        b["selector"] = tags

    new_auto_text = "\n".join(auto_headers) + "\n\n" + json.dumps(xray_config, ensure_ascii=False, indent=2)
    ok_auto = put_github_file(AUTO_FILE, new_auto_text, auto_sha, "Auto-update HavenAuto")

    if ok_manual and ok_auto:
        print("Обе подписки успешно обновлены!")
        send_telegram_report(counts, counts["Белые списки"])

if __name__ == "__main__":
    update_subscriptions()
