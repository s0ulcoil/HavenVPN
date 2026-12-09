import os
import base64
import json
import urllib.parse
import requests

GITHUB_TOKEN = os.getenv("GH_TOKEN", "")
REPO_OWNER = "s0ulcoil"
REPO_NAME = "HavenVPN"
MANUAL_FILE = "Haven"
AUTO_FILE = "HavenAuto"

TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "")
TG_CHANNEL_ID = os.getenv("TG_CHANNEL_ID", "")

LIMIT_PER_COUNTRY = 3

# ВСТАВЬТЕ СЮДА ССЫЛКИ НА ЧУЖИЕ ПОДПИСКИ:
SOURCE_URLS = [
    "https://github.com/Remiuc0ff/vpn-hiddifycode/raw/refs/heads/main/sigridforum",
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

HEADERS = {
    "Authorization": f"token {GITHUB_TOKEN}",
    "Accept": "application/vnd.github.v3+json",
}

def detect_country(name: str) -> str | None:
    name_lower = name.lower()
    for country, info in COUNTRIES.items():
        if any(kw.lower() in name_lower for kw in info["kw"]):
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
    url = "https://" + f"https://github.com{REPO_OWNER}/{REPO_NAME}/contents/{filename}"
    resp = requests.get(url, headers=HEADERS, timeout=10)
    if resp.status_code == 200:
        data = resp.json()
        content = base64.b64decode(data["content"]).decode("utf-8", errors="ignore")
        return content, data["sha"]
    return "", None

def link_to_xray_outbound(link: str, tag: str) -> dict | None:
    parsed = urllib.parse.urlparse(link)
    protocol = parsed.scheme
    if protocol not in ("vless", "trojan"):
        return None

    params = dict(urllib.parse.parse_qsl(parsed.query))
    address = parsed.hostname
    port = parsed.port or 443
    user_id = parsed.username

    if not address or not user_id:
        return None

    if protocol == "vless":
        vnext_user = {"id": user_id, "encryption": params.get("encryption", "none")}
        if params.get("flow"):
            vnext_user["flow"] = params["flow"]
        settings = {"vnext": [{"address": address, "port": port, "users": [vnext_user]}]}
    else:
        settings = {"servers": [{"address": address, "port": port, "password": user_id}]}

    network = params.get("type", "tcp")
    security = params.get("security", "none")
    stream = {"network": network, "security": security}

    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": params.get("sni", address),
            "fingerprint": params.get("fp", "chrome"),
            "allowInsecure": False,
        }
    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": params.get("sni", ""),
            "fingerprint": params.get("fp", "chrome"),
            "publicKey": params.get("pbk", ""),
            "shortId": params.get("sid", ""),
            "spiderX": params.get("spx", "/"),
        }

    if network == "ws":
        stream["wsSettings"] = {
            "path": params.get("path", "/"),
            "headers": {"Host": params.get("host", params.get("sni", address))},
        }
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": params.get("serviceName", "")}

    return {
        "tag": tag,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream,
    }

def send_telegram_report(country_counts: dict[str, int], manual_count: int):
    if not TG_BOT_TOKEN or not TG_CHANNEL_ID:
        return

    sorted_countries = sorted(
        [(c, cnt) for c, cnt in country_counts.items() if cnt > 0],
        key=lambda x: x[1],
        reverse=True
    )

    countries_block = "\n".join(
        f"{COUNTRIES[country]['flag']} {country} — {count}"
        for country, count in sorted_countries
    )

    donate_url = "https://" + "pay.cloudtips.ru/p/5d840674"

    message_text = (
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
        f"{donate_url}\n\n"
        "Поддержать криптой (Tonkeeper)\n"
        "<code>UQCU_NLnOAZOVdjVMQWQISjjjG2xxvuNP</code>"
        "</blockquote>\n"
        "Как вам обновление?\n"
        "❤️ имба   🗿 норм\n"
        "👎 ужасно"
    )

    tg_url = "https://" + f"api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": TG_CHANNEL_ID,
        "text": message_text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    try:
        r = requests.post(tg_url, json=payload, timeout=10)
        if r.status_code != 200:
            print(f"Ошибка Telegram API: {r.text}")
    except Exception as e:
        print(f"Ошибка отправки в Telegram: {e}")

def update_subscription():
    auto_raw, auto_sha = get_github_file(AUTO_FILE)
    if not auto_raw:
        print("Не удалось загрузить HavenAuto")
        return

    header_lines, json_lines, json_started = [], [], False
    for line in auto_raw.splitlines():
        if not json_started and line.strip().startswith("#"):
            header_lines.append(line)
        else:
            json_started = True
            json_lines.append(line)

    try:
        xray_config = json.loads("\n".join(json_lines))
    except json.JSONDecodeError as e:
        print(f"Ошибка JSON в HavenAuto: {e}")
        return

    manual_raw, _ = get_github_file(MANUAL_FILE)
    manual_links = decode_any(manual_raw)
    all_links = list(manual_links)

    for url in SOURCE_URLS:
        if "example.com" in url:
            continue
        try:
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            all_links.extend(decode_any(resp.text))
        except Exception as e:
            print(f"Ошибка загрузки {url}: {e}")

    unique_servers = set()
    country_counts = {c: 0 for c in COUNTRIES}
    new_proxy_outbounds = []
    new_tags = []
    counter = 1

    for link in all_links:
        if all(c >= LIMIT_PER_COUNTRY for c in country_counts.values()):
            break
        if not link.startswith(("vless://", "trojan://")):
            continue

        base_part, old_name_enc = link.split("#", 1) if "#" in link else (link, "")
        if base_part in unique_servers:
            continue

        country = detect_country(urllib.parse.unquote(old_name_enc))
        if not country or country_counts[country] >= LIMIT_PER_COUNTRY:
            continue

        tag = f"HavenVPN | {country} #{counter}"
        outbound = link_to_xray_outbound(link, tag)
        if outbound:
            unique_servers.add(base_part)
            country_counts[country] += 1
            new_proxy_outbounds.append(outbound)
            new_tags.append(tag)
            counter += 1

    if not new_proxy_outbounds:
        print("Подходящих ключей не найдено.")
        return

    system_outbounds = [
        ob for ob in xray_config.get("outbounds", [])
        if ob.get("protocol") in ("freedom", "blackhole", "dns")
    ]
    xray_config["outbounds"] = new_proxy_outbounds + system_outbounds

    if "observatory" in xray_config and isinstance(xray_config["observatory"], dict):
        xray_config["observatory"]["subjectSelector"] = new_tags

    if "routing" in xray_config and "balancers" in xray_config["routing"]:
        for balancer in xray_config["routing"]["balancers"]:
            balancer["selector"] = new_tags

    final_content = "\n".join(header_lines) + "\n\n" + json.dumps(xray_config, ensure_ascii=False, indent=2)
    encoded_content = base64.b64encode(final_content.encode("utf-8")).decode("utf-8")

    api_url = "https://" + f"https://github.com{REPO_OWNER}/{REPO_NAME}/contents/{AUTO_FILE}"
    payload = {
        "message": "Auto-update HavenAuto",
        "content": encoded_content,
        "sha": auto_sha,
    }
    put_resp = requests.put(api_url, headers=HEADERS, json=payload)
    if put_resp.status_code in (200, 201):
        print("HavenAuto обновлен!")
        send_telegram_report(country_counts, len(manual_links))
    else:
        print(f"Ошибка GitHub API ({put_resp.status_code}): {put_resp.text}")

if __name__ == "__main__":
    update_subscription()
