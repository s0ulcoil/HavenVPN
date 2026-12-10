import os, base64, json, hashlib, time, socket, subprocess, urllib.parse, requests
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta

GITHUB_TOKEN = os.getenv("GH_TOKEN", "")
REPO_OWNER, REPO_NAME = "s0ulcoil", "HavenVPN"
MANUAL_FILE, AUTO_FILE = "Haven", "HavenAuto"
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "")
TG_CHANNEL_ID = os.getenv("TG_CHANNEL_ID", "")

LIMIT_PER_COUNTRY = 2
LIMIT_WHITELIST = 10

RAW_HOST = ".".join(["raw", "githubusercontent", "com"])
API_HOST = ".".join(["api", "github", "com"])
TG_HOST = ".".join(["api", "telegram", "org"])
DONATE_HOST = ".".join(["pay", "cloudtips", "ru"])
PING_HOST = ".".join(["cp", "cloudflare", "com"])
SOURCE_URLS = [f"https://{RAW_HOST}/Remiuc0ff/vpn-hiddifycode/refs/heads/main/sigridforum"]

WHITELIST_SNI_KW = [
    "cdn", "whitelist", "white", "yandex", "vk.com", "mail.ru", "sber",
    "rutube", "ok.ru", "dzen", "ozon", "wildberries", "gosuslugi", "avito",
    "tinkoff", "mts", "megafon", "beeline", "tele2", "rostel"
]

COUNTRIES = {
    "Белые списки": {"flag": "🇷🇺", "code": "bs", "kw": ["бел. списков", "белых списков", "whitelist", "обход бел", "cdn"]},
    "Латвия": {"flag": "🇱🇻", "code": "lv", "kw": ["LV", "Latvia", "Riga", "🇱🇻"]},
    "Швеция": {"flag": "🇸🇪", "code": "se", "kw": ["SE", "Sweden", "Stockholm", "🇸🇪"]},
    "Польша": {"flag": "🇵🇱", "code": "pl", "kw": ["PL", "Poland", "Warsaw", "🇵🇱"]},
    "Германия": {"flag": "🇩🇪", "code": "de", "kw": ["DE", "Germany", "Frankfurt", "🇩🇪"]},
    "Финляндия": {"flag": "🇫🇮", "code": "fi", "kw": ["FI", "Finland", "Helsinki", "🇫🇮"]},
}

HEADERS = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github.v3+json"}

def gh_api_url(fn: str) -> str:
    return f"https://{API_HOST}/repos/{REPO_OWNER}/{REPO_NAME}/contents/{fn}"

def detect_category(link: str, name: str) -> str | None:
    try:
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(link).query))
        for val in (q.get("sni", "").lower().strip(), q.get("host", "").lower().strip()):
            if val.endswith((".ru", ".su", ".рф")) or any(kw in val for kw in WHITELIST_SNI_KW):
                return "Белые списки"
    except Exception:
        pass
    nl = name.lower()
    for c, info in COUNTRIES.items():
        if any(kw.lower() in nl for kw in info["kw"]):
            return c
    return None

def split_headers_and_body(raw: str) -> tuple[list[str], str, str]:
    h, b, started, last_hash = [], [], False, ""
    for line in raw.splitlines():
        s = line.strip()
        if not started and s.startswith("#"):
            if s.startswith("#last-hash:"):
                last_hash = s.split(":", 1)[1].strip()
            elif not s.startswith("#announce:"):
                h.append(line)
        else:
            started = True
            b.append(line)
    return h, "\n".join(b).strip(), last_hash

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
        return {"tag": tag, "protocol": "hysteria", "settings": {"address": p.hostname, "port": port, "version": 2}, "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": tls, "hysteriaSettings": {"auth": urllib.parse.unquote(p.username), "version": 2}}}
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
        stream["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"), "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""), "spiderX": q.get("spx", "/")}
    if net == "ws":
        stream["wsSettings"] = {"path": q.get("path", "/"), "headers": {"Host": q.get("host", q.get("sni", p.hostname))}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("serviceName", "")}
    return {"tag": tag, "protocol": "vless", "settings": {"vnext": [{"address": p.hostname, "port": port, "users": [u]}]}, "streamSettings": stream}

def check_outbound_alive(ob: dict) -> bool:
    """Поднимает временный Xray на свободном порту и проверяет реальный отклик сервера."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        local_port = s.getsockname()[1]
    test_cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": local_port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [ob]
    }
    cfg_path = f"/tmp/xray_test_{local_port}.json"
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(test_cfg, f)
    proc = subprocess.Popen(["xray", "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    alive = False
    try:
        time.sleep(0.35)
        proxies = {"http": f"socks5h://127.0.0.1:{local_port}", "https": f"socks5h://127.0.0.1:{local_port}"}
        r = requests.get(f"http://{PING_HOST}/generate_204", proxies=proxies, timeout=3.5)
        alive = r.status_code in (200, 204)
    except Exception:
        alive = False
    finally:
        proc.terminate()
        proc.wait(timeout=2)
        if os.path.exists(cfg_path):
            os.remove(cfg_path)
    return alive

def build_announce_header() -> str:
    now_str = datetime.now(timezone(timedelta(hours=3))).strftime("%d.%m.%Y %H:%M МСК")
    txt = f"   последнее обновление : {now_str}\n     перед подключением проверяйте пинг - ⏱️ \n            не работает? обновите - 🔄️\n             тг канал @hiddenwikipedia"
    return "#announce:  base64: " + base64.b64encode(txt.encode("utf-8")).decode("utf-8")

def send_telegram_report(counts: dict[str, int], wl_count: int):
    if not TG_BOT_TOKEN or not TG_CHANNEL_ID:
        return
    sorted_c = sorted([(c, cnt) for c, cnt in counts.items() if cnt > 0], key=lambda x: x[1], reverse=True)
    c_block = "\n".join(f"{COUNTRIES[c]['flag']} {c} — {cnt}" for c, cnt in sorted_c)
    msg = (
        "<b>HAVEN · ОБНОВЛЕНИЕ</b>\n\nСерверы обновлены, добавлены новые локации.\n\n— Новые серверы —\n\n"
        f"{c_block}\n\n— Статус —\nБелые списки: обновил\nДоступно сейчас: {wl_count} шт.\n\n"
        "Обновите подписку, чтобы получить актуальные конфигурации.\n\n<blockquote>"
        "Наш бот в котором можно получить подписки\n@HavenVPNrobot\n\nПоддержать проект донатом\n"
        f"https://{DONATE_HOST}/p/5d840674\n\nПоддержать криптой (Tonkeeper)\n"
        "<code>UQCU_NLnOAZOVdjVMQWQISjjjG2xxvuNP</code></blockquote>\n"
        "Как вам обновление?\n❤️ имба   🗿 норм\n👎 ужасно"
    )
    requests.post(f"https://{TG_HOST}/bot{TG_BOT_TOKEN}/sendMessage", json={"chat_id": TG_CHANNEL_ID, "text": msg, "parse_mode": "HTML", "disable_web_page_preview": True}, timeout=10)

def update_subscriptions():
    m_raw, m_sha = get_github_file(MANUAL_FILE)
    a_raw, a_sha = get_github_file(AUTO_FILE)
    if not a_raw:
        return
    m_hdr, m_body, _ = split_headers_and_body(m_raw)
    a_hdr, a_body, old_hash = split_headers_and_body(a_raw)
    cfg = json.loads(a_body)
    all_links = [l for l in decode_links(m_body) if "vip" in urllib.parse.unquote(l).lower()]
    for url in SOURCE_URLS:
        try:
            r = requests.get(url, timeout=15)
            r.raise_for_status()
            all_links.extend(decode_links(r.text))
        except Exception:
            continue

    seen, candidates = set(), []
    for link in all_links:
        if not link.startswith(("vless://", "hysteria2://", "hy2://")):
            continue
        base, name_enc = link.split("#", 1) if "#" in link else (link, "")
        if base in seen:
            continue
        c = detect_category(link, urllib.parse.unquote(name_enc))
        if not c:
            continue
        ob = link_to_xray_outbound(link, "test")
        if not ob:
            continue
        seen.add(base)
        candidates.append((c, base, ob))

    # Проверяем все подходящие ключи параллельно в 10 потоков
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda item: check_outbound_alive(item[2]), candidates))

    counts = {c: 0 for c in COUNTRIES}
    obs_main, tags_main, ready_main = [], [], []
    obs_bs, tags_bs, ready_bs = [], [], []

    for (c, base, ob), is_alive in zip(candidates, results):
        if not is_alive:
            continue
        max_limit = LIMIT_WHITELIST if c == "Белые списки" else LIMIT_PER_COUNTRY
        if counts[c] >= max_limit:
            continue
        counts[c] += 1
        num = counts[c]
        flag = COUNTRIES[c]["flag"]
        link_str = f"{base}#{urllib.parse.quote(f'HavenVPN | {flag} {c} #{num}')}"
        tag_str = f"{COUNTRIES[c]['code']}{num}"
        ob["tag"] = tag_str
        if c == "Белые списки":
            ready_bs.append(link_str)
            obs_bs.append(ob)
            tags_bs.append(tag_str)
        else:
            ready_main.append(link_str)
            obs_main.append(ob)
            tags_main.append(tag_str)

    ready = ready_main + ready_bs
    obs = obs_main + obs_bs
    tags = tags_main + tags_bs
    if not obs:
        print("Ни один сервер не прошел проверку пинга.")
        return

    new_hash = hashlib.sha256("\n".join(ready).encode("utf-8")).hexdigest()[:16]
    if new_hash == old_hash:
        print("Рабочие ключи не изменились. Пропускаем обновление.")
        return

    ann = build_announce_header()
    hash_line = f"#last-hash: {new_hash}"
    m_hdr.extend([hash_line, ann])
    ok_m = put_github_file(MANUAL_FILE, "\n".join(m_hdr) + "\n\n" + "\n".join(ready), m_sha, "Auto-update Haven")
    a_hdr.extend([hash_line, ann])
    cfg["inbounds"] = [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"accounts": [{"pass": "MlQC5PptQmoR", "user": "happ-socks"}], "auth": "password", "udp": True}, "sniffing": {"destOverride": ["http", "tls", "quic"], "enabled": True}, "tag": "socks"}]
    cfg["outbounds"] = obs + [ob for ob in cfg.get("outbounds", []) if ob.get("protocol") in ("freedom", "blackhole", "dns")]
    cfg.pop("observatory", None)
    cfg["burstObservatory"] = {"pingConfig": {"destination": f"http://{PING_HOST}/generate_204", "interval": "1m", "sampling": 3, "timeout": "5s"}, "subjectSelector": tags}
    for b in cfg.get("routing", {}).get("balancers", []):
        b["selector"] = tags
        b["fallbackTag"] = "direct"
    ok_a = put_github_file(AUTO_FILE, "\n".join(a_hdr) + "\n\n" + json.dumps(cfg, ensure_ascii=False, indent=2), a_sha, "Auto-update HavenAuto")
    if ok_m and ok_a:
        print(f"Обновлено рабочих ключей: {len(obs)} шт.")
        send_telegram_report(counts, counts["Белые списки"])

if __name__ == "__main__":
    update_subscriptions()
