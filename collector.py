import requests
import base64
import re
import socket
import yaml
import json
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import hashlib

SOURCES = [
    "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/v2ray-base64.txt",
    "https://clashfree.cc/sub/v2ray.txt",
    "https://github.com/learnLi/free-nodes/releases/latest/download/list.txt",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt",
]

HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
MAX_NODES = 80
TCP_TIMEOUT = 1.8
OUTPUT_V2RAY = "output/v2ray.txt"
OUTPUT_CLASH = "output/clash.yaml"

def fetch(url):
    try:
        r = requests.get(url, headers=HEADERS, timeout=10)
        if r.status_code == 200 and len(r.content) > 40:
            return r.text
    except:
        pass
    return ""

def is_junk(text):
    return any(k in text for k in ["剩余流量", "到期", "机场", "加群", "订阅", "过期", "流量不足"])

def safe_name(name, idx):
    # 强制清理名称，只留安全字符
    name = re.sub(r'[^\w\u4e00-\u9fff\-]', '', str(name))[:20]
    return f"{name or 'Node'}-{idx}"

def get_fp(node):
    m = re.search(r'@([^:/?#]+):(\d+)', node) or re.search(r'//([^:/?#]+):(\d+)', node)
    if m:
        return f"{node.split('://')[0]}|{m.group(1)}|{m.group(2)}"
    return hashlib.md5(node.encode()).hexdigest()

def tcp_ok(host, port):
    try:
        socket.create_connection((host, int(port)), timeout=TCP_TIMEOUT).close()
        return True
    except:
        return False

def extract(text):
    nodes = set()
    for line in text.splitlines():
        line = line.strip()
        if line and not is_junk(line) and line.startswith(("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://")):
            nodes.add(line)
    try:
        decoded = base64.b64decode(text + "===").decode("utf-8", errors="ignore")
        for line in decoded.splitlines():
            line = line.strip()
            if line.startswith(("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://")) and not is_junk(line):
                nodes.add(line)
    except:
        pass
    return nodes

def parse(link, idx):
    try:
        if link.startswith("ss://"):
            rest = link[5:]
            name = "SS"
            if "#" in rest:
                rest, name = rest.rsplit("#", 1)
            if "@" in rest:
                user, hp = rest.split("@", 1)
                method, pwd = user.split(":", 1)
                host, port = hp.split(":")
            else:
                d = base64.b64decode(rest + "==").decode()
                method, pwd, host, port = re.split(r'[:@]', d)[:4]
            return {
                "name": safe_name(name, idx),
                "type": "ss",
                "server": host,
                "port": int(port),
                "cipher": method,
                "password": pwd,
                "udp": True
            }

        if link.startswith("vmess://"):
            data = json.loads(base64.b64decode(link[8:] + "==").decode())
            return {
                "name": safe_name(data.get("ps") or "VMess", idx),
                "type": "vmess",
                "server": data["add"],
                "port": int(data.get("port", 443)),
                "uuid": data["id"],
                "alterId": int(data.get("aid", 0)),
                "cipher": data.get("scy") or "auto",
                "network": data.get("net") or "tcp",
                "tls": data.get("tls") == "tls",
                "udp": True
            }

        if link.startswith("vless://"):
            p = urllib.parse.urlparse(link)
            q = dict(urllib.parse.parse_qsl(p.query))
            proxy = {
                "name": safe_name(p.fragment or "VLESS", idx),
                "type": "vless",
                "server": p.hostname,
                "port": int(p.port or 443),
                "uuid": p.username,
                "network": q.get("type") or "tcp",
                "tls": q.get("security") in ("tls", "reality"),
                "udp": True,
                "client-fingerprint": q.get("fp") or "chrome"
            }
            if q.get("sni"):
                proxy["servername"] = q["sni"]
            if q.get("flow"):
                proxy["flow"] = q["flow"]
            return proxy

        if link.startswith("trojan://"):
            p = urllib.parse.urlparse(link)
            q = dict(urllib.parse.parse_qsl(p.query))
            return {
                "name": safe_name(p.fragment or "Trojan", idx),
                "type": "trojan",
                "server": p.hostname,
                "port": int(p.port or 443),
                "password": p.username,
                "udp": True,
                "sni": q.get("sni") or p.hostname
            }

        if link.startswith(("hysteria2://", "hy2://")):
            p = urllib.parse.urlparse(link)
            q = dict(urllib.parse.parse_qsl(p.query))
            return {
                "name": safe_name(p.fragment or "Hy2", idx),
                "type": "hysteria2",
                "server": p.hostname,
                "port": int(p.port or 443),
                "password": p.username or "",
                "sni": q.get("sni") or p.hostname,
                "skip-cert-verify": True
            }
    except:
        return None
    return None

def main():
    print("开始收集", datetime.now())
    raw = set()
    with ThreadPoolExecutor(max_workers=6) as ex:
        for c in ex.map(fetch, SOURCES):
            if c:
                raw.update(extract(c))

    print("原始:", len(raw))
    uniq = {}
    for n in raw:
        fp = get_fp(n)
        if fp not in uniq:
            uniq[fp] = n
    cands = list(uniq.values())
    print("去重:", len(cands))

    links = []
    for n in cands:
        m = re.search(r'@([^:/?#]+):(\d+)', n) or re.search(r'//([^:/?#]+):(\d+)', n)
        if m and tcp_ok(m.group(1), m.group(2)):
            links.append(n)
        if len(links) >= MAX_NODES:
            break
    print("存活:", len(links))

    proxies = []
    for i, link in enumerate(links, 1):
        p = parse(link, i)
        if p:
            proxies.append(p)

    print("转换成功:", len(proxies))

    if links:
        with open(OUTPUT_V2RAY, "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(links).encode()).decode())

    config = {
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "auto",
                "type": "url-test",
                "proxies": [p["name"] for p in proxies],
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300
            },
            {
                "name": "select",
                "type": "select",
                "proxies": ["auto"] + [p["name"] for p in proxies]
            }
        ],
        "rules": ["MATCH,select"]
    }

    with open(OUTPUT_CLASH, "w", encoding="utf-8") as f:
        yaml.dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False)

    print("完成")

if __name__ == "__main__":
    main()
