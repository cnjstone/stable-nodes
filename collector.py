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
    "https://gh-proxy.com/raw.githubusercontent.com/yy1588133/proxy-pool/main/v2ray.txt",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
}

MAX_NODES = 120
TCP_TIMEOUT = 2.0
OUTPUT_V2RAY = "output/v2ray.txt"
OUTPUT_CLASH = "output/clash.yaml"

def fetch(url):
    try:
        r = requests.get(url, headers=HEADERS, timeout=10)
        if r.status_code == 200 and len(r.content) > 50:
            return r.text
    except Exception as e:
        print(f"fetch fail: {e}")
    return ""

def is_junk(text):
    junk = ["剩余流量", "到期", "机场", "加群", "订阅", "免费试用", "过期", "流量不足"]
    return any(k in text for k in junk)

def get_fingerprint(node):
    try:
        if "://" not in node:
            return hashlib.md5(node.encode()).hexdigest()
        proto = node.split("://")[0].lower()
        m = re.search(r'@([^:/?#]+):(\d+)', node) or re.search(r'//([^:/?#]+):(\d+)', node)
        if m:
            return f"{proto}|{m.group(1).lower()}|{m.group(2)}"
    except:
        pass
    return hashlib.md5(node.encode()).hexdigest()

def tcp_check(host, port):
    try:
        socket.create_connection((host, int(port)), timeout=TCP_TIMEOUT).close()
        return True
    except:
        return False

def extract_nodes(text):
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

def clean_dict(d):
    """去掉值为 None 的键，防止 yaml 出问题"""
    return {k: v for k, v in d.items() if v is not None}

def parse_link(link):
    try:
        if link.startswith("ss://"):
            rest = link[5:]
            name = "SS"
            if "#" in rest:
                rest, name = rest.rsplit("#", 1)
                name = urllib.parse.unquote(name)[:25]
            if "@" in rest:
                user, hostport = rest.split("@", 1)
                method, password = user.split(":", 1)
                host, port = hostport.split(":")
            else:
                decoded = base64.b64decode(rest + "==").decode()
                parts = re.split(r'[:@]', decoded)
                method, password, host, port = parts[0], parts[1], parts[2], parts[3]
            return clean_dict({
                "name": name,
                "type": "ss",
                "server": host,
                "port": int(port),
                "cipher": method,
                "password": password,
                "udp": True
            })

        elif link.startswith("vmess://"):
            data = json.loads(base64.b64decode(link[8:] + "==").decode())
            name = str(data.get("ps") or data.get("remark") or "VMess")[:30]
            proxy = {
                "name": name,
                "type": "vmess",
                "server": data.get("add"),
                "port": int(data.get("port", 443)),
                "uuid": data.get("id"),
                "alterId": int(data.get("aid", 0)),
                "cipher": data.get("scy") or "auto",
                "network": data.get("net") or "tcp",
                "tls": bool(data.get("tls") == "tls"),
                "udp": True
            }
            if data.get("net") == "ws":
                proxy["ws-opts"] = {
                    "path": data.get("path") or "/",
                    "headers": {"Host": data.get("host") or data.get("add") or ""}
                }
            return clean_dict(proxy)

        elif link.startswith("vless://"):
            parsed = urllib.parse.urlparse(link)
            params = dict(urllib.parse.parse_qsl(parsed.query))
            name = urllib.parse.unquote(parsed.fragment)[:30] if parsed.fragment else "VLESS"
            proxy = {
                "name": name,
                "type": "vless",
                "server": parsed.hostname,
                "port": int(parsed.port or 443),
                "uuid": parsed.username,
                "network": params.get("type") or "tcp",
                "tls": params.get("security") in ("tls", "reality"),
                "udp": True,
                "client-fingerprint": params.get("fp") or "chrome"
            }
            if params.get("flow"):
                proxy["flow"] = params.get("flow")
            if params.get("sni"):
                proxy["servername"] = params.get("sni")
            if params.get("type") == "ws":
                proxy["ws-opts"] = {
                    "path": params.get("path") or "/",
                    "headers": {"Host": params.get("host") or parsed.hostname}
                }
            if params.get("security") == "reality":
                proxy["reality-opts"] = {
                    "public-key": params.get("pbk") or "",
                    "short-id": params.get("sid") or ""
                }
            return clean_dict(proxy)

        elif link.startswith("trojan://"):
            parsed = urllib.parse.urlparse(link)
            params = dict(urllib.parse.parse_qsl(parsed.query))
            name = urllib.parse.unquote(parsed.fragment)[:30] if parsed.fragment else "Trojan"
            proxy = {
                "name": name,
                "type": "trojan",
                "server": parsed.hostname,
                "port": int(parsed.port or 443),
                "password": parsed.username,
                "udp": True,
                "sni": params.get("sni") or parsed.hostname
            }
            if params.get("type") == "ws":
                proxy["ws-opts"] = {
                    "path": params.get("path") or "/",
                    "headers": {"Host": params.get("host") or parsed.hostname}
                }
            return clean_dict(proxy)

        elif link.startswith(("hysteria2://", "hy2://")):
            parsed = urllib.parse.urlparse(link)
            params = dict(urllib.parse.parse_qsl(parsed.query))
            name = urllib.parse.unquote(parsed.fragment)[:30] if parsed.fragment else "Hy2"
            return clean_dict({
                "name": name,
                "type": "hysteria2",
                "server": parsed.hostname,
                "port": int(parsed.port or 443),
                "password": parsed.username or "",
                "sni": params.get("sni") or parsed.hostname,
                "skip-cert-verify": True
            })
    except Exception as e:
        print(f"parse error: {e}")
    return None

def main():
    print(f"开始收集 {datetime.now()}")
    all_nodes = set()

    with ThreadPoolExecutor(max_workers=8) as ex:
        for content in ex.map(fetch, SOURCES):
            if content:
                all_nodes.update(extract_nodes(content))

    print(f"原始数量: {len(all_nodes)}")

    # 去重
    unique = {}
    for n in all_nodes:
        fp = get_fingerprint(n)
        if fp not in unique:
            unique[fp] = n
    candidates = list(unique.values())
    print(f"去重后: {len(candidates)}")

    # 简单过滤 + 限制数量
    final_links = []
    for link in candidates:
        host_port = re.search(r'@([^:/?#]+):(\d+)', link) or re.search(r'//([^:/?#]+):(\d+)', link)
        if host_port and tcp_check(host_port.group(1), host_port.group(2)):
            final_links.append(link)
        if len(final_links) >= MAX_NODES:
            break

    print(f"存活节点: {len(final_links)}")

    # 转 Clash
    proxies = []
    for i, link in enumerate(final_links):
        p = parse_link(link)
        if p:
            p["name"] = f"{p.get('name', '节点')}-{i+1}"
            proxies.append(p)

    print(f"成功转换: {len(proxies)}")

    # 写 V2Ray
    if final_links:
        with open(OUTPUT_V2RAY, "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(final_links).encode()).decode())

    # 写 Clash
    config = {
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "🚀 自动选择",
                "type": "url-test",
                "proxies": [p["name"] for p in proxies],
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300
            },
            {
                "name": "🎯 节点选择",
                "type": "select",
                "proxies": ["🚀 自动选择"] + [p["name"] for p in proxies]
            }
        ],
        "rules": [
            "GEOIP,CN,DIRECT",
            "MATCH,🚀 自动选择"
        ]
    }

    with open(OUTPUT_CLASH, "w", encoding="utf-8") as f:
        f.write(f"# 更新时间 {datetime.now()}\n# 节点数 {len(proxies)}\n\n")
        yaml.dump(config, f, allow_unicode=True, sort_keys=False)

    print("完成")

if __name__ == "__main__":
    main()
