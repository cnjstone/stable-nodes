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

# ==================== 配置 ====================
SOURCES = [
    "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/v2ray-base64.txt",
    "https://clashfree.cc/sub/v2ray.txt",
    "https://github.com/learnLi/free-nodes/releases/latest/download/list.txt",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt",
    "https://gh-proxy.com/raw.githubusercontent.com/yy1588133/proxy-pool/main/v2ray.txt",
    "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/clash.yaml",
    "https://clashfree.cc/sub/clash.yaml",
    "https://github.com/learnLi/free-nodes/releases/latest/download/list.meta.cn.yml",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
}

MAX_NODES = 150
TCP_TIMEOUT = 2.2
OUTPUT_V2RAY = "output/v2ray.txt"
OUTPUT_CLASH = "output/clash.yaml"

PRIORITY = ["hysteria2", "hy2", "vless", "trojan", "vmess", "ss"]

# ==================== 工具函数 ====================
def fetch(url):
    try:
        r = requests.get(url, headers=HEADERS, timeout=12)
        if r.status_code == 200 and len(r.content) > 80:
            return r.text
    except Exception as e:
        print(f"[失败] {url[:60]}... → {e}")
    return ""

def is_junk(text: str) -> bool:
    junk = ["剩余流量", "到期", "机场", "加群", "订阅", "免费试用", "请更新", "过期", "流量不足", "官网"]
    return any(k in text for k in junk)

def get_fingerprint(node: str) -> str:
    try:
        if "://" not in node:
            return hashlib.md5(node.encode()).hexdigest()
        proto, rest = node.split("://", 1)
        match = re.search(r'@([^:/?#]+):(\d+)', rest) or re.search(r'//([^:/?#]+):(\d+)', rest)
        if match:
            return f"{proto.lower()}|{match.group(1).lower()}|{match.group(2)}"
    except:
        pass
    return hashlib.md5(node.encode()).hexdigest()

def tcp_check(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=TCP_TIMEOUT):
            return True
    except:
        return False

def extract_host_port(node: str):
    try:
        rest = node.split("://", 1)[1]
        match = re.search(r'@([^:/?#]+):(\d+)', rest) or re.search(r'//([^:/?#]+):(\d+)', rest)
        if match:
            return match.group(1), int(match.group(2))
    except:
        pass
    return None, None

def extract_nodes_from_text(text: str) -> set:
    nodes = set()
    for line in text.splitlines():
        line = line.strip()
        if line and not is_junk(line) and line.startswith(("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://")):
            nodes.add(line)
    try:
        decoded = base64.b64decode(text + "===", validate=False).decode("utf-8", errors="ignore")
        for line in decoded.splitlines():
            line = line.strip()
            if line.startswith(("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://")) and not is_junk(line):
                nodes.add(line)
    except:
        pass
    return nodes

def score_node(node: str) -> int:
    score = 0
    lower = node.lower()
    for i, proto in enumerate(PRIORITY):
        if lower.startswith(proto + "://"):
            score += (len(PRIORITY) - i) * 12
            break
    host, port = extract_host_port(node)
    if host and port and tcp_check(host, port):
        score += 60
    return score

# ==================== 协议解析（转成 Clash 格式） ====================
def parse_ss(link: str) -> dict | None:
    try:
        # ss://method:password@host:port#name
        if not link.startswith("ss://"):
            return None
        rest = link[5:]
        if "#" in rest:
            rest, name = rest.split("#", 1)
            name = urllib.parse.unquote(name)[:30]
        else:
            name = "SS节点"
        
        if "@" in rest:
            userinfo, hostport = rest.split("@", 1)
            method, password = userinfo.split(":", 1)
            host, port = hostport.split(":")
        else:
            # 旧格式 base64
            decoded = base64.b64decode(rest + "==").decode()
            method, password, host, port = re.split(r'[:@]', decoded)
        
        return {
            "name": name or f"SS-{host}",
            "type": "ss",
            "server": host,
            "port": int(port),
            "cipher": method,
            "password": password,
            "udp": True
        }
    except:
        return None

def parse_vmess(link: str) -> dict | None:
    try:
        if not link.startswith("vmess://"):
            return None
        data = json.loads(base64.b64decode(link[8:] + "==").decode())
        name = data.get("ps") or data.get("remark") or f"VMess-{data.get('add')}"
        return {
            "name": str(name)[:40],
            "type": "vmess",
            "server": data.get("add"),
            "port": int(data.get("port", 443)),
            "uuid": data.get("id"),
            "alterId": int(data.get("aid", 0)),
            "cipher": data.get("scy", "auto"),
            "network": data.get("net", "tcp"),
            "tls": data.get("tls") == "tls",
            "udp": True,
            "servername": data.get("sni") or data.get("host") or "",
            "ws-opts": {
                "path": data.get("path", "/"),
                "headers": {"Host": data.get("host", "")}
            } if data.get("net") == "ws" else None
        }
    except:
        return None

def parse_vless(link: str) -> dict | None:
    try:
        if not link.startswith("vless://"):
            return None
        # vless://uuid@host:port?params#name
        parsed = urllib.parse.urlparse(link)
        uuid = parsed.username
        host = parsed.hostname
        port = parsed.port or 443
        params = dict(urllib.parse.parse_qsl(parsed.query))
        name = urllib.parse.unquote(parsed.fragment)[:40] if parsed.fragment else f"VLESS-{host}"
        
        proxy = {
            "name": name,
            "type": "vless",
            "server": host,
            "port": int(port),
            "uuid": uuid,
            "network": params.get("type", "tcp"),
            "tls": params.get("security") in ("tls", "reality"),
            "udp": True,
            "flow": params.get("flow", ""),
            "servername": params.get("sni") or params.get("host") or "",
            "client-fingerprint": params.get("fp", "chrome"),
        }
        
        if params.get("type") == "ws":
            proxy["ws-opts"] = {
                "path": params.get("path", "/"),
                "headers": {"Host": params.get("host", host)}
            }
        
        if params.get("security") == "reality":
            proxy["reality-opts"] = {
                "public-key": params.get("pbk", ""),
                "short-id": params.get("sid", "")
            }
        
        return proxy
    except Exception as e:
        return None

def parse_trojan(link: str) -> dict | None:
    try:
        if not link.startswith("trojan://"):
            return None
        parsed = urllib.parse.urlparse(link)
        password = parsed.username
        host = parsed.hostname
        port = parsed.port or 443
        params = dict(urllib.parse.parse_qsl(parsed.query))
        name = urllib.parse.unquote(parsed.fragment)[:40] if parsed.fragment else f"Trojan-{host}"
        
        return {
            "name": name,
            "type": "trojan",
            "server": host,
            "port": int(port),
            "password": password,
            "udp": True,
            "sni": params.get("sni") or host,
            "network": params.get("type", "tcp"),
            "ws-opts": {
                "path": params.get("path", "/"),
                "headers": {"Host": params.get("host", host)}
            } if params.get("type") == "ws" else None
        }
    except:
        return None

def parse_hysteria2(link: str) -> dict | None:
    try:
        if not (link.startswith("hysteria2://") or link.startswith("hy2://")):
            return None
        parsed = urllib.parse.urlparse(link)
        password = parsed.username or ""
        host = parsed.hostname
        port = parsed.port or 443
        params = dict(urllib.parse.parse_qsl(parsed.query))
        name = urllib.parse.unquote(parsed.fragment)[:40] if parsed.fragment else f"Hy2-{host}"
        
        return {
            "name": name,
            "type": "hysteria2",
            "server": host,
            "port": int(port),
            "password": password,
            "sni": params.get("sni") or host,
            "skip-cert-verify": True,
            "udp": True
        }
    except:
        return None

def convert_to_clash(node: str) -> dict | None:
    if node.startswith("ss://"):
        return parse_ss(node)
    elif node.startswith("vmess://"):
        return parse_vmess(node)
    elif node.startswith("vless://"):
        return parse_vless(node)
    elif node.startswith("trojan://"):
        return parse_trojan(node)
    elif node.startswith(("hysteria2://", "hy2://")):
        return parse_hysteria2(node)
    return None

# ==================== 主流程 ====================
def main():
    print(f"\n===== 开始收集 {datetime.now()} =====")
    all_raw = set()

    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(fetch, url): url for url in SOURCES}
        for future in as_completed(futures):
            content = future.result()
            if content:
                nodes = extract_nodes_from_text(content)
                all_raw.update(nodes)
                print(f"  → 提取到 {len(nodes)} 个")

    print(f"原始节点: {len(all_raw)}")

    # 去重
    unique = {}
    for node in all_raw:
        if is_junk(node):
            continue
        fp = get_fingerprint(node)
        if fp not in unique:
            unique[fp] = node
    candidates = list(unique.values())
    print(f"去重后: {len(candidates)}")

    # 打分排序
    scored = sorted([(score_node(n), n) for n in candidates], key=lambda x: x[0], reverse=True)
    final_share_links = [n for s, n in scored[:MAX_NODES] if s > 0]
    print(f"精选分享链接: {len(final_share_links)}")

    # 转换成 Clash 格式
    clash_proxies = []
    for link in final_share_links:
        p = convert_to_clash(link)
        if p and p.get("server") and p.get("port"):
            # 避免重名
            p["name"] = f"{p['name']}-{len(clash_proxies)+1}"
            clash_proxies.append(p)

    print(f"成功转换成 Clash 节点: {len(clash_proxies)}")

    # ===== 输出 V2Ray =====
    if final_share_links:
        b64 = base64.b64encode("\n".join(final_share_links).encode()).decode()
        with open(OUTPUT_V2RAY, "w", encoding="utf-8") as f:
            f.write(b64)

    # ===== 输出完整 Clash =====
    clash_config = {
        "proxies": clash_proxies,
        "proxy-groups": [
            {
                "name": "🚀 自动选择",
                "type": "url-test",
                "proxies": [p["name"] for p in clash_proxies],
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50
            },
            {
                "name": "🎯 节点选择",
                "type": "select",
                "proxies": ["🚀 自动选择"] + [p["name"] for p in clash_proxies]
            },
            {
                "name": "🌍 国外",
                "type": "select",
                "proxies": ["🚀 自动选择", "🎯 节点选择", "DIRECT"]
            },
            {
                "name": "🇨🇳 国内",
                "type": "select",
                "proxies": ["DIRECT", "🚀 自动选择"]
            }
        ],
        "rules": [
            "GEOIP,CN,🇨🇳 国内",
            "MATCH,🌍 国外"
        ]
    }

    with open(OUTPUT_CLASH, "w", encoding="utf-8") as f:
        f.write(f"# 更新时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"# 节点数量: {len(clash_proxies)}\n\n")
        yaml.dump(clash_config, f, allow_unicode=True, sort_keys=False, default_flow_style=False)

    print("===== 完成 =====\n")

if __name__ == "__main__":
    main()
