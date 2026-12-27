import requests
import base64
import re
import socket
import yaml
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse
import hashlib

# ==================== 配置 ====================
SOURCES = [
    # 高优先级（实测更新勤）
    "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/v2ray-base64.txt",
    "https://clashfree.cc/sub/v2ray.txt",
    "https://github.com/learnLi/free-nodes/releases/latest/download/list.txt",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt",
    "https://gh-proxy.com/raw.githubusercontent.com/yy1588133/proxy-pool/main/v2ray.txt",
    
    # Clash 源
    "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/clash.yaml",
    "https://clashfree.cc/sub/clash.yaml",
    "https://github.com/learnLi/free-nodes/releases/latest/download/list.meta.cn.yml",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta-2.yaml",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
}

MAX_NODES = 180          # 最终保留数量
TCP_TIMEOUT = 2.5        # 端口探测超时（秒）
OUTPUT_V2RAY = "output/v2ray.txt"
OUTPUT_CLASH = "output/clash.yaml"

# 优先协议顺序
PRIORITY = ["hysteria2", "hy2", "vless", "trojan", "vmess", "ss"]

# ==================== 工具函数 ====================
def fetch(url):
    try:
        r = requests.get(url, headers=HEADERS, timeout=12)
        if r.status_code == 200 and len(r.content) > 80:
            return r.text
    except Exception as e:
        print(f"[失败] {url} → {e}")
    return ""

def is_junk(text: str) -> bool:
    junk_keywords = ["剩余流量", "到期", "机场", "加群", "订阅", "免费试用", "请更新", "过期", "流量不足"]
    return any(k in text for k in junk_keywords)

def get_fingerprint(node: str) -> str:
    """生成去重指纹：协议 + 主机 + 端口"""
    try:
        if "://" not in node:
            return node
        proto, rest = node.split("://", 1)
        # 粗暴提取 host:port
        match = re.search(r'@([^:/?#]+):(\d+)', rest) or re.search(r'//([^:/?#]+):(\d+)', rest)
        if match:
            host, port = match.groups()
            return f"{proto.lower()}|{host.lower()}|{port}"
    except:
        pass
    return hashlib.md5(node.encode()).hexdigest()

def tcp_check(host: str, port: int, timeout=TCP_TIMEOUT) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except:
        return False

def extract_host_port(node: str):
    try:
        if "://" not in node:
            return None, None
        rest = node.split("://", 1)[1]
        match = re.search(r'@([^:/?#]+):(\d+)', rest) or re.search(r'//([^:/?#]+):(\d+)', rest)
        if match:
            return match.group(1), int(match.group(2))
    except:
        pass
    return None, None

def extract_nodes_from_text(text: str) -> set:
    nodes = set()
    
    # 1. 明文协议
    for line in text.splitlines():
        line = line.strip()
        if not line or is_junk(line):
            continue
        if line.startswith(("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")):
            nodes.add(line)
    
    # 2. base64 解码
    try:
        # 尝试直接解码
        decoded = base64.b64decode(text + "===", validate=False).decode("utf-8", errors="ignore")
        for line in decoded.splitlines():
            line = line.strip()
            if line.startswith(("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://")) and not is_junk(line):
                nodes.add(line)
    except:
        pass
    
    return nodes

def extract_from_clash(yaml_text: str) -> set:
    nodes = set()
    try:
        data = yaml.safe_load(yaml_text)
        if not isinstance(data, dict):
            return nodes
        proxies = data.get("proxies") or data.get("Proxy") or []
        for p in proxies:
            if not isinstance(p, dict):
                continue
            # 把 Clash 节点转回分享链接比较麻烦，这里先跳过复杂转换
            # 只保留能直接用的原始分享链接字段（如果有）
            if "share" in p or "url" in p:
                link = p.get("share") or p.get("url")
                if link and link.startswith(("vmess://", "vless://", "trojan://", "ss://")):
                    nodes.add(link)
    except Exception as e:
        print(f"Clash 解析失败: {e}")
    return nodes

def score_node(node: str) -> int:
    """简单打分：协议优先级 + 是否通过 TCP"""
    score = 0
    lower = node.lower()
    for i, proto in enumerate(PRIORITY):
        if lower.startswith(proto + "://"):
            score += (len(PRIORITY) - i) * 10
            break
    
    host, port = extract_host_port(node)
    if host and port and tcp_check(host, port):
        score += 50          # 活着的节点大幅加分
    return score

# ==================== 主流程 ====================
def main():
    print(f"\n===== 开始收集 {datetime.now()} =====")
    all_raw = set()

    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(fetch, url): url for url in SOURCES}
        for future in as_completed(futures):
            content = future.result()
            if not content:
                continue
            # 判断是不是 yaml
            if "proxies:" in content[:500] or content.strip().startswith("{"):
                nodes = extract_from_clash(content)
            else:
                nodes = extract_nodes_from_text(content)
            all_raw.update(nodes)
            print(f"  → 提取到 {len(nodes)} 个")

    print(f"\n原始节点总数: {len(all_raw)}")

    # 去重 + 过滤垃圾
    unique = {}
    for node in all_raw:
        if is_junk(node):
            continue
        fp = get_fingerprint(node)
        if fp not in unique:
            unique[fp] = node

    candidates = list(unique.values())
    print(f"去重后: {len(candidates)}")

    # 打分 + 排序 + 截断
    scored = [(score_node(n), n) for n in candidates]
    scored.sort(key=lambda x: x[0], reverse=True)
    
    final_nodes = [n for score, n in scored[:MAX_NODES] if score > 0]
    
    print(f"最终精选节点: {len(final_nodes)}")

    # ========== 输出 V2Ray ==========
    if final_nodes:
        combined = "\n".join(final_nodes)
        b64 = base64.b64encode(combined.encode("utf-8")).decode("utf-8")
        with open(OUTPUT_V2RAY, "w", encoding="utf-8") as f:
            f.write(b64)
        print(f"✓ V2Ray 订阅已生成 → {OUTPUT_V2RAY}")

    # ========== 输出 Clash（精简可用版） ==========
    # 注意：这里生成的是“节点列表 + 基础分组”，客户端导入后可自己补规则
    clash = {
        "proxies": [],
        "proxy-groups": [
            {
                "name": "🚀 自动选择",
                "type": "url-test",
                "proxies": [],
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50
            },
            {
                "name": "🎯 节点选择",
                "type": "select",
                "proxies": ["🚀 自动选择"]
            },
            {
                "name": "🌍 国外流量",
                "type": "select",
                "proxies": ["🚀 自动选择", "🎯 节点选择", "DIRECT"]
            },
            {
                "name": "🇨🇳 国内流量",
                "type": "select",
                "proxies": ["DIRECT", "🚀 自动选择"]
            }
        ],
        "rules": [
            "GEOIP,CN,🇨🇳 国内流量",
            "MATCH,🌍 国外流量"
        ]
    }

    # 因为把分享链接转成完整 Clash 对象比较复杂，这里采用“兼容写法”：
    # 很多客户端支持直接把分享链接当 name 或用 external-controller 转换
    # 为了简单可靠，我们输出一个干净的 proxies 占位 + 提示
    with open(OUTPUT_CLASH, "w", encoding="utf-8") as f:
        f.write(f"# 更新时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"# 节点数量: {len(final_nodes)}\n")
        f.write("# 建议：用 v2ray 订阅导入后再用客户端转换，或使用 subconverter\n\n")
        
        # 简单输出原始节点列表（方便手动复制）
        f.write("proxies: []\n\n")
        f.write("# ===== 以下是精选节点原始链接（可手动导入或用工具转换） =====\n")
        for i, node in enumerate(final_nodes, 1):
            f.write(f"# {i}. {node}\n")

    print(f"✓ Clash 文件已生成 → {OUTPUT_CLASH}")
    print("===== 完成 =====\n")

if __name__ == "__main__":
    main()
