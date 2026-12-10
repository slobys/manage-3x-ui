"""Scenario choices for the native exports supported by the Hiddify node card."""
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Profile:
    family: str
    combination: str
    title: str
    description: str
    network: str = ""
    domain_mode: str = "direct"
    default: bool = False
    switches: tuple = ()

    @property
    def security(self):
        return "reality" if self.domain_mode == "reality" else "tls"


PROFILES = {
    "vless-auto": Profile("vless", "VLESS + TLS", "日常使用", "从面板已启用的 VLESS 直连组合中挑选。",
                          default=True, switches=("vless_enable",)),
    "hy2-tls": Profile("hysteria2", "Hysteria 2 + UDP + TLS", "移动网络 / 丢包较多",
                       "客户端和网络须支持 UDP。实测后显示服务器使用的 UDP 端口。",
                       "hysteria", default=True, switches=("hysteria_enable",)),
    "vless-upgrade": Profile("vless", "VLESS + HTTPUpgrade + TLS", "使用 HTTPUpgrade",
                             "连接速度和客户端兼容性取决于实际网络与客户端。", "httpupgrade",
                             switches=("vless_enable", "httpupgrade_enable")),
    "vless-ws": Profile("vless", "VLESS + WebSocket + TLS", "使用 WebSocket",
                        "适用于支持 WebSocket 的客户端。此方案直接连服务器。", "ws",
                        switches=("vless_enable", "ws_enable")),
    "vless-grpc": Profile("vless", "VLESS + gRPC + TLS", "使用 gRPC",
                          "客户端和中间网络须支持 gRPC 与 HTTP/2。", "grpc",
                          switches=("vless_enable", "grpc_enable")),
    "vless-tcp": Profile("vless", "VLESS + TCP + TLS", "使用 TCP 直连",
                         "使用服务器证书和普通 TCP 连接。", "tcp", switches=("vless_enable", "tcp_enable")),
    "trojan-tcp": Profile("trojan", "Trojan + TCP + TLS", "已有 Trojan 客户端",
                          "用同一张卡交付 Trojan 节点和该用户的订阅。", "tcp",
                          switches=("trojan_enable", "tcp_enable")),
    "vless-cdn-ws": Profile("vless", "VLESS + WebSocket + TLS", "通过 CDN 接入",
                            "选择一个面板已配置的 CDN 域名。客户端须支持 WebSocket。", "ws", "cdn",
                            switches=("vless_enable", "ws_enable")),
    "vless-reality": Profile("vless", "VLESS + TCP + REALITY", "使用 REALITY 直连",
                             "需要面板已配置的 REALITY 入口，以及支持该组合的客户端。", "tcp", "reality",
                             switches=("reality_enable", "tcp_enable")),
}

SWITCH_LABELS = {"vless_enable": "VLESS", "hysteria_enable": "Hysteria 2", "trojan_enable": "Trojan",
                 "httpupgrade_enable": "HTTPUpgrade", "ws_enable": "WebSocket", "grpc_enable": "gRPC",
                 "tcp_enable": "TCP", "reality_enable": "REALITY"}
VLESS_TLS_TRANSPORTS = ("httpupgrade_enable", "ws_enable", "grpc_enable", "tcp_enable")


def switches(session):
    return {item["key"]: item for item in session.api("protocols/")["items"]}


def native_domains(session):
    groups = {"direct": [], "cdn": [], "reality": []}
    for row in session.api("domains/options/", expected=list):
        host = row.get("domain", "")
        mode, tls = row.get("mode"), row.get("fake_mode")
        if not isinstance(host, str) or not host or any(char in host for char in "*/?#@%\\"):
            continue
        address = "[" + host + "]" if ":" in host else host
        url = urlsplit("https://" + address)
        if url.hostname != host.lower() or any(char.isspace() for char in host):
            continue
        group = "reality" if mode == "direct" and tls == "reality" else mode if tls == "valid" else None
        if group in groups:
            groups[group].append(host.lower())
    if not groups["direct"]:
        groups["direct"].append(session.host)
    return {group: sorted(set(hosts)) for group, hosts in groups.items()}


def options(status=None, domains=None):
    display = []
    for key, profile in PROFILES.items():
        hosts = domains[profile.domain_mode] if domains is not None else []
        missing = [name for name in profile.switches if status is None or not status.get(name, {}).get("enabled")]
        blocked = ""
        if profile.domain_mode != "direct" and not hosts:
            blocked = "需要先在面板配置" + (" CDN 域名" if profile.domain_mode == "cdn" else " REALITY 入口")
        elif key=="vless-auto" and status is not None and not any(
                status.get(name,{}).get("enabled") for name in VLESS_TLS_TRANSPORTS):
            blocked = "暂无已启用的 VLESS 传输，可在更多方案中选择"
        elif status is not None and any(status.get(name, {}).get("apply_mode") not in ("nothing", "apply_config")
                                        for name in missing):
            blocked = "需要在面板完成协议配置"
        availability = "待读取面板" if status is None else ("需启用 " + "、".join(SWITCH_LABELS[n] for n in missing)
                                                     if missing else "开关已启用")
        display.append({"id": key, "family": profile.family, "title": profile.title,
                        "combination": profile.combination, "description": profile.description, "default": profile.default,
                        "domains": hosts, "blocked": blocked, "availability": availability,
                        "missing": [SWITCH_LABELS[name] for name in missing]})
    return display
