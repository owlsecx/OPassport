

from .deps import Optional, ThreadPoolExecutor, ipaddress, re, socket

# ═══════════════════════════════════════════════════════════════════════════
#  NETWORK UTILITIES
# ═══════════════════════════════════════════════════════════════════════════

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}


def ip_number(ip: str) -> int:
    """Sorts addresses by value, IPv4 before IPv6."""
    addr = ipaddress.ip_address(ip)
    return int(addr) + (1 << 128 if addr.version == 6 else 0)


def is_private_ip(ip: str) -> bool:
    """Return True if IP is RFC-1918 / loopback / link-local."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def is_public_ip(ip: str) -> bool:
    """Only such an address can have a location."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not (addr.is_multicast or addr.is_reserved)


def is_valid_ip(raw: str) -> bool:
    try:
        ipaddress.ip_address(raw)
        return True
    except ValueError:
        return False


def classify_ip_offline(ip: str) -> dict:
    """Offline special-use / RFC classification (no network)."""
    out = {"ip": ip, "labels": [], "version": None, "error": None}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError as e:
        out["error"] = str(e)
        return out
    out["version"] = addr.version
    labels = []
    if addr.is_loopback: labels.append("loopback")
    if addr.is_private: labels.append("private")
    if addr.is_link_local: labels.append("link-local")
    if addr.is_multicast: labels.append("multicast")
    if addr.is_reserved: labels.append("reserved")
    if addr.is_unspecified: labels.append("unspecified")
    if addr.is_global: labels.append("global")
    if addr.version == 4:
        if ipaddress.IPv4Address("100.64.0.0") <= addr <= ipaddress.IPv4Address("100.127.255.255"):
            labels.append("cgnat")
        if ipaddress.IPv4Address("192.0.2.0") <= addr <= ipaddress.IPv4Address("192.0.2.255"):
            labels.append("test-net-1")
        if ipaddress.IPv4Address("198.51.100.0") <= addr <= ipaddress.IPv4Address("198.51.100.255"):
            labels.append("test-net-2")
        if ipaddress.IPv4Address("203.0.113.0") <= addr <= ipaddress.IPv4Address("203.0.113.255"):
            labels.append("test-net-3")
        if ipaddress.IPv4Address("198.18.0.0") <= addr <= ipaddress.IPv4Address("198.19.255.255"):
            labels.append("benchmark")
    out["labels"] = sorted(set(labels)) or ["unclassified"]
    return out


def risk_score_from_result(geo: dict, ports: Optional[dict] = None,
                           cls: Optional[dict] = None) -> dict:
    """Heuristic risk score from geo flags + open ports + IP class."""
    score = 0
    reasons = []
    if geo.get("proxy") is None and geo.get("api"):
        reasons.append(f"proxy/hosting not reported by {geo['api']}")
    if geo.get("proxy"):
        score += 35; reasons.append("proxy/vpn flagged")
    if geo.get("hosting"):
        score += 20; reasons.append("hosting/datacenter")
    labels = (cls or {}).get("labels") or []
    if "cgnat" in labels:
        score += 10; reasons.append("CGNAT range")
    if "private" in labels or "loopback" in labels:
        score += 5; reasons.append("non-routable/private")
    dangerous = {21, 23, 445, 3389, 5900, 6379, 27017, 9200}
    open_ports = [p for p, o in (ports or {}).items() if o]
    for p in open_ports:
        if p in dangerous:
            score += 8; reasons.append(f"risky port {p} open")
        else:
            score += 2
    score = min(100, score)
    if score >= 70: level = "HIGH"
    elif score >= 40: level = "MEDIUM"
    elif score >= 15: level = "LOW"
    else: level = "INFO"
    return {"score": score, "level": level, "reasons": reasons,
            "open_ports": open_ports}




def clean_target(raw: str) -> str:
    """Host name or IP out of a typed text or URL."""
    text = raw.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = re.split(r"[/?#]", text)[0].rsplit("@", 1)[-1]
    if text.startswith("["):                            # [IPv6]:port
        return text[1:].split("]")[0]
    if text.count(":") == 1:
        text = text.split(":")[0]
    return text.rstrip(".")


def resolve_target(raw: str) -> tuple:
    """
    Returns (ip, hostname).
    Raises ValueError on empty / unresolvable input.
    """
    raw = clean_target(raw)
    if not raw:
        raise ValueError("Empty input.")
    if is_valid_ip(raw):
        # Try reverse DNS
        try:
            hostname = socket.gethostbyaddr(raw)[0]
        except OSError:
            hostname = ""
        return raw, hostname
    # Domain → resolve
    try:
        infos = socket.getaddrinfo(raw, None, 0, socket.SOCK_STREAM)
        infos.sort(key=lambda x: x[0] != socket.AF_INET)    # IPv4 first
        return infos[0][4][0], raw
    except (OSError, UnicodeError):
        raise ValueError(f"Cannot resolve: {raw}")




def scan_ports(ip: str, ports: list,
               timeout: float = 0.6) -> dict:
    """
    Quick TCP connect scan.  Returns {port: bool}.
    """
    results = {}

    def _check(p):
        try:
            s = socket.socket(
                socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            r = s.connect_ex((ip, p))
            s.close()
            return p, (r == 0)
        except Exception:
            return p, False

    with ThreadPoolExecutor(max_workers=20) as ex:
        for port, open_ in ex.map(_check, ports):
            results[port] = open_
    return results
