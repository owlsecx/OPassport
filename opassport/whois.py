

from .deps import socket

# ═══════════════════════════════════════════════════════════════════════════
#  WHOIS LIGHT  (pure-socket, no external lib)
# ═══════════════════════════════════════════════════════════════════════════

WHOIS_SERVERS = {
    "default": "whois.iana.org",
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "io":  "whois.nic.io",
    "co":  "whois.nic.co",
    "uk":  "whois.nic.uk",
    "de":  "whois.denic.de",
    "ru":  "whois.tcinet.ru",
}


def whois_query(target: str, timeout: float = 8) -> str:
    """
    Minimal WHOIS via raw TCP.
    Returns raw WHOIS text or error string.
    """
    target = target.strip()
    tld = target.rsplit(".", 1)[-1].lower() \
          if "." in target else ""
    server = WHOIS_SERVERS.get(tld,
             WHOIS_SERVERS["default"])
    try:
        s = socket.socket(socket.AF_INET,
                          socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((server, 43))
        s.sendall((target + "\r\n").encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        s.close()
        raw = b"".join(chunks).decode("utf-8",
                                      errors="replace")
        # If IANA refers to another server
        for line in raw.splitlines():
            line = line.strip().lower()
            if line.startswith("refer:"):
                ref = line.split(":", 1)[1].strip()
                if ref and ref != server:
                    return whois_query_server(
                        target, ref, timeout)
        return raw
    except Exception as e:
        return f"WHOIS error: {e}"


def whois_query_server(target: str,
                        server: str,
                        timeout: float = 8) -> str:
    try:
        s = socket.socket(socket.AF_INET,
                          socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((server, 43))
        s.sendall((target + "\r\n").encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        s.close()
        return b"".join(chunks).decode(
            "utf-8", errors="replace")
    except Exception as e:
        return f"WHOIS error ({server}): {e}"
