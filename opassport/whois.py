from .deps import List, ipaddress, json, re, socket, urllib
from .constants import APP_NAME, SITE, VERSION
from .net import clean_target

# ═══════════════════════════════════════════════════════════════════════════
#  WHOIS LIGHT  (pure-socket, no external lib)
# ═══════════════════════════════════════════════════════════════════════════

WHOIS_NOT_FOUND = re.compile(
    r"no match|not found|no data found|no entries found|no object found|domain not registered|"
    r"status:\s*(free|available)|is available for|does not exist|nothing found|tld is not supported", re.I)


def _whois_ask(server: str, query: str, timeout: float) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.sendall((query + "\r\n").encode("idna" if query.isascii() is False else "ascii"))
        chunks: List[bytes] = []
        while True:
            chunk = s.recv(8192)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    # control characters from a server must not reach the terminal
    return "".join(c if c.isprintable() or c in "\n\t" else " " for c in text.replace("\r", ""))


def _whois_server(tld: str, timeout: float) -> str:
    """The server IANA names for a top-level domain, "" when there is none."""
    for line in _whois_ask("whois.iana.org", tld, timeout).splitlines():
        if line.lower().startswith("whois:"):
            return line.split(":", 1)[1].strip()
    return ""


def _rdap_ask(domain: str, timeout: float, agent: str) -> dict:
    """RDAP replaces WHOIS at many registries; rdap.org knows where to ask."""
    request = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                     headers={"User-Agent": agent, "Accept": "application/rdap+json"})
    with urllib.request.urlopen(request, timeout=timeout) as reply:
        data = json.loads(reply.read().decode("utf-8", errors="replace"))
    dates = {e.get("eventAction"): e.get("eventDate", "") for e in data.get("events") or []}
    out = {"registrar": "", "created": dates.get("registration", ""), "updated": dates.get("last changed", ""),
           "expires": dates.get("expiration", ""), "status": ", ".join(data.get("status") or []),
           "nameservers": [n.get("ldhName", "").lower() for n in data.get("nameservers") or [] if n.get("ldhName")]}
    for entity in data.get("entities") or []:
        if "registrar" in (entity.get("roles") or []):
            for item in (entity.get("vcardArray") or ["", []])[1]:
                if item[0] == "fn":
                    out["registrar"] = str(item[3])
    return {k: v for k, v in out.items() if v}


def whois_query(target: str, timeout: float = 8) -> str:
    """Raw answer of the responsible WHOIS server, RDAP data, or an error text."""
    target = clean_target(target).lower()
    reasons = []
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        address = None
    try:
        if address:
            text   = _whois_ask("whois.iana.org", target, timeout)
            server = next((ln.split(":", 1)[1].strip() for ln in text.splitlines()
                           if ln.lower().startswith(("refer:", "whois:"))), "")
            if not server:
                return text
            # ARIN answers a bare address with a short list only
            query = f"n + {target}" if server == "whois.arin.net" else target
            return _whois_ask(server, query, timeout)
        if "." not in target:
            return "WHOIS error: not a domain or IP address"
        server = _whois_server(target.rsplit(".", 1)[-1], timeout)
        if server:
            query = {"whois.denic.de": "-T dn " + target, "whois.jprs.jp": target + "/e"}.get(server, target)
            text  = _whois_ask(server, query, timeout)
            if text.strip() and not WHOIS_NOT_FOUND.search(text):
                return text
            reasons.append(f"{server}: {'no such domain' if text.strip() else 'empty answer'}")
    except OSError as e:
        reasons.append(str(e))
    if address:
        return "WHOIS error: " + "; ".join(reasons)
    try:
        data = _rdap_ask(target, timeout, f"{APP_NAME}/{VERSION} (+{SITE})")
        lines = [f"% RDAP data from rdap.org ({'; '.join(reasons) or 'this ending has no WHOIS server'})",
                 f"domain: {target}"]
        for key, value in data.items():
            lines += [f"{key}: {v}" for v in (value if isinstance(value, list) else [value])]
        return "\n".join(lines)
    except urllib.error.HTTPError as e:
        reasons.append("RDAP: no such domain" if e.code == 404 else f"RDAP: HTTP {e.code}")
    except (OSError, ValueError) as e:
        reasons.append(f"RDAP: {getattr(e, 'reason', e)}")
    return "WHOIS error: " + "; ".join(reasons)
