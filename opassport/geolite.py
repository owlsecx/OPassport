from .deps import Path, ipaddress, os, struct

# ═══════════════════════════════════════════════════════════════════════════
#  OFFLINE DATABASE  (MaxMind GeoLite2 .mmdb reader)
# ═══════════════════════════════════════════════════════════════════════════

MMDB_MARKER = b"\xab\xcd\xefMaxMind.com"


class Mmdb:
    """Reads one GeoLite2 / GeoIP2 database; raises ValueError when damaged."""

    def __init__(self, path):
        self.path = str(path)
        self.buf  = Path(path).read_bytes()
        at = self.buf.rfind(MMDB_MARKER)
        if at < 0:
            raise ValueError(f"{path}: not a MaxMind database")
        try:
            meta = self._value(at + len(MMDB_MARKER), at + len(MMDB_MARKER))[0]
            self.nodes, self.bits = meta["node_count"], meta["record_size"]
            self.version, self.kind = meta["ip_version"], str(meta.get("database_type", ""))
            self.built = int(meta.get("build_epoch", 0))
        except (KeyError, TypeError, ValueError, IndexError, RecursionError, struct.error):
            raise ValueError(f"{path}: damaged database") from None
        self.data = self.nodes * self.bits // 4 + 16
        if self.bits not in (24, 28, 32) or self.data > at:
            raise ValueError(f"{path}: damaged database")

    def _value(self, at: int, base: int) -> tuple:
        """Decode the value at an offset; returns (value, next offset)."""
        control = self.buf[at]
        at, kind = at + 1, control >> 5
        if kind == 1:                                   # pointer
            size = (control >> 3) & 3
            raw  = int.from_bytes(self.buf[at:at + size + 1], "big")
            if size < 3:
                raw += (control & 7) << (8 * (size + 1))
            return self._value(base + raw + (0, 2048, 526336, 0)[size], base)[0], at + size + 1
        if kind == 0:
            kind, at = self.buf[at] + 7, at + 1
        size = control & 31
        if size >= 29:
            n = size - 28
            size = (29, 285, 65821)[n - 1] + int.from_bytes(self.buf[at:at + n], "big")
            at += n
        if kind == 7:
            found = {}
            for _ in range(size):
                key, at = self._value(at, base)
                found[key], at = self._value(at, base)
            return found, at
        if kind == 11:
            items = []
            for _ in range(size):
                item, at = self._value(at, base)
                items.append(item)
            return items, at
        if kind == 14:
            return bool(size), at
        raw, at = self.buf[at:at + size], at + size
        if len(raw) != size:
            raise IndexError("value cut off")
        if kind == 2:
            return raw.decode("utf-8", errors="replace"), at
        if kind == 3:
            return struct.unpack(">d", raw)[0], at
        if kind == 15:
            return struct.unpack(">f", raw)[0], at
        if kind == 8:
            return int.from_bytes(raw, "big", signed=True) if size == 4 else int.from_bytes(raw, "big"), at
        return (raw if kind == 4 else int.from_bytes(raw, "big")), at

    def lookup(self, ip: str):
        """The record of an address, None when the database has none."""
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and self.version == 4:
            return None
        width  = 32 if self.version == 4 else 128
        number = int(addr)                              # IPv4 lives at ::/96
        node, step = 0, self.bits // 4
        try:
            for i in range(width - 1, -1, -1):
                if node >= self.nodes:
                    break
                raw = self.buf[node * step:(node + 1) * step]
                if self.bits == 28:
                    left  = (raw[3] >> 4) << 24 | int.from_bytes(raw[:3], "big")
                    right = (raw[3] & 15) << 24 | int.from_bytes(raw[4:], "big")
                else:
                    left, right = (int.from_bytes(x, "big") for x in (raw[:step // 2], raw[step // 2:]))
                node = right if number >> i & 1 else left
            if node <= self.nodes:
                return None
            return self._value(node - self.nodes - 16 + self.data, self.data)[0]
        except (IndexError, TypeError, RecursionError, struct.error):
            raise ValueError(f"{self.path}: damaged database") from None


DB_CHOICE = {"City": "", "ASN": ""}                     # set by --db and --asn-db
_opened: dict = {}


def find_database(kind: str) -> str:
    """Path of GeoLite2-City or GeoLite2-ASN, "" when there is none."""
    chosen = DB_CHOICE[kind] or os.environ.get("GEOIP_DB" if kind == "City" else "GEOIP_ASN_DB", "")
    if chosen:
        return chosen
    name = f"GeoLite2-{kind}.mmdb"
    for folder in (Path.cwd(), Path.home() / ".local/share/GeoIP", Path("/usr/share/GeoIP"),
                   Path("/var/lib/GeoIP"), Path("/usr/local/share/GeoIP"), Path("/opt/GeoIP")):
        if (folder / name).is_file():
            return str(folder / name)
    return ""


def _database(kind: str):
    path = find_database(kind)
    if not path:
        return None
    if path not in _opened:
        _opened[path] = Mmdb(path)
    return _opened[path]


def _read_location(ip: str) -> dict:
    city, asn = _database("City"), _database("ASN")
    if city is None:
        return {"success": False, "message": "no GeoLite2-City.mmdb found (use --db or $GEOIP_DB)"}
    rec = city.lookup(ip)
    net = (asn.lookup(ip) if asn else None) or {}
    if not rec:
        return {"success": False, "message": f"{ip} is not in the offline database"}

    def name(part) -> str:
        names = (part or {}).get("names") or {}
        return names.get("en") or next(iter(names.values()), "")
    country = rec.get("country") or rec.get("registered_country") or {}
    place   = rec.get("location") or {}
    number  = net.get("autonomous_system_number", "")
    holder  = net.get("autonomous_system_organization", "")
    return {
        "ip":           ip,
        "success":      True,
        "country":      name(country),
        "country_code": country.get("iso_code", ""),
        "region":       ", ".join(filter(None, map(name, rec.get("subdivisions") or []))),
        "city":         name(rec.get("city")),
        "postal":       (rec.get("postal") or {}).get("code", ""),
        "lat":          place.get("latitude", ""),
        "lon":          place.get("longitude", ""),
        "isp":          holder,
        "org":          holder,
        "asn":          f"AS{number}" if number else "",
        "domain":       "",
        "timezone":     place.get("time_zone", ""),
        "is_eu":        bool(country.get("is_in_european_union")),
        "proxy":        None,
        "hosting":      None,
        "api":          "GeoLite2 (offline)",
    }


def geolocate_offline(ip: str) -> dict:
    """Location from the local databases; nothing leaves the machine."""
    try:
        return _read_location(ip)
    except (OSError, ValueError) as e:
        return {"success": False, "message": f"offline database: {e}"}
    except (AttributeError, KeyError, TypeError, struct.error):
        return {"success": False, "message": "offline database: damaged record"}
