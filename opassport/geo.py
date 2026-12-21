

from .deps import HAVE_REQ, _req
from .constants import APP_NAME, VERSION
from .net import is_private_ip

# ═══════════════════════════════════════════════════════════════════════════
#  GEO ENGINE  — multi-API fallback chain
# ═══════════════════════════════════════════════════════════════════════════

GEO_APIS = [
    ("ipwho.is",   "https://ipwho.is/{ip}",           "_parse_ipwhois"),
    ("ip-api.com", "http://ip-api.com/json/{ip}"
                   "?fields=status,message,country,"
                   "countryCode,regionName,city,zip,"
                   "isp,org,as,lat,lon,reverse,"
                   "proxy,hosting",                   "_parse_ipapi"),
    ("ipinfo.io",  "https://ipinfo.io/{ip}/json",     "_parse_ipinfo"),
    ("freeipapi",  "https://freeipapi.com/api/json/{ip}", "_parse_freeipapi"),
]


def _parse_ipwhois(data: dict) -> dict:
    c  = data.get("connection", {}) or {}
    tz = data.get("timezone",   {}) or {}
    return {
        "ip":           data.get("ip",          ""),
        "success":      bool(data.get("success", True)),
        "country":      data.get("country",      ""),
        "country_code": data.get("country_code", ""),
        "region":       data.get("region",       ""),
        "city":         data.get("city",         ""),
        "postal":       data.get("postal",       ""),
        "lat":          data.get("latitude",     ""),
        "lon":          data.get("longitude",    ""),
        "isp":          c.get("isp",             ""),
        "org":          c.get("org",             ""),
        "asn":          str(c.get("asn",         "")),
        "domain":       c.get("domain",          ""),
        "timezone":     tz.get("id",             ""),
        "is_eu":        bool(data.get("is_eu",   False)),
        "proxy":        False,
        "hosting":      False,
        "api":          "ipwho.is",
    }


def _parse_ipapi(data: dict) -> dict:
    if data.get("status") != "success":
        return {"success": False,
                "message": data.get("message", "")}
    return {
        "ip":           data.get("query",      ""),
        "success":      True,
        "country":      data.get("country",    ""),
        "country_code": data.get("countryCode",""),
        "region":       data.get("regionName", ""),
        "city":         data.get("city",       ""),
        "postal":       data.get("zip",        ""),
        "lat":          data.get("lat",        ""),
        "lon":          data.get("lon",        ""),
        "isp":          data.get("isp",        ""),
        "org":          data.get("org",        ""),
        "asn":          data.get("as",         ""),
        "domain":       data.get("reverse",    ""),
        "timezone":     "",
        "is_eu":        False,
        "proxy":        bool(data.get("proxy",   False)),
        "hosting":      bool(data.get("hosting", False)),
        "api":          "ip-api.com",
    }


def _parse_ipinfo(data: dict) -> dict:
    loc = data.get("loc", "")
    lat, lon = "", ""
    if "," in loc:
        lat, lon = loc.split(",", 1)
    org = data.get("org", "")
    asn = org.split(" ")[0] if org else ""
    isp = " ".join(org.split(" ")[1:]) if " " in org else org
    return {
        "ip":           data.get("ip",       ""),
        "success":      True,
        "country":      data.get("country",  ""),
        "country_code": data.get("country",  ""),
        "region":       data.get("region",   ""),
        "city":         data.get("city",     ""),
        "postal":       data.get("postal",   ""),
        "lat":          lat,
        "lon":          lon,
        "isp":          isp,
        "org":          org,
        "asn":          asn,
        "domain":       data.get("hostname", ""),
        "timezone":     data.get("timezone", ""),
        "is_eu":        False,
        "proxy":        False,
        "hosting":      False,
        "api":          "ipinfo.io",
    }


def _parse_freeipapi(data: dict) -> dict:
    if data.get("ipVersion") not in (4, 6):
        return {"success": False, "message": "freeipapi: no data"}
    return {
        "ip":           data.get("ipAddress",   ""),
        "success":      True,
        "country":      data.get("countryName", ""),
        "country_code": data.get("countryCode", ""),
        "region":       data.get("regionName",  ""),
        "city":         data.get("cityName",    ""),
        "postal":       data.get("zipCode",     ""),
        "lat":          data.get("latitude",    ""),
        "lon":          data.get("longitude",   ""),
        "isp":          "",
        "org":          "",
        "asn":          "",
        "domain":       "",
        "timezone":     data.get("timeZone",    ""),
        "is_eu":        bool(data.get("isEuropeanUnion", False)),
        "proxy":        False,
        "hosting":      False,
        "api":          "freeipapi",
    }


PARSERS = {
    "_parse_ipwhois":   _parse_ipwhois,
    "_parse_ipapi":     _parse_ipapi,
    "_parse_ipinfo":    _parse_ipinfo,
    "_parse_freeipapi": _parse_freeipapi,
}


def geolocate(ip: str, timeout: float = 7) -> dict:
    """Try each API in order, return first success."""
    if not HAVE_REQ:
        return {"success": False,
                "message": "requests not installed"}
    if is_private_ip(ip):
        return {"success": False,
                "message": f"{ip} is a private/reserved address"}
    headers = {"User-Agent": f"{APP_NAME}/{VERSION}"}
    errors  = []
    for api_name, url_tmpl, parser_name in GEO_APIS:
        url    = url_tmpl.format(ip=ip)
        parser = PARSERS[parser_name]
        try:
            r = _req.get(url, timeout=timeout,
                         headers=headers)
            r.raise_for_status()
            result = parser(r.json())
            if result.get("success"):
                result["api"] = api_name
                return result
            errors.append(f"{api_name}: "
                          f"{result.get('message','no data')}")
        except _req.exceptions.Timeout:
            errors.append(f"{api_name}: timeout")
        except _req.exceptions.ConnectionError:
            errors.append(f"{api_name}: connection error")
        except Exception as e:
            errors.append(f"{api_name}: {e}")
    return {"success": False,
            "message": "All APIs failed: " + " | ".join(errors)}
