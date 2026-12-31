from .deps import StringIO, csv, datetime, html, json
from .constants import APP_NAME, DEV, SITE, VERSION
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles

# ═══════════════════════════════════════════════════════════════════════════
#  REPORTS
# ═══════════════════════════════════════════════════════════════════════════

REPORT_FIELDS = [
    "ts", "input", "ip", "hostname",
    "country", "country_code", "region",
    "city", "postal", "isp", "org", "asn",
    "lat", "lon", "timezone", "proxy",
    "hosting", "is_eu", "api", "message",
]


def yes_no(value) -> str:
    """Services that say nothing about proxies leave None."""
    return "not reported" if value is None else "yes" if value else "no"


def result_lines(r: dict) -> list:
    risk = r.get("risk") or {}
    lines = [
        f"  Input     : {r.get('input','')}",
        f"  IP        : {r.get('ip','')}",
        f"  Hostname  : {r.get('hostname','')}",
    ]
    if not r.get("success"):
        return lines + [f"  FAILED    : {r.get('message','')}",
                        f"  Time      : {r.get('ts','')}"]
    return lines + [
        f"  Country   : {r.get('country','')} [{r.get('country_code','')}]",
        f"  Region    : {r.get('region','')}",
        f"  City      : {r.get('city','')}",
        f"  Postal    : {r.get('postal','')}",
        f"  ISP       : {r.get('isp','')}",
        f"  Org       : {r.get('org','')}",
        f"  ASN       : {r.get('asn','')}",
        f"  Coords    : {r.get('lat','')}, {r.get('lon','')}",
        f"  Timezone  : {r.get('timezone','')}",
        f"  Proxy     : {yes_no(r.get('proxy'))}",
        f"  Hosting   : {yes_no(r.get('hosting'))}",
        f"  IP Class  : {', '.join((r.get('ipclass') or {}).get('labels') or [])}",
        f"  Risk      : {risk.get('level','—')} ({risk.get('score',0)}/100)",
        f"  EU        : {'yes' if r.get('is_eu') else 'no'}",
        f"  API       : {r.get('api','')}",
        f"  Time      : {r.get('ts','')}",
    ]


def to_txt(results: list) -> str:
    sep   = "═" * 66
    lines = [f"{APP_NAME} {VERSION}  ·  {DEV}  ·  {SITE}", sep,
             f"Exported : {datetime.now():%Y-%m-%d %H:%M:%S}",
             f"Total    : {len(results)}", sep, ""]
    for r in results:
        lines += result_lines(r) + ["  " + "─" * 60]
    return "\n".join(lines + ["", sep, f"{APP_NAME}  ·  {DEV}  ·  {SITE}", ""])


def to_json(results: list) -> str:
    return json.dumps({
        "tool":      APP_NAME,
        "version":   VERSION,
        "developer": DEV,
        "site":      SITE,
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total":     len(results),
        "results":   results,
    }, indent=2, default=str, ensure_ascii=False) + "\n"


def to_csv(results: list) -> str:
    buf = StringIO()
    w = csv.DictWriter(buf, fieldnames=REPORT_FIELDS, extrasaction="ignore")
    w.writeheader()
    for r in results:
        # a spreadsheet must not run a text as a formula
        w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "@") else v for k, v in r.items()})
    return buf.getvalue()


def to_html(results: list) -> str:
    good = [r for r in results if r.get("success")]
    countries: dict = {}
    for r in good:
        name = r.get("country") or "Unknown"
        countries[name] = countries.get(name, 0) + 1
    body = html_tiles([("Lookups", len(results), ""), ("Located", len(good), ""),
                       ("Failed", len(results) - len(good), ""), ("Countries", len(countries), "")])
    if countries:
        body += html_bars("Countries", sorted(countries.items(), key=lambda kv: -kv[1])[:15])
    severity = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    rows = []
    for r in results:
        risk = r.get("risk") or {}
        level = risk.get("level", "—") if r.get("success") else "failed"
        place = ", ".join(filter(None, (r.get("city"), r.get("region"), r.get("country"))))
        coords = f"{r.get('lat')}, {r.get('lon')}" if str(r.get("lat", "")) and str(r.get("lon", "")) else ""
        rows.append([r.get("input", ""), r.get("ip", ""), r.get("hostname", ""),
                     place if r.get("success") else r.get("message", ""), coords,
                     " ".join(filter(None, (r.get("asn"), r.get("isp") or r.get("org")))),
                     (html_chip(level, severity.get(level, "info")) + "<br>"
                      + html.escape("; ".join(risk.get("reasons") or [])), "b"), r.get("api", "")])
    body += "<h2>Lookups</h2>" + html_search("Filter…") + html_table(
        ["Input", "IP", "Hostname", "Location", "Coordinates", "Network", "Risk", "Source"], rows, find=True)
    return html_page(APP_NAME, VERSION, f"{DEV} · {SITE}", "IP and domain locations",
                     [("Generated", f"{datetime.now():%Y-%m-%d %H:%M:%S}")], body, "IP locations are approximate")


REPORT_FORMATS = {"html": to_html, "json": to_json, "csv": to_csv, "txt": to_txt}
