

from .deps import Optional, Path, argparse
from .deps import HAVE_REQ, sys
from .geo import geolocate
from .gui import OPassportApp
from .net import classify_ip_offline, resolve_target, risk_score_from_result

# ═══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OPassport",
        description="OPassport v1.0 — IP Geolocation Intelligence (ORecon)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Launch with no flags to open the dark-mode GUI.",
    )
    p.add_argument("--classify", metavar="IP",
                   help="Offline IP classification (no network)")
    p.add_argument("--risk-demo", metavar="IP",
                   help="Offline risk score demo (private flags only)")
    p.add_argument("--lookup", metavar="IP",
                   help="Geolocate IP/domain via API (requires network + requests)")
    p.add_argument("--json-out", metavar="FILE",
                   help="Write JSON to file")
    p.add_argument("--gui", action="store_true",
                   help="Force GUI launch")
    return p


def _cli_write(data: dict, json_out: Optional[str]) -> int:
    import json as _json
    text = _json.dumps(data, indent=2, default=str)
    if json_out:
        Path(json_out).write_text(text, encoding="utf-8")
        print(f"[OPassport] wrote {json_out}")
    else:
        print(text)
    return 0 if not data.get("error") else 1

def main():
    parser = build_argparser()
    args, unknown = parser.parse_known_args()
    if args.classify:
        sys.exit(_cli_write(classify_ip_offline(args.classify), args.json_out))
    if args.risk_demo:
        cls = classify_ip_offline(args.risk_demo)
        geo = {"proxy": False, "hosting": False, "ip": args.risk_demo}
        risk = risk_score_from_result(geo, None, cls)
        sys.exit(_cli_write({"ipclass": cls, "risk": risk}, args.json_out))
    if args.lookup:
        if not HAVE_REQ:
            print("[OPassport] requests not installed — cannot lookup.")
            sys.exit(2)
        try:
            ip, hostname = resolve_target(args.lookup)
        except ValueError as e:
            sys.exit(_cli_write({"success": False, "message": str(e)}, args.json_out))
        result = geolocate(ip)
        if result.get("success"):
            cls = classify_ip_offline(ip)
            risk = risk_score_from_result(result, None, cls)
            result = {**result, "hostname": hostname, "ipclass": cls, "risk": risk}
        sys.exit(_cli_write(result, args.json_out))

    # GUI (default)
    if not HAVE_REQ:
        print(
            "[OPassport] WARNING: 'requests' not installed.\n"
            "Run:  pip install requests\n"
            "The GUI will launch but lookups will be disabled.")
    app = OPassportApp()
    app.mainloop()
