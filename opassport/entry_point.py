from .deps import HAVE_REQ, List, Path, ThreadPoolExecutor, argparse, atexit, datetime, json, signal, sys, threading, tk
from .constants import APP_NAME, VERSION
from .geo import geolocate
from .geolite import DB_CHOICE
from .net import classify_ip_offline, resolve_target, risk_score_from_result
from .reports import REPORT_FORMATS
from .whois import whois_query

# ═══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=APP_NAME,
        description=f"{APP_NAME} {VERSION} — IP Geolocation Intelligence (ORecon)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Launch with no flags to open the dark-mode GUI.\n"
               "Exit status: 0 = located, 1 = failed, 2 = wrong use.",
    )
    p.add_argument("--classify", metavar="IP",
                   help="Offline IP classification (no network)")
    p.add_argument("--risk-demo", metavar="IP",
                   help="Offline risk score demo (private flags only)")
    p.add_argument("--lookup", metavar="IP", nargs="+",
                   help="Geolocate one or more IPs / domains")
    p.add_argument("--file", metavar="LIST",
                   help="Geolocate every IP / domain of a file (one per line)")
    p.add_argument("--whois", metavar="NAME",
                   help="WHOIS (else RDAP) of a domain or IP")
    p.add_argument("--offline", action="store_true",
                   help="Use the local GeoLite2 databases only, ask no service")
    p.add_argument("--db", metavar="MMDB",
                   help="GeoLite2-City.mmdb (default: $GEOIP_DB, ~/.local/share/GeoIP, /usr/share/GeoIP …)")
    p.add_argument("--asn-db", metavar="MMDB",
                   help="GeoLite2-ASN.mmdb for the network of an address ($GEOIP_ASN_DB)")
    p.add_argument("-o", "--output", metavar="FILE",
                   help="Write a report; its name decides: .html .json .csv .txt")
    p.add_argument("--json-out", metavar="FILE",
                   help="Write JSON to file")
    p.add_argument("--gui", action="store_true",
                   help="Force GUI launch")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    return p


def _cli_write(data, json_out) -> bool:
    text = json.dumps(data, indent=2, default=str, ensure_ascii=False)
    if not json_out:
        print(text)
        return True
    try:
        Path(json_out).expanduser().write_text(text + "\n", encoding="utf-8")
        print(f"[OPassport] wrote {json_out}")
        return True
    except OSError as e:
        print(f"[OPassport] cannot write {json_out}: {e}", file=sys.stderr)
        return False


def lookup_one(raw: str, offline: bool) -> dict:
    """One finished record, the same as the window keeps in its history."""
    base = {"input": raw, "ip": "", "hostname": "", "ts": f"{datetime.now():%Y-%m-%d %H:%M:%S}"}
    try:
        ip, hostname = resolve_target(raw)
    except ValueError as e:
        return {**base, "success": False, "message": str(e)}
    result = geolocate(ip, offline=offline)
    base.update(ip=ip, hostname=hostname)
    if result.get("success"):
        cls = classify_ip_offline(ip)
        result.update(ipclass=cls, risk=risk_score_from_result(result, None, cls))
    return {**base, **result}


def _cli_lookup(targets: List[str], args) -> int:
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda t: lookup_one(t, args.offline), targets))
    ok = all(r["success"] for r in results)
    if args.output:
        path = Path(args.output).expanduser()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w", newline="", encoding="utf-8") as f:
                f.write(REPORT_FORMATS[path.suffix.lower()[1:]](results))
            print(f"[OPassport] wrote {path}")
        except OSError as e:
            print(f"[OPassport] cannot write {path}: {e}", file=sys.stderr)
            return 1
        for r in results:
            if not r["success"]:
                print(f"[OPassport] {r['input']}: {r['message']}", file=sys.stderr)
    if args.json_out or not args.output:
        ok = _cli_write(results[0] if len(results) == 1 else results, args.json_out) and ok
    return 0 if ok else 1


def run_cli(args, parser) -> int:
    """Handle the flags; -1 when the window is wanted."""
    actions = [n for n, v in (("--classify", args.classify), ("--risk-demo", args.risk_demo),
                              ("--lookup/--file", args.lookup or args.file), ("--whois", args.whois)) if v]
    if len(actions) > 1:
        parser.error("give only one of " + ", ".join(actions))
    if args.output and (actions != ["--lookup/--file"]
                        or Path(args.output).suffix.lower()[1:] not in REPORT_FORMATS):
        parser.error("--output works with --lookup and --file; the name must end in .html, .json, .csv or .txt")
    DB_CHOICE.update(City=args.db or "", ASN=args.asn_db or "")
    if args.classify:
        data = classify_ip_offline(args.classify)
        return 0 if _cli_write(data, args.json_out) and not data["error"] else 1
    if args.risk_demo:
        cls = classify_ip_offline(args.risk_demo)
        geo = {"proxy": False, "hosting": False, "ip": args.risk_demo}
        data = {"ipclass": cls, "risk": risk_score_from_result(geo, None, cls)}
        return 0 if _cli_write(data, args.json_out) and not cls["error"] else 1
    if args.whois:
        text = whois_query(args.whois)
        if text.startswith("WHOIS error"):
            print(f"[OPassport] {text}", file=sys.stderr)
            return 1
        if args.json_out:
            return 0 if _cli_write({"target": args.whois, "whois": text}, args.json_out) else 1
        print(text)
        return 0
    if args.lookup or args.file:
        targets = list(args.lookup or [])
        if args.file:
            try:
                lines = Path(args.file).expanduser().read_text(encoding="utf-8-sig", errors="replace").splitlines()
            except OSError as e:
                print(f"[OPassport] cannot read {args.file}: {e.strerror}", file=sys.stderr)
                return 1
            targets += [ln.split("#")[0].strip() for ln in lines]
        targets = list(dict.fromkeys(t for t in targets if t))
        if not targets:
            print("[OPassport] nothing to look up", file=sys.stderr)
            return 1
        return _cli_lookup(targets, args)
    return -1


def main():
    single_interrupt()
    parser = build_argparser()
    args = parser.parse_args()
    try:
        code = run_cli(args, parser)
        if code != -1:
            sys.exit(code)
        # GUI (default)
        if not HAVE_REQ:
            print(
                "[OPassport] WARNING: 'requests' not installed.\n"
                "Run:  pip install requests\n"
                "Only the offline GeoLite2 lookup works without it.")
        try:
            import tkinter
            from .gui import OPassportApp
        except ImportError as e:
            print(f'[OPassport] tkinter/X11 unavailable ({e}); see --help for CLI', file=sys.stderr)
            sys.exit(1)
        try:
            app = OPassportApp()
        except tkinter.TclError as e:
            print(f"[OPassport] no window possible ({e}); see --help for the command line", file=sys.stderr)
            sys.exit(1)
        app.mainloop()
    except KeyboardInterrupt:
        print("\n[OPassport] interrupted", file=sys.stderr)
        sys.exit(130)
