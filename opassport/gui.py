

from .deps import HAVE_REQ, Optional, Path, StringIO, _req, csv, datetime, filedialog, hashlib, json, messagebox, platform, queue, scrolledtext, socket, threading, tk, ttk, webbrowser
from .constants import APP_NAME, BG_CARD, BG_HDR, BG_HOVER, BG_INPUT, BG_LOG, BG_ROOT, BG_SIDE, BL, BORDER, BORDER_B, CY, DEV, DM, FN_B, FN_S, FN_SM, FN_TL, GR, MG, OR, RD, SITE, VERSION, WH, YEAR, YL
from .geo import GEO_APIS, geolocate
from .net import COMMON_PORTS, classify_ip_offline, is_private_ip, is_valid_ip, resolve_target, risk_score_from_result, scan_ports
from .session import load_history, save_history
from .whois import whois_query

# ═══════════════════════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ═══════════════════════════════════════════════════════════════════════════

class OPassportApp(tk.Tk):

    # ── INIT ──────────────────────────────────────────────────────────────
    def __init__(self):
        super().__init__()
        self.tk.call("tk", "scaling", 1.0)
        self.title(
            f"{APP_NAME}  —  IP Geolocation Intelligence  ·  {SITE}")
        self.configure(bg=BG_ROOT)
        self._set_window_size()
        self.minsize(1100, 650)
        self.protocol("WM_DELETE_WINDOW", self._on_exit)

        # State
        self._q           = queue.Queue()
        self._history     = load_history()
        self._batch_abort = threading.Event()
        self._busy        = False
        self._last_result : Optional[dict] = None
        self._whois_cache : dict  = {}

        # Live stat vars
        self._v_api     = tk.StringVar(value="—")
        self._v_total   = tk.StringVar(value="0")
        self._v_success = tk.StringVar(value="0")
        self._v_failed  = tk.StringVar(value="0")
        self._v_batch   = tk.StringVar(value="0 / 0")

        self._build_styles()
        self._build_ui()
        self._restore_history_tree()
        self._update_stats()
        self._pump()

    # ── WINDOW SIZE ───────────────────────────────────────────────────────
    def _set_window_size(self):
        try:
            sw = self.winfo_screenwidth()
            sh = self.winfo_screenheight()
            w  = min(1400, int(sw * 0.90))
            h  = min(860,  int(sh * 0.88))
            x  = (sw - w) // 2
            y  = (sh - h) // 2
            self.geometry(f"{w}x{h}+{x}+{y}")
        except Exception:
            self.geometry("1280x800+80+60")
        # Try to maximise on desktops
        try:
            if platform.system() == "Windows":
                self.state("zoomed")
            else:
                self.attributes("-zoomed", True)
        except Exception:
            pass

    # ── TTK STYLES ────────────────────────────────────────────────────────
    def _build_styles(self):
        st = ttk.Style()
        try:
            st.theme_use("clam")
        except Exception:
            pass
        # Treeview
        st.configure("TV.Treeview",
                     background=BG_ROOT,
                     foreground=WH,
                     fieldbackground=BG_ROOT,
                     rowheight=24, font=FN_S)
        st.configure("TV.Treeview.Heading",
                     background=BG_SIDE,
                     foreground=YL,
                     font=FN_B, relief="flat")
        st.map("TV.Treeview",
               background=[("selected", BORDER_B)],
               foreground=[("selected",  CY)])
        # Notebook (tabs)
        st.configure("Dark.TNotebook",
                     background=BG_ROOT,
                     borderwidth=0)
        st.configure("Dark.TNotebook.Tab",
                     background=BG_SIDE,
                     foreground=DM,
                     font=FN_S,
                     padding=[10, 4],
                     borderwidth=0)
        st.map("Dark.TNotebook.Tab",
               background=[("selected", BG_ROOT),
                            ("active",   BG_HOVER)],
               foreground=[("selected", CY),
                            ("active",  WH)])
        # Progressbar
        st.configure("Cyan.Horizontal.TProgressbar",
                     troughcolor=BG_SIDE,
                     background=CY,
                     bordercolor=BORDER,
                     lightcolor=CY,
                     darkcolor=CY)
        # Scrollbar
        st.configure("Dark.Vertical.TScrollbar",
                     background=BG_SIDE,
                     troughcolor=BG_ROOT,
                     arrowcolor=DM,
                     borderwidth=0)
        st.configure("Dark.Horizontal.TScrollbar",
                     background=BG_SIDE,
                     troughcolor=BG_ROOT,
                     arrowcolor=DM,
                     borderwidth=0)

    # ══════════════════════════════════════════════════════════════════════
    #  BUILD UI
    # ══════════════════════════════════════════════════════════════════════

    def _build_ui(self):
        self._build_header()
        body = tk.Frame(self, bg=BG_ROOT)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        tk.Frame(body, bg=BORDER, width=1).pack(
            side="left", fill="y")
        self._build_main(body)
        self._build_statusbar()

    # ── HEADER ────────────────────────────────────────────────────────────
    def _build_header(self):
        h = tk.Frame(self, bg=BG_HDR, height=58)
        h.pack(fill="x")
        h.pack_propagate(False)

        # Left: logo
        lf = tk.Frame(h, bg=BG_HDR)
        lf.pack(side="left", fill="y")
        tk.Frame(lf, bg=CY, width=5).pack(
            side="left", fill="y")
        inner = tk.Frame(lf, bg=BG_HDR)
        inner.pack(side="left", padx=14, pady=6)
        tk.Label(inner, text="⬡ ",
                 font=("Consolas", 18, "bold"),
                 fg=CY, bg=BG_HDR).pack(side="left")
        tk.Label(inner, text=APP_NAME,
                 font=FN_TL, fg=CY,
                 bg=BG_HDR).pack(side="left")
        tk.Label(inner,
                 text="  IP Geolocation Intelligence",
                 font=("Consolas", 10),
                 fg=DM, bg=BG_HDR).pack(
                     side="left", pady=6)
        tk.Label(inner, text=f"  {VERSION}",
                 font=FN_SM, fg=BORDER_B,
                 bg=BG_HDR).pack(side="left")

        # Right: dev info + links
        rf = tk.Frame(h, bg=BG_HDR)
        rf.pack(side="right", padx=16, fill="y")
        tk.Label(rf,
                 text=f"{DEV}  ·  {SITE}  ·  {YEAR}",
                 font=FN_SM, fg=DM,
                 bg=BG_HDR).pack(anchor="e")

        btn_row = tk.Frame(rf, bg=BG_HDR)
        btn_row.pack(anchor="e", pady=2)

        for txt, cmd in [
            ("[ HOW TO USE ]", self._show_help),
            ("[ ABOUT ]",      self._show_about),
        ]:
            lbl = tk.Label(btn_row, text=txt,
                           font=FN_SM, fg=CY,
                           bg=BG_HDR, cursor="hand2",
                           padx=6)
            lbl.pack(side="left")
            lbl.bind("<Button-1>",
                     lambda e, c=cmd: c())
            lbl.bind("<Enter>",
                     lambda e, w=lbl: w.config(fg=WH))
            lbl.bind("<Leave>",
                     lambda e, w=lbl: w.config(fg=CY))

        tk.Frame(self, bg=CY,     height=2).pack(fill="x")
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

    # ── SIDEBAR ───────────────────────────────────────────────────────────
    def _build_sidebar(self, parent):
        sb = tk.Frame(parent, bg=BG_SIDE, width=290)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)

        # ── scrollable canvas for long sidebar ────────────────────────
        canvas = tk.Canvas(sb, bg=BG_SIDE,
                            highlightthickness=0,
                            bd=0)
        vsb = ttk.Scrollbar(sb, orient="vertical",
                             command=canvas.yview,
                             style="Dark.Vertical.TScrollbar")
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=BG_SIDE)
        win_id = canvas.create_window(
            (0, 0), window=inner, anchor="nw")

        def _on_resize(e):
            canvas.itemconfig(win_id, width=e.width)
        canvas.bind("<Configure>", _on_resize)

        def _on_frame(e):
            canvas.configure(
                scrollregion=canvas.bbox("all"))
        inner.bind("<Configure>", _on_frame)

        def _sec(text):
            tk.Frame(inner, bg=BORDER,
                     height=1).pack(
                fill="x", padx=10,
                pady=(12, 0))
            frm = tk.Frame(inner, bg=BG_SIDE)
            frm.pack(fill="x")
            tk.Frame(frm, bg=CY, width=2,
                     height=12).pack(
                side="left", padx=(10, 6))
            tk.Label(frm,
                     text=text.upper(),
                     font=FN_SM, fg=YL,
                     bg=BG_SIDE).pack(
                side="left", anchor="w", pady=2)

        def _mk_btn(text, col, cmd,
                    icon=""):
            full = f"{icon}  {text}" if icon else text
            b = tk.Button(
                inner, text=full,
                font=FN_B, fg=col,
                bg=BG_ROOT,
                activeforeground=BG_ROOT,
                activebackground=col,
                relief="flat", cursor="hand2",
                bd=0, highlightthickness=1,
                highlightbackground=BORDER,
                highlightcolor=col,
                padx=8, pady=5,
                command=cmd)
            b.pack(fill="x", padx=12, pady=2)
            b.bind("<Enter>",
                   lambda e, b=b, c=col:
                   b.config(bg=c, fg=BG_ROOT))
            b.bind("<Leave>",
                   lambda e, b=b, c=col:
                   b.config(bg=BG_ROOT, fg=c))
            return b

        # ── SINGLE LOOKUP ─────────────────────────────────────────────
        _sec("Single Lookup")
        sf = tk.Frame(inner, bg=BG_SIDE)
        sf.pack(fill="x", padx=12, pady=4)
        tk.Label(sf, text="IP / Domain / CIDR:",
                 font=FN_SM, fg=DM,
                 bg=BG_SIDE).pack(anchor="w")
        brd = tk.Frame(sf, bg=BORDER_B)
        brd.pack(fill="x", pady=1)
        self._v_target = tk.StringVar()
        self._target_ent = tk.Entry(
            brd,
            textvariable=self._v_target,
            bg=BG_INPUT, fg=WH,
            insertbackground=CY,
            font=FN_S, relief="flat", bd=3)
        self._target_ent.pack(fill="x")
        self._target_ent.bind(
            "<Return>",
            lambda e: self._lookup_single())
        # paste shortcut
        self._target_ent.bind(
            "<Control-v>",
            lambda e: self._paste_and_lookup())

        self._lookup_btn = _mk_btn(
            "LOOKUP", CY, self._lookup_single, "⌕")
        _mk_btn("PASTE & LOOKUP", DM,
                self._paste_and_lookup, "⧉")
        _mk_btn("MY IP", BL,
                self._lookup_my_ip, "◎")

        # ── BATCH LOOKUP ──────────────────────────────────────────────
        _sec("Batch Lookup")
        bf = tk.Frame(inner, bg=BG_SIDE)
        bf.pack(fill="x", padx=12, pady=4)
        tk.Label(bf, text="One IP/domain per line:",
                 font=FN_SM, fg=DM,
                 bg=BG_SIDE).pack(anchor="w")
        brd2 = tk.Frame(bf, bg=BORDER_B)
        brd2.pack(fill="x", pady=1)
        self._batch_txt = tk.Text(
            brd2,
            bg=BG_INPUT, fg=WH,
            insertbackground=CY,
            font=FN_SM, relief="flat", bd=3,
            height=6, wrap="none")
        self._batch_txt.pack(fill="x")

        # Batch progress
        prog_row = tk.Frame(inner, bg=BG_SIDE)
        prog_row.pack(fill="x", padx=12, pady=(2, 0))
        self._batch_prog = ttk.Progressbar(
            prog_row,
            style="Cyan.Horizontal.TProgressbar",
            length=200, mode="determinate")
        self._batch_prog.pack(fill="x")
        tk.Label(prog_row,
                 textvariable=self._v_batch,
                 font=FN_SM, fg=DM,
                 bg=BG_SIDE).pack(anchor="e")

        self._batch_btn = _mk_btn(
            "RUN BATCH", MG, self._lookup_batch, "▶")
        self._abort_btn = _mk_btn(
            "ABORT", RD, self._abort_batch, "■")
        self._abort_btn.config(state="disabled")
        _mk_btn("Load from File", DM,
                self._load_file, "📂")

        # ── PORT SCAN ─────────────────────────────────────────────────
        _sec("Port Scanner")
        pf = tk.Frame(inner, bg=BG_SIDE)
        pf.pack(fill="x", padx=12, pady=4)
        tk.Label(pf,
                 text="Target (uses last result if empty):",
                 font=FN_SM, fg=DM,
                 bg=BG_SIDE).pack(anchor="w")
        brd3 = tk.Frame(pf, bg=BORDER_B)
        brd3.pack(fill="x", pady=1)
        self._v_scan_target = tk.StringVar()
        tk.Entry(brd3,
                 textvariable=self._v_scan_target,
                 bg=BG_INPUT, fg=WH,
                 insertbackground=CY,
                 font=FN_SM, relief="flat",
                 bd=3).pack(fill="x")

        _mk_btn("SCAN COMMON PORTS",
                YL, self._run_port_scan, "⚡")

        # ── WHOIS ─────────────────────────────────────────────────────
        _sec("WHOIS Lookup")
        _mk_btn("WHOIS (last result)",
                MG, self._run_whois, "🔍")

        # ── SETTINGS ──────────────────────────────────────────────────
        _sec("Settings")
        tf = tk.Frame(inner, bg=BG_SIDE)
        tf.pack(fill="x", padx=12, pady=4)

        for label, var_name, default in [
            ("Timeout (s):", "_v_timeout", "7"),
            ("Threads:",     "_v_threads", "5"),
        ]:
            r = tk.Frame(tf, bg=BG_SIDE)
            r.pack(fill="x", pady=1)
            tk.Label(r, text=label,
                     font=FN_SM, fg=DM, bg=BG_SIDE,
                     width=12, anchor="w").pack(side="left")
            tb = tk.Frame(r, bg=BORDER_B)
            tb.pack(side="left", fill="x", expand=True)
            v = tk.StringVar(value=default)
            setattr(self, var_name, v)
            tk.Entry(tb, textvariable=v,
                     bg=BG_INPUT, fg=WH,
                     insertbackground=CY,
                     font=FN_SM, relief="flat",
                     bd=3).pack(fill="x")

        # Auto-scan toggle
        self._v_autoscan = tk.BooleanVar(value=False)
        rc = tk.Frame(inner, bg=BG_SIDE)
        rc.pack(fill="x", padx=12, pady=2)
        tk.Checkbutton(
            rc, text="Auto port-scan on lookup",
            variable=self._v_autoscan,
            bg=BG_SIDE, fg=DM,
            activebackground=BG_SIDE,
            selectcolor=BG_INPUT,
            font=FN_SM).pack(anchor="w")

        # ── ACTIONS ───────────────────────────────────────────────────
        _sec("Export")
        _mk_btn("Export TXT",    DM, self._export_txt,  "📄")
        _mk_btn("Export JSON",   DM, self._export_json, "📋")
        _mk_btn("Export CSV",    DM, self._export_csv,  "📊")
        _mk_btn("Clear History", RD, self._clear_history,"🗑")

        # ── STATISTICS ────────────────────────────────────────────────
        _sec("Statistics")
        sf2 = tk.Frame(inner, bg=BG_SIDE)
        sf2.pack(fill="x", padx=12, pady=4)
        for lbl, var, col in [
            ("Total",    self._v_total,   WH),
            ("Success",  self._v_success, GR),
            ("Failed",   self._v_failed,  RD),
            ("Last API", self._v_api,     CY),
        ]:
            rw = tk.Frame(sf2, bg=BG_SIDE)
            rw.pack(fill="x", pady=1)
            tk.Label(rw, text=f"{lbl}:",
                     font=FN_SM, fg=DM, bg=BG_SIDE,
                     width=9, anchor="w").pack(side="left")
            tk.Label(rw, textvariable=var,
                     font=FN_SM, fg=col,
                     bg=BG_SIDE).pack(side="right")

        # ── API CHAIN ─────────────────────────────────────────────────
        _sec("API Fallback Chain")
        af = tk.Frame(inner, bg=BG_SIDE)
        af.pack(fill="x", padx=12, pady=4)
        for i, (name, _, _) in enumerate(GEO_APIS):
            row = tk.Frame(af, bg=BG_SIDE)
            row.pack(fill="x", anchor="w", pady=1)
            tk.Label(row,
                     text=f"  {i+1}.",
                     font=FN_SM, fg=CY,
                     bg=BG_SIDE).pack(side="left")
            tk.Label(row, text=name,
                     font=FN_SM, fg=DM,
                     bg=BG_SIDE).pack(side="left")

        tk.Frame(inner, bg=BG_SIDE,
                 height=20).pack()

    # ── MAIN PANEL ────────────────────────────────────────────────────────
    def _build_main(self, parent):
        main = tk.Frame(parent, bg=BG_ROOT)
        main.pack(side="left",
                  fill="both", expand=True)

        # Notebook: Results | Port Scan | WHOIS | Log
        nb = ttk.Notebook(main, style="Dark.TNotebook")
        nb.pack(fill="both", expand=True)
        self._nb = nb

        # Tab frames
        tab_geo   = tk.Frame(nb, bg=BG_ROOT)
        tab_ports = tk.Frame(nb, bg=BG_ROOT)
        tab_whois = tk.Frame(nb, bg=BG_ROOT)
        tab_log   = tk.Frame(nb, bg=BG_ROOT)

        nb.add(tab_geo,   text="  ◈  Geolocation  ")
        nb.add(tab_ports, text="  ◈  Port Scan     ")
        nb.add(tab_whois, text="  ◈  WHOIS         ")
        nb.add(tab_log,   text="  ◈  Activity Log  ")

        self._build_tab_geo(tab_geo)
        self._build_tab_ports(tab_ports)
        self._build_tab_whois(tab_whois)
        self._build_tab_log(tab_log)

    # ── TAB: GEOLOCATION ──────────────────────────────────────────────────
    def _build_tab_geo(self, parent):

        # ── Result card ───────────────────────────────────────────────
        card_hdr = tk.Frame(parent, bg=BG_SIDE, height=28)
        card_hdr.pack(fill="x")
        card_hdr.pack_propagate(False)
        tk.Label(card_hdr,
                 text="╔─  GEOLOCATION RESULT",
                 font=FN_B, fg=YL, bg=BG_SIDE,
                 padx=10).pack(side="left", pady=3)
        self._api_lbl = tk.Label(card_hdr, text="",
                                  font=FN_SM, fg=DM,
                                  bg=BG_SIDE)
        self._api_lbl.pack(side="right", padx=10)

        # Copy button
        tk.Button(card_hdr, text="⎘ Copy All",
                  font=FN_SM, fg=CY, bg=BG_SIDE,
                  relief="flat", cursor="hand2",
                  command=self._copy_result
                  ).pack(side="right", padx=4)

        card = tk.Frame(parent, bg=BG_CARD)
        card.pack(fill="x", padx=0, pady=0)
        inner = tk.Frame(card, bg=BG_CARD)
        inner.pack(fill="x", padx=18, pady=12)

        self._fields = {}
        field_defs = [
            ("ip",       "IP Address",     CY,  True),
            ("hostname", "Hostname",       DM,  False),
            ("country",  "Country",        WH,  False),
            ("region",   "Region / State", WH,  False),
            ("city",     "City",           WH,  False),
            ("postal",   "Postal Code",    DM,  False),
            ("isp",      "ISP",            WH,  False),
            ("org",      "Organization",   WH,  False),
            ("asn",      "ASN",            MG,  False),
            ("timezone", "Timezone",       DM,  False),
            ("coords",   "Coordinates",    CY,  False),
            ("flags",    "Flags",          OR,  False),
            ("ipclass",  "IP Class",       CY,  False),
            ("risk",     "Risk Score",     RD,  False),
        ]

        # Two-column grid
        left_col  = tk.Frame(inner, bg=BG_CARD)
        left_col.pack(side="left", fill="both", expand=True)
        right_col = tk.Frame(inner, bg=BG_CARD)
        right_col.pack(side="left", fill="both",
                       expand=True, padx=(24, 0))

        half = len(field_defs) // 2
        for idx, (key, label, col, bold) in \
                enumerate(field_defs):
            cf = left_col if idx < half else right_col
            r  = tk.Frame(cf, bg=BG_CARD)
            r.pack(fill="x", pady=2)
            tk.Label(r, text=f"{label}:",
                     font=FN_SM, fg=DM, bg=BG_CARD,
                     width=17, anchor="w"
                     ).pack(side="left")
            v = tk.StringVar(value="—")
            fnt = FN_B if bold else FN_SM
            tk.Label(r, textvariable=v,
                     font=fnt, fg=col, bg=BG_CARD,
                     anchor="w"
                     ).pack(side="left",
                             fill="x", expand=True)
            self._fields[key] = v

            # Map button for coords
            if key == "coords":
                mb = tk.Button(
                    r, text="🗺 Map",
                    font=FN_SM, fg=CY, bg=BG_CARD,
                    relief="flat", cursor="hand2",
                    bd=0, padx=6,
                    command=self._open_map)
                mb.pack(side="left", padx=(4, 0))
                mb.bind("<Enter>",
                        lambda e: e.widget.config(fg=WH))
                mb.bind("<Leave>",
                        lambda e: e.widget.config(fg=CY))

        tk.Frame(parent, bg=BORDER,
                 height=1).pack(fill="x")

        # ── Lookup History treeview ────────────────────────────────
        hist_hdr = tk.Frame(parent, bg=BG_SIDE, height=28)
        hist_hdr.pack(fill="x")
        hist_hdr.pack_propagate(False)
        tk.Label(hist_hdr,
                 text="╔─  LOOKUP HISTORY",
                 font=FN_B, fg=YL, bg=BG_SIDE,
                 padx=10).pack(side="left", pady=3)

        btn_row = tk.Frame(hist_hdr, bg=BG_SIDE)
        btn_row.pack(side="right", padx=4)
        for txt, col, cmd in [
            ("⎘ Copy Row", CY,  self._copy_row),
            ("Clear",      OR,  self._clear_history),
        ]:
            tk.Button(btn_row, text=txt,
                      font=FN_SM, fg=col, bg=BG_SIDE,
                      relief="flat", cursor="hand2",
                      command=cmd).pack(
                side="left", padx=4)

        tv_frm = tk.Frame(parent, bg=BG_ROOT)
        tv_frm.pack(fill="both", expand=True)

        cols = ("ts", "input", "ip", "country",
                "city", "isp", "coords", "api")
        self._tree = ttk.Treeview(
            tv_frm, columns=cols,
            show="headings",
            style="TV.Treeview", height=10)

        for col, txt, w, anchor in [
            ("ts",      "TIME",      72,  "center"),
            ("input",   "INPUT",    120,  "w"),
            ("ip",      "IP",       120,  "w"),
            ("country", "COUNTRY",   90,  "w"),
            ("city",    "CITY",      90,  "w"),
            ("isp",     "ISP",      150,  "w"),
            ("coords",  "COORDS",   135,  "w"),
            ("api",     "API",       85,  "center"),
        ]:
            self._tree.heading(col, text=txt,
                               command=lambda c=col:
                               self._sort_tree(c))
            self._tree.column(col, width=w, anchor=anchor)

        self._tree.tag_configure("ok",   foreground=GR)
        self._tree.tag_configure("fail", foreground=RD)
        self._tree.tag_configure("priv", foreground=OR)

        vs = ttk.Scrollbar(tv_frm, orient="vertical",
                           command=self._tree.yview,
                           style="Dark.Vertical.TScrollbar")
        hs = ttk.Scrollbar(tv_frm, orient="horizontal",
                           command=self._tree.xview,
                           style="Dark.Horizontal.TScrollbar")
        self._tree.configure(yscrollcommand=vs.set,
                             xscrollcommand=hs.set)
        hs.pack(side="bottom", fill="x")
        self._tree.pack(side="left",
                        fill="both", expand=True)
        vs.pack(side="left", fill="y")

        self._tree.bind("<ButtonRelease-1>",
                        self._on_tree_click)
        self._tree.bind("<Double-1>",
                        self._on_tree_double)

        # Search bar
        search_row = tk.Frame(parent, bg=BG_SIDE)
        search_row.pack(fill="x")
        tk.Label(search_row, text=" 🔎 Filter:",
                 font=FN_SM, fg=DM,
                 bg=BG_SIDE).pack(side="left", padx=6)
        self._v_filter = tk.StringVar()
        self._v_filter.trace_add("write",
                                  self._filter_tree)
        f_brd = tk.Frame(search_row, bg=BORDER_B)
        f_brd.pack(side="left", fill="x",
                   expand=True, padx=6, pady=3)
        tk.Entry(f_brd,
                 textvariable=self._v_filter,
                 bg=BG_INPUT, fg=WH,
                 insertbackground=CY,
                 font=FN_SM, relief="flat",
                 bd=2).pack(fill="x")
        tk.Button(search_row, text="✕",
                  font=FN_SM, fg=OR, bg=BG_SIDE,
                  relief="flat", cursor="hand2",
                  command=lambda:
                  self._v_filter.set("")
                  ).pack(side="left", padx=4)

    # ── TAB: PORT SCAN ────────────────────────────────────────────────────
    def _build_tab_ports(self, parent):
        hdr = tk.Frame(parent, bg=BG_SIDE, height=28)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="╔─  PORT SCAN RESULTS",
                 font=FN_B, fg=YL, bg=BG_SIDE,
                 padx=10).pack(side="left", pady=3)
        tk.Button(hdr, text="⎘ Copy",
                  font=FN_SM, fg=CY, bg=BG_SIDE,
                  relief="flat", cursor="hand2",
                  command=lambda:
                  self._copy_text(self._port_out)
                  ).pack(side="right", padx=10)

        self._port_out = scrolledtext.ScrolledText(
            parent, bg=BG_LOG, fg=WH,
            font=FN_S, relief="flat",
            borderwidth=0, state="disabled",
            insertbackground=CY)
        self._port_out.pack(fill="both", expand=True)
        self._port_out.tag_config("open", foreground=GR)
        self._port_out.tag_config("closed", foreground=RD)
        self._port_out.tag_config("hdr", foreground=YL)
        self._port_out.tag_config("inf", foreground=CY)

    # ── TAB: WHOIS ────────────────────────────────────────────────────────
    def _build_tab_whois(self, parent):
        hdr = tk.Frame(parent, bg=BG_SIDE, height=28)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="╔─  WHOIS LOOKUP",
                 font=FN_B, fg=YL, bg=BG_SIDE,
                 padx=10).pack(side="left", pady=3)
        tk.Button(hdr, text="⎘ Copy",
                  font=FN_SM, fg=CY, bg=BG_SIDE,
                  relief="flat", cursor="hand2",
                  command=lambda:
                  self._copy_text(self._whois_out)
                  ).pack(side="right", padx=10)

        self._whois_out = scrolledtext.ScrolledText(
            parent, bg=BG_LOG, fg=WH,
            font=FN_S, relief="flat",
            borderwidth=0, state="disabled",
            insertbackground=CY)
        self._whois_out.pack(fill="both", expand=True)
        self._whois_out.tag_config("key",  foreground=CY)
        self._whois_out.tag_config("val",  foreground=WH)
        self._whois_out.tag_config("hdr",  foreground=YL)
        self._whois_out.tag_config("err",  foreground=RD)

    # ── TAB: LOG ──────────────────────────────────────────────────────────
    def _build_tab_log(self, parent):
        hdr = tk.Frame(parent, bg=BG_SIDE, height=28)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="╔─  ACTIVITY LOG",
                 font=FN_B, fg=YL, bg=BG_SIDE,
                 padx=10).pack(side="left", pady=3)
        for txt, col, cmd in [
            ("⎘ Copy",  CY, lambda:
             self._copy_text(self._log_out)),
            ("Clear",   OR, self._clear_log),
        ]:
            tk.Button(hdr, text=txt,
                      font=FN_SM, fg=col, bg=BG_SIDE,
                      relief="flat", cursor="hand2",
                      command=cmd).pack(
                side="right", padx=4)

        self._log_out = scrolledtext.ScrolledText(
            parent, bg=BG_LOG, fg=WH,
            font=FN_S, relief="flat",
            borderwidth=0, state="disabled",
            insertbackground=CY)
        self._log_out.pack(fill="both", expand=True)
        self._log_out.tag_config("ok",  foreground=GR)
        self._log_out.tag_config("err", foreground=RD)
        self._log_out.tag_config("inf", foreground=CY)
        self._log_out.tag_config("dim", foreground=DM)

    # ── STATUS BAR ────────────────────────────────────────────────────────
    def _build_statusbar(self):
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        bar = tk.Frame(self, bg=BG_SIDE, height=24)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        tk.Frame(bar, bg=CY, width=3).pack(
            side="left", fill="y")
        self._dot = tk.Label(bar, text="◆",
                             font=FN_SM, fg=DM,
                             bg=BG_SIDE)
        self._dot.pack(side="left", padx=(6, 4))
        self._st = tk.Label(bar, text="Ready",
                            font=FN_SM, fg=DM,
                            bg=BG_SIDE)
        self._st.pack(side="left")
        tk.Label(bar,
                 text=f"{APP_NAME}  ·  {DEV}"
                      f"  ·  {SITE}  ·  {VERSION}",
                 font=FN_SM, fg=BORDER,
                 bg=BG_SIDE).pack(side="right", padx=10)
        # Clock
        self._clock_lbl = tk.Label(
            bar, text="", font=FN_SM,
            fg=DM, bg=BG_SIDE)
        self._clock_lbl.pack(side="right", padx=14)
        self._tick_clock()

    # ══════════════════════════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════════════════════════

    def _tick_clock(self):
        self._clock_lbl.config(
            text=datetime.now().strftime("%H:%M:%S"))
        self.after(1000, self._tick_clock)

    def _set_status(self, msg: str, col=DM):
        self._dot.config(fg=col)
        self._st.config(text=msg, fg=col)

    def _log(self, msg: str, tag="dim"):
        ts = datetime.now().strftime("%H:%M:%S")
        self._log_out.config(state="normal")
        self._log_out.insert("end",
                             f"[{ts}] ", "dim")
        self._log_out.insert("end",
                             msg + "\n", tag)
        self._log_out.see("end")
        self._log_out.config(state="disabled")

    def _clear_log(self):
        self._log_out.config(state="normal")
        self._log_out.delete("1.0", "end")
        self._log_out.config(state="disabled")

    def _write_pane(self, widget, pairs: list):
        """Write (text, tag) pairs to a scrolledtext."""
        widget.config(state="normal")
        widget.delete("1.0", "end")
        for text, tag in pairs:
            widget.insert("end", text, tag)
        widget.see("1.0")
        widget.config(state="disabled")

    def _set_fields(self, result: dict,
                    hostname: str = ""):
        ip  = result.get("ip", "—") or "—"
        lat = str(result.get("lat", ""))
        lon = str(result.get("lon", ""))
        coords = (f"{lat}, {lon}"
                  if lat and lon else "—")
        flags = []
        if result.get("proxy"):
            flags.append("⚑ PROXY")
        if result.get("hosting"):
            flags.append("⚑ HOSTING/VPN")
        if result.get("is_eu"):
            flags.append("✦ EU")

        self._fields["ip"      ].set(ip)
        self._fields["hostname"].set(
            hostname or result.get("domain", "—") or "—")
        self._fields["country" ].set(
            f"{result.get('country','—')}"
            f"  [{result.get('country_code','')}]")
        self._fields["region"  ].set(
            result.get("region",   "—") or "—")
        self._fields["city"    ].set(
            result.get("city",     "—") or "—")
        self._fields["postal"  ].set(
            result.get("postal",   "—") or "—")
        self._fields["isp"     ].set(
            result.get("isp",      "—") or "—")
        self._fields["org"     ].set(
            result.get("org",      "—") or "—")
        self._fields["asn"     ].set(
            str(result.get("asn",  "—") or "—"))
        self._fields["timezone"].set(
            result.get("timezone", "—") or "—")
        self._fields["coords"  ].set(coords)
        self._fields["flags"   ].set(
            "  ".join(flags) if flags else "—")
        # Offline classification + risk (v1.1)
        cls = result.get("ipclass") or classify_ip_offline(ip if ip != "—" else "")
        labels = ", ".join(cls.get("labels") or []) or "—"
        if "ipclass" in self._fields:
            self._fields["ipclass"].set(labels)
        risk = result.get("risk") or {}
        if risk and "risk" in self._fields:
            self._fields["risk"].set(
                f"{risk.get('level','?')}  ({risk.get('score',0)}/100)"
                + (("  ·  " + "; ".join(risk.get("reasons") or [])[:80])
                   if risk.get("reasons") else ""))
        elif "risk" in self._fields:
            self._fields["risk"].set("—")
        api = result.get("api", "?")
        self._api_lbl.config(
            text=f"via {api}", fg=CY)

    def _clear_fields(self):
        for v in self._fields.values():
            v.set("—")
        self._api_lbl.config(text="")

    def _update_stats(self):
        total   = len(self._history)
        success = sum(1 for r in self._history
                      if r.get("success"))
        failed  = total - success
        last    = (self._history[-1].get("api", "?")
                   if self._history else "—")
        self._v_total.set(str(total))
        self._v_success.set(str(success))
        self._v_failed.set(str(failed))
        self._v_api.set(last)

    def _get_timeout(self) -> float:
        try:
            return max(1.0, min(
                float(getattr(self, "_v_timeout",
                              tk.StringVar(value="7")
                              ).get()), 60.0))
        except Exception:
            return 7.0

    def _get_threads(self) -> int:
        try:
            return max(1, min(
                int(self._v_threads.get()), 20))
        except Exception:
            return 5

    # ══════════════════════════════════════════════════════════════════════
    #  QUEUE PUMP
    # ══════════════════════════════════════════════════════════════════════

    def _pump(self):
        try:
            while True:
                key, val = self._q.get_nowait()

                if key == "__result__":
                    inp, ip, hostname, result = val
                    ts = datetime.now().strftime(
                        "%H:%M:%S")
                    ok  = result.get("success", False)
                    # Offline IP class + heuristic risk (no external call)
                    if ok and ip:
                        cls = classify_ip_offline(ip)
                        risk = risk_score_from_result(result, None, cls)
                        result = {**result, "ipclass": cls, "risk": risk}
                    rec = {**result,
                           "input":    inp,
                           "hostname": hostname,
                           "ts":       ts}
                    self._history.append(rec)
                    self._last_result = rec

                    if ok:
                        self._set_fields(result, hostname)
                        lat = str(result.get("lat", ""))
                        lon = str(result.get("lon", ""))
                        coords = (f"{lat},{lon}"
                                  if lat and lon else "—")
                        self._tree.insert(
                            "", 0,
                            values=(
                                ts, inp, ip,
                                result.get("country", ""),
                                result.get("city",    ""),
                                result.get("isp",     ""),
                                coords,
                                result.get("api",     "?")),
                            tags=("ok",))
                        self._set_status(
                            f"✔  {ip}  "
                            f"[{result.get('country','')}]"
                            f"  {result.get('city','')}",
                            GR)
                        self._log(
                            f"OK  {inp}  →  {ip}  "
                            f"{result.get('country','')} "
                            f"{result.get('city','')}  "
                            f"({result.get('api','?')})",
                            "ok")
                        # Auto port scan
                        if self._v_autoscan.get():
                            self._run_port_scan(
                                target=ip)
                    else:
                        self._clear_fields()
                        msg = result.get(
                            "message", "Failed")
                        self._tree.insert(
                            "", 0,
                            values=(
                                ts, inp, ip or "—",
                                "FAILED","—","—",
                                "—","—"),
                            tags=("fail",))
                        self._set_status(
                            f"✘  {msg}", RD)
                        self._log(
                            f"FAIL  {inp}  → "
                            f" {msg}", "err")

                    self._update_stats()
                    self._lookup_btn.config(
                        state="normal", fg=CY)
                    self._filter_tree()

                elif key == "__status__":
                    msg, col = val
                    self._set_status(msg, col)

                elif key == "__batch_progress__":
                    done, total = val
                    self._v_batch.set(
                        f"{done} / {total}")
                    pct = (done / total * 100
                           if total else 0)
                    self._batch_prog["value"] = pct

                elif key == "__batch_done__":
                    self._set_status(
                        f"Batch complete: "
                        f"{val} lookups", GR)
                    self._log(
                        f"Batch complete: "
                        f"{val} lookups", "ok")
                    self._lookup_btn.config(
                        state="normal", fg=CY)
                    self._batch_btn.config(
                        state="normal")
                    self._abort_btn.config(
                        state="disabled")
                    self._batch_prog["value"] = 0
                    self._v_batch.set("0 / 0")
                    self._busy = False
                    save_history(self._history)

                elif key == "__ports__":
                    self._display_ports(val)

                elif key == "__whois__":
                    self._display_whois(val)

        except queue.Empty:
            pass
        self.after(80, self._pump)

    # ══════════════════════════════════════════════════════════════════════
    #  LOOKUP  — single
    # ══════════════════════════════════════════════════════════════════════

    def _lookup_single(self):
        raw = self._v_target.get().strip()
        if not raw:
            self._set_status(
                "Enter an IP or domain.", OR)
            return
        if not HAVE_REQ:
            messagebox.showerror(APP_NAME,
                "requests not installed.\n"
                "Run: pip install requests")
            return
        self._lookup_btn.config(state="disabled", fg=DM)
        self._clear_fields()
        self._set_status(f"Looking up  {raw} …", CY)
        self._log(f"Lookup: {raw}", "inf")
        timeout = self._get_timeout()
        threading.Thread(
            target=self._worker_single,
            args=(raw, timeout),
            daemon=True).start()

    def _worker_single(self, raw: str,
                       timeout: float):
        try:
            ip, hostname = resolve_target(raw)
        except ValueError as e:
            self._q.put(("__result__",
                (raw, "", "",
                 {"success": False,
                  "message": str(e)})))
            return
        self._q.put(("__status__",
            (f"Querying API for {ip} …", CY)))
        result = geolocate(ip, timeout)
        self._q.put(("__result__",
            (raw, ip, hostname, result)))

    # ── MY IP ─────────────────────────────────────────────────────────────
    def _lookup_my_ip(self):
        self._set_status("Detecting public IP …", CY)
        self._log("Detecting public IP …", "inf")

        def _worker():
            ip = ""
            for url in [
                "https://api.ipify.org",
                "https://ipv4.icanhazip.com",
                "https://checkip.amazonaws.com",
            ]:
                try:
                    r = _req.get(url, timeout=5)
                    ip = r.text.strip()
                    if is_valid_ip(ip):
                        break
                except Exception:
                    continue
            if ip:
                self._v_target.set(ip)
                self._q.put(("__status__",
                    (f"Public IP: {ip}", CY)))
                result = geolocate(ip,
                                   self._get_timeout())
                hostname = ""
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except Exception:
                    pass
                self._q.put(("__result__",
                    (ip, ip, hostname, result)))
            else:
                self._q.put(("__status__",
                    ("Cannot determine public IP.", RD)))

        if HAVE_REQ:
            threading.Thread(target=_worker,
                             daemon=True).start()
        else:
            messagebox.showerror(APP_NAME,
                "requests not installed.")

    # ── PASTE & LOOKUP ────────────────────────────────────────────────────
    def _paste_and_lookup(self):
        try:
            text = self.clipboard_get().strip()
            if text:
                self._v_target.set(text)
                self._lookup_single()
        except tk.TclError:
            self._set_status(
                "Nothing in clipboard.", OR)

    # ══════════════════════════════════════════════════════════════════════
    #  LOOKUP  — batch
    # ══════════════════════════════════════════════════════════════════════

    def _lookup_batch(self):
        raw   = self._batch_txt.get("1.0", "end")
        lines = [l.strip() for l in
                 raw.splitlines() if l.strip()]
        if not lines:
            self._set_status(
                "Batch is empty.", OR)
            return
        if not HAVE_REQ:
            messagebox.showerror(APP_NAME,
                "requests not installed.\n"
                "Run: pip install requests")
            return
        self._busy = True
        self._batch_abort.clear()
        self._lookup_btn.config(state="disabled", fg=DM)
        self._batch_btn.config(state="disabled")
        self._abort_btn.config(state="normal")
        self._set_status(
            f"Batch: {len(lines)} targets …", CY)
        self._log(f"Batch started: "
                  f"{len(lines)} targets", "inf")
        timeout = self._get_timeout()
        threading.Thread(
            target=self._worker_batch,
            args=(lines, timeout),
            daemon=True).start()

    def _abort_batch(self):
        self._batch_abort.set()
        self._set_status("Aborting batch …", OR)
        self._log("Batch aborted by user.", "err")

    def _worker_batch(self, lines: list,
                      timeout: float):
        total = len(lines)
        done  = 0
        for raw in lines:
            if self._batch_abort.is_set():
                break
            try:
                ip, hostname = resolve_target(raw)
            except ValueError as e:
                self._q.put(("__result__",
                    (raw, "", "",
                     {"success": False,
                      "message": str(e)})))
                done += 1
                self._q.put(("__batch_progress__",
                    (done, total)))
                continue
            self._q.put(("__status__",
                (f"[Batch {done+1}/{total}]  {raw} …",
                 CY)))
            result = geolocate(ip, timeout)
            self._q.put(("__result__",
                (raw, ip, hostname, result)))
            done += 1
            self._q.put(("__batch_progress__",
                (done, total)))
        self._q.put(("__batch_done__", done))

    # ══════════════════════════════════════════════════════════════════════
    #  PORT SCAN
    # ══════════════════════════════════════════════════════════════════════

    def _run_port_scan(self, target: str = ""):
        ip = target or self._v_scan_target.get().strip()
        if not ip and self._last_result:
            ip = self._last_result.get("ip", "")
        if not ip:
            messagebox.showinfo(APP_NAME,
                "No target for port scan.\n"
                "Run a lookup first or enter an IP.")
            return
        if is_private_ip(ip):
            messagebox.showwarning(APP_NAME,
                f"{ip} is a private address.\n"
                "Port scan may show local services.")
        self._set_status(
            f"Port scanning  {ip} …", YL)
        self._log(f"Port scan: {ip}", "inf")
        self._nb.select(1)    # switch to Port Scan tab
        self._write_pane(self._port_out,
            [(f"Scanning {ip} …\n", "hdr")])

        def _worker():
            results = scan_ports(
                ip, list(COMMON_PORTS.keys()))
            self._q.put(("__ports__",
                (ip, results)))

        threading.Thread(target=_worker,
                         daemon=True).start()

    def _display_ports(self, payload):
        ip, results = payload
        pairs = [
            (f"╔═══ PORT SCAN ═══ {ip} ═══\n",
             "hdr"),
            (f"  Scanned: {len(results)} ports"
             f"  •  {datetime.now():%H:%M:%S}\n\n",
             "inf"),
        ]
        open_p = [p for p, o in sorted(results.items())
                  if o]
        closed = [p for p, o in sorted(results.items())
                  if not o]
        if open_p:
            pairs.append(("  OPEN PORTS:\n", "hdr"))
            for p in open_p:
                svc = COMMON_PORTS.get(p, "unknown")
                pairs.append(
                    (f"    ✔  {p:<6}  {svc}\n",
                     "open"))
        else:
            pairs.append(
                ("  No open ports found.\n", "closed"))
        pairs.append(
            (f"\n  CLOSED ({len(closed)}):"
             f" {', '.join(str(p) for p in closed)}\n",
             "closed"))
        self._write_pane(self._port_out, pairs)
        self._set_status(
            f"Port scan done: "
            f"{len(open_p)} open on {ip}", GR)
        self._log(
            f"Port scan {ip}: "
            f"{len(open_p)} open", "ok")

    # ══════════════════════════════════════════════════════════════════════
    #  WHOIS
    # ══════════════════════════════════════════════════════════════════════

    def _run_whois(self):
        target = ""
        if self._last_result:
            inp = self._last_result.get("input", "")
            ip  = self._last_result.get("ip",    "")
            target = inp if inp else ip
        if not target:
            messagebox.showinfo(APP_NAME,
                "Run a lookup first to enable WHOIS.")
            return
        self._nb.select(2)
        self._set_status(
            f"WHOIS  {target} …", MG)
        self._log(f"WHOIS: {target}", "inf")
        self._write_pane(self._whois_out,
            [(f"Querying WHOIS for {target} …\n",
              "hdr")])

        # Cache check
        key = hashlib.md5(target.encode()).hexdigest()
        if key in self._whois_cache:
            self._q.put(("__whois__",
                (target,
                 self._whois_cache[key])))
            return

        def _worker():
            raw = whois_query(target,
                              self._get_timeout())
            self._whois_cache[key] = raw
            self._q.put(("__whois__",
                (target, raw)))

        threading.Thread(target=_worker,
                         daemon=True).start()

    def _display_whois(self, payload):
        target, raw = payload
        pairs = [
            (f"╔═══ WHOIS ═══ {target} ═══\n",
             "hdr"),
            (f"  Queried: "
             f"{datetime.now():%Y-%m-%d %H:%M:%S}\n\n",
             "key"),
        ]
        for line in raw.splitlines():
            if ":" in line and not line.startswith("%"):
                k, _, v = line.partition(":")
                pairs.append((k + ":", "key"))
                pairs.append((v + "\n", "val"))
            elif line.startswith(("%", "#")):
                pairs.append((line + "\n", "key"))
            else:
                pairs.append((line + "\n", "val"))
        self._write_pane(self._whois_out, pairs)
        self._set_status(
            f"WHOIS complete: {target}", MG)
        self._log(f"WHOIS done: {target}", "ok")

    # ══════════════════════════════════════════════════════════════════════
    #  TREE HELPERS
    # ══════════════════════════════════════════════════════════════════════

    def _restore_history_tree(self):
        """Populate tree from loaded session history."""
        for r in reversed(self._history):
            ok = r.get("success", False)
            tag = "ok" if ok else "fail"
            inp    = r.get("input",   "")
            ip     = r.get("ip",      "")
            ts     = r.get("ts",      "")
            lat    = str(r.get("lat", ""))
            lon    = str(r.get("lon", ""))
            coords = (f"{lat},{lon}"
                      if lat and lon else "—")
            if ok:
                self._tree.insert(
                    "", "end",
                    values=(
                        ts, inp, ip,
                        r.get("country", ""),
                        r.get("city",    ""),
                        r.get("isp",     ""),
                        coords,
                        r.get("api",     "?")),
                    tags=(tag,))

    def _on_tree_click(self, event):
        sel = self._tree.selection()
        if not sel:
            return
        vals = self._tree.item(sel[0], "values")
        if not vals or len(vals) < 2:
            return
        inp = vals[1]
        for r in reversed(self._history):
            if r.get("input") == inp:
                self._set_fields(
                    r, r.get("hostname", ""))
                self._last_result = r
                break

    def _on_tree_double(self, event):
        """Double-click: open map if coords available."""
        sel = self._tree.selection()
        if not sel:
            return
        vals = self._tree.item(sel[0], "values")
        if vals and len(vals) >= 7:
            coords = vals[6]
            if coords and coords != "—":
                try:
                    lat, lon = coords.split(",", 1)
                    url = (f"https://www.google.com"
                           f"/maps?q="
                           f"{lat.strip()},"
                           f"{lon.strip()}&z=14")
                    webbrowser.open(url)
                except Exception:
                    pass

    def _sort_tree(self, col: str):
        """Sort treeview by column."""
        items = [(self._tree.set(k, col), k)
                 for k in self._tree.get_children("")]
        items.sort(reverse=getattr(
            self, f"_sort_rev_{col}", False))
        setattr(self, f"_sort_rev_{col}",
                not getattr(self,
                            f"_sort_rev_{col}", False))
        for idx, (_, k) in enumerate(items):
            self._tree.move(k, "", idx)

    def _filter_tree(self, *args):
        q = self._v_filter.get().lower().strip()
        for item in self._tree.get_children():
            vals = self._tree.item(item, "values")
            visible = (not q or
                       any(q in str(v).lower()
                           for v in vals))
            if not visible:
                # Move filtered items off screen
                # (Tkinter has no native hide — use detach)
                self._tree.detach(item)
        if not q:
            # Re-attach all
            for r in reversed(self._history):
                tag = ("ok" if r.get("success")
                       else "fail")
                # find or ignore duplicates
                try:
                    pass  # items already in tree
                except Exception:
                    pass

    # ══════════════════════════════════════════════════════════════════════
    #  LOAD FILE
    # ══════════════════════════════════════════════════════════════════════

    def _load_file(self):
        path = filedialog.askopenfilename(
            title="Load IP/Domain List",
            filetypes=[
                ("Text files",  "*.txt"),
                ("CSV files",   "*.csv"),
                ("All files",   "*.*"),
            ])
        if not path:
            return
        try:
            content = Path(path).read_text(
                encoding="utf-8", errors="ignore")
            # Handle CSV: take first column
            if path.endswith(".csv"):
                reader = csv.reader(
                    StringIO(content))
                targets = "\n".join(
                    row[0].strip()
                    for row in reader
                    if row and row[0].strip())
            else:
                targets = "\n".join(
                    l.strip()
                    for l in content.splitlines()
                    if l.strip())
            self._batch_txt.delete("1.0", "end")
            self._batch_txt.insert("1.0", targets)
            count = len(targets.splitlines())
            self._set_status(
                f"Loaded {count} targets from "
                f"{Path(path).name}", GR)
            self._log(
                f"Loaded {count} targets from "
                f"{path}", "ok")
        except Exception as e:
            messagebox.showerror(APP_NAME,
                f"Failed to load file:\n{e}")

    # ══════════════════════════════════════════════════════════════════════
    #  CLIPBOARD
    # ══════════════════════════════════════════════════════════════════════

    def _copy_text(self, widget):
        try:
            widget.config(state="normal")
            text = widget.get("1.0", "end").strip()
            widget.config(state="disabled")
            self.clipboard_clear()
            self.clipboard_append(text)
            self._set_status("Copied to clipboard.", GR)
        except Exception as e:
            self._set_status(
                f"Copy failed: {e}", RD)

    def _copy_row(self):
        sel = self._tree.selection()
        if not sel:
            self._set_status(
                "Select a row first.", OR)
            return
        vals = self._tree.item(sel[0], "values")
        text = "\t".join(str(v) for v in vals)
        self.clipboard_clear()
        self.clipboard_append(text)
        self._set_status("Row copied.", GR)

    def _copy_result(self):
        if not self._last_result:
            self._set_status(
                "No result to copy.", OR)
            return
        r    = self._last_result
        lines = [
            f"IP        : {r.get('ip','')}",
            f"Hostname  : {r.get('hostname','')}",
            f"Country   : {r.get('country','')} [{r.get('country_code','')}]",
            f"Region    : {r.get('region','')}",
            f"City      : {r.get('city','')}",
            f"Postal    : {r.get('postal','')}",
            f"ISP       : {r.get('isp','')}",
            f"Org       : {r.get('org','')}",
            f"ASN       : {r.get('asn','')}",
            f"Timezone  : {r.get('timezone','')}",
            f"Coords    : {r.get('lat','')}, {r.get('lon','')}",
            f"Proxy     : {r.get('proxy',False)}",
            f"Hosting   : {r.get('hosting',False)}",
            f"IP Class  : {', '.join((r.get('ipclass') or {}).get('labels') or [])}",
            f"Risk      : {(r.get('risk') or {}).get('level','—')} "
            f"({(r.get('risk') or {}).get('score',0)}/100)",
            f"EU        : {r.get('is_eu',False)}",
            f"API       : {r.get('api','')}",
            f"Time      : {r.get('ts','')}",
        ]
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))
        self._set_status("Result copied.", GR)

    # ══════════════════════════════════════════════════════════════════════
    #  HISTORY CONTROLS
    # ══════════════════════════════════════════════════════════════════════

    def _clear_history(self):
        if not messagebox.askyesno(
                APP_NAME,
                "Clear all lookup history?"):
            return
        self._history = []
        self._last_result = None
        for item in self._tree.get_children():
            self._tree.delete(item)
        self._clear_fields()
        self._update_stats()
        self._set_status("History cleared.", DM)
        self._log("History cleared.", "dim")
        save_history(self._history)

    # ══════════════════════════════════════════════════════════════════════
    #  EXPORT
    # ══════════════════════════════════════════════════════════════════════

    def _check_history_nonempty(self) -> bool:
        if not self._history:
            messagebox.showinfo(APP_NAME,
                "No lookups to export.")
            return False
        return True

    def _export_txt(self):
        if not self._check_history_nonempty():
            return
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            title="Export TXT",
            defaultextension=".txt",
            filetypes=[("Text", "*.txt")],
            initialfile=f"opassport_{ts}.txt")
        if not path:
            return
        sep  = "═" * 66
        lines = [
            f"{APP_NAME} {VERSION}  ·  {DEV}  ·  {SITE}",
            sep,
            f"Exported : {datetime.now():%Y-%m-%d %H:%M:%S}",
            f"Total    : {len(self._history)}",
            sep, "",
        ]
        for r in self._history:
            lines += [
                f"  Input     : {r.get('input','')}",
                f"  IP        : {r.get('ip','')}",
                f"  Hostname  : {r.get('hostname','')}",
                f"  Country   : {r.get('country','')} "
                f"[{r.get('country_code','')}]",
                f"  Region    : {r.get('region','')}",
                f"  City      : {r.get('city','')}",
                f"  Postal    : {r.get('postal','')}",
                f"  ISP       : {r.get('isp','')}",
                f"  Org       : {r.get('org','')}",
                f"  ASN       : {r.get('asn','')}",
                f"  Coords    : {r.get('lat','')}, "
                f"{r.get('lon','')}",
                f"  Timezone  : {r.get('timezone','')}",
                f"  Proxy     : {r.get('proxy',False)}",
                f"  Hosting   : {r.get('hosting',False)}",
                f"  EU        : {r.get('is_eu',False)}",
                f"  API       : {r.get('api','')}",
                f"  Time      : {r.get('ts','')}",
                "  " + "─" * 60,
            ]
        lines += ["", sep,
                  f"{APP_NAME}  ·  {DEV}  ·  {SITE}"]
        try:
            Path(path).write_text(
                "\n".join(lines), encoding="utf-8")
            self._set_status(
                f"TXT exported → {path}", GR)
            self._log(f"TXT export: {path}", "ok")
        except Exception as e:
            messagebox.showerror(APP_NAME,
                f"Export failed:\n{e}")

    def _export_json(self):
        if not self._check_history_nonempty():
            return
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            title="Export JSON",
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile=f"opassport_{ts}.json")
        if not path:
            return
        data = {
            "tool":      APP_NAME,
            "version":   VERSION,
            "developer": DEV,
            "site":      SITE,
            "generated": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"),
            "total":     len(self._history),
            "results":   self._history,
        }
        try:
            Path(path).write_text(
                json.dumps(data, indent=2,
                           default=str),
                encoding="utf-8")
            self._set_status(
                f"JSON exported → {path}", GR)
            self._log(f"JSON export: {path}", "ok")
        except Exception as e:
            messagebox.showerror(APP_NAME,
                f"Export failed:\n{e}")

    def _export_csv(self):
        if not self._check_history_nonempty():
            return
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            title="Export CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
            initialfile=f"opassport_{ts}.csv")
        if not path:
            return
        fields = [
            "ts", "input", "ip", "hostname",
            "country", "country_code", "region",
            "city", "postal", "isp", "org", "asn",
            "lat", "lon", "timezone", "proxy",
            "hosting", "is_eu", "api",
        ]
        try:
            with open(path, "w", newline="",
                      encoding="utf-8") as f:
                w = csv.DictWriter(
                    f, fieldnames=fields,
                    extrasaction="ignore")
                w.writeheader()
                w.writerows(self._history)
            self._set_status(
                f"CSV exported → {path}", GR)
            self._log(f"CSV export: {path}", "ok")
        except Exception as e:
            messagebox.showerror(APP_NAME,
                f"Export failed:\n{e}")

    # ══════════════════════════════════════════════════════════════════════
    #  OPEN MAP
    # ══════════════════════════════════════════════════════════════════════

    def _open_map(self):
        coords = self._fields.get("coords")
        if not coords:
            return
        val = coords.get().strip()
        if val == "—" or not val:
            messagebox.showinfo(APP_NAME,
                "No coordinates.\nRun a lookup first.")
            return
        try:
            lat, lon = val.split(",")
            float(lat.strip())
            float(lon.strip())
            url = (f"https://www.google.com/maps?"
                   f"q={lat.strip()},{lon.strip()}&z=14")
            webbrowser.open(url)
        except Exception:
            messagebox.showerror(APP_NAME,
                f"Invalid coordinates: {val}")

    # ══════════════════════════════════════════════════════════════════════
    #  HELP / ABOUT
    # ══════════════════════════════════════════════════════════════════════

    def _show_help(self):
        win = tk.Toplevel(self)
        win.title(f"{APP_NAME}  —  How to Use")
        win.configure(bg=BG_SIDE)
        win.resizable(True, True)
        W, H = 620, 600
        sx   = win.winfo_screenwidth()
        sy   = win.winfo_screenheight()
        win.geometry(
            f"{W}x{H}+{(sx-W)//2}+{(sy-H)//2}")

        tk.Frame(win, bg=CY, height=3).pack(fill="x")
        txt = scrolledtext.ScrolledText(
            win, bg=BG_SIDE, fg=WH,
            font=FN_S, padx=20, pady=14,
            relief="flat", borderwidth=0,
            wrap="word", state="normal")
        txt.pack(fill="both", expand=True)
        txt.tag_configure("h",
            foreground=YL, font=FN_B)
        txt.tag_configure("d",
            foreground=WH, font=FN_S)
        txt.tag_configure("c",
            foreground=CY, font=FN_S)

        def h(t): txt.insert("end",
                              f"\n  {t}\n", "h")
        def d(t): txt.insert("end",
                              f"  {t}\n", "d")
        def c(t): txt.insert("end",
                              f"  {t}\n", "c")

        h("OVERVIEW")
        d("OPassport v1.0 — Professional IP/Domain Intelligence")
        d("Geolocate, scan, and investigate any public IP or domain.")

        h("SINGLE LOOKUP")
        d("1. Enter IP or domain in the input field")
        d("2. Press Enter or click LOOKUP")
        d("3. Results appear in the card and history")
        c("   Shortcut: Ctrl+V → paste + auto-lookup")

        h("BATCH LOOKUP")
        d("1. Enter one IP/domain per line, or load a file")
        d("2. Click RUN BATCH — progress bar tracks status")
        d("3. Click ABORT at any time to stop")

        h("PORT SCANNER")
        d("Scans 17 common TCP ports on the target IP.")
        d("Enable 'Auto port-scan' to run after every lookup.")

        h("WHOIS")
        d("Queries raw WHOIS data via TCP port 43.")
        d("Results cached per session for speed.")

        h("HISTORY")
        d("Click any row to reload the result card.")
        d("Double-click a row to open coordinates in Google Maps.")
        d("Use the filter box to search history in real time.")
        d("History is persisted to ~/.opassport_history.json")

        h("OFFLINE IP CLASS & RISK (v1.0)")
        d("Every successful lookup is enriched locally with RFC1918 /")
        d("CGNAT / special-use labels and a heuristic risk score based")
        d("on proxy/hosting flags and IP class — no extra API calls.")
        d("CLI: OPassport --classify 127.0.0.1   or   --help")

        h("EXPORT")
        d("TXT  — human-readable report")
        d("JSON — structured data for automation")
        d("CSV  — spreadsheet-compatible")

        h("API FALLBACK CHAIN")
        for i, (n, _, _) in enumerate(GEO_APIS):
            c(f"   {i+1}. {n}")

        h("KEYBOARD SHORTCUTS")
        d("Enter       — trigger single lookup")
        d("Ctrl+V      — paste clipboard + lookup")

        txt.config(state="disabled")
        bot = tk.Frame(win, bg=BG_SIDE)
        bot.pack(fill="x", pady=8)
        tk.Button(bot, text="  CLOSE  ",
                  bg=CY, fg=BG_ROOT,
                  font=FN_B, relief="flat",
                  cursor="hand2",
                  command=win.destroy
                  ).pack()
        win.lift()
        win.focus_force()

    def _show_about(self):
        win = tk.Toplevel(self)
        win.title(f"About {APP_NAME}")
        win.configure(bg=BG_HDR)
        win.resizable(False, False)
        W, H = 420, 280
        sx   = win.winfo_screenwidth()
        sy   = win.winfo_screenheight()
        win.geometry(
            f"{W}x{H}+{(sx-W)//2}+{(sy-H)//2}")

        tk.Frame(win, bg=CY, height=3).pack(fill="x")
        fr = tk.Frame(win, bg=BG_HDR)
        fr.pack(expand=True)

        tk.Label(fr, text="⬡",
                 font=("Consolas", 36, "bold"),
                 fg=CY, bg=BG_HDR).pack(pady=(20, 0))
        tk.Label(fr, text=APP_NAME,
                 font=FN_TL, fg=CY,
                 bg=BG_HDR).pack()
        tk.Label(fr,
                 text="IP Geolocation Intelligence",
                 font=FN_S, fg=DM,
                 bg=BG_HDR).pack()
        tk.Label(fr, text=VERSION,
                 font=FN_B, fg=YL,
                 bg=BG_HDR).pack(pady=4)

        for line, col in [
            (DEV,                       WH),
            (SITE,                      BL),
            (f"© {YEAR} — AUTHORISED USE ONLY", DM),
        ]:
            tk.Label(fr, text=line,
                     font=FN_S, fg=col,
                     bg=BG_HDR).pack()

        tk.Frame(win, bg=BORDER,
                 height=1).pack(fill="x", pady=8)
        tk.Button(win, text="  CLOSE  ",
                  bg=CY, fg=BG_ROOT,
                  font=FN_B, relief="flat",
                  cursor="hand2",
                  command=win.destroy
                  ).pack(pady=8)
        win.lift()
        win.focus_force()

    # ══════════════════════════════════════════════════════════════════════
    #  EXIT
    # ══════════════════════════════════════════════════════════════════════

    def _on_exit(self):
        save_history(self._history)
        self.destroy()
