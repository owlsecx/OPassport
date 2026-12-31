

from .deps import Path

# ═══════════════════════════════════════════════════════════════════════════
#  IDENTITY
# ═══════════════════════════════════════════════════════════════════════════

APP_NAME  = "OPassport"
VERSION   = "2.0.0"
DEV       = "khaled.s.haddad"
SITE      = "owlsec.org"
YEAR      = "2026"
HISTORY_FILE = Path.home() / ".opassport_history.json"
SESSION_LIMIT = 500   # max history entries kept on disk

# ═══════════════════════════════════════════════════════════════════════════
#  PALETTE — OWL dark theme
# ═══════════════════════════════════════════════════════════════════════════

BG_ROOT   = "#0d1117"
BG_SIDE   = "#161b22"
BG_PANEL  = "#0d1117"
BG_LOG    = "#090d13"
BG_HDR    = "#060b13"
BG_INPUT  = "#141e2e"
BG_CARD   = "#111820"
BG_HOVER  = "#1c2433"
BORDER    = "#30363d"
BORDER_B  = "#1e3a5f"
BORDER_A  = "#39c5cf44"

CY  = "#39c5cf"   # cyan   — primary accent
MG  = "#c678dd"   # magenta
GR  = "#3fb950"   # green  — success
RD  = "#f85149"   # red    — error
YL  = "#e3b341"   # yellow — warning / headers
OR  = "#d29922"   # orange
DM  = "#8b949e"   # dim    — muted
WH  = "#e6edf3"   # white  — text
BL  = "#58a6ff"   # blue   — links
PR  = "#7ee787"   # positive/safe
TH  = "#ff7b72"   # threat

FONT   = "Consolas"
FN_S   = ("Consolas",  9)
FN_B   = ("Consolas", 10, "bold")
FN_SM  = ("Consolas",  8)
FN_XL  = ("Consolas", 20, "bold")
FN_N   = ("Consolas", 10)
FN_LG  = ("Consolas", 12, "bold")
FN_TL  = ("Consolas", 22, "bold")
