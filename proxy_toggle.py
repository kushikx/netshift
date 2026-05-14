# -*- coding: utf-8 -*-
"""
NetShift — Proxy Manager (Improved)
Requires: pip install pystray pillow keyboard
"""

import tkinter as tk
from tkinter import ttk, messagebox, colorchooser, filedialog
import winreg, json, os, base64, ctypes, sys, time
import subprocess, threading, re, urllib.request, urllib.error, socket

# ── Try optional deps ────────────────────────────────────────────────────────
try:
    import pystray
    from PIL import Image, ImageDraw
    HAS_TRAY = True
except ImportError:
    HAS_TRAY = False

try:
    import keyboard as kb
    HAS_KB = True
except ImportError:
    HAS_KB = False

try:
    import socks
    HAS_SOCKS = True
except ImportError:
    HAS_SOCKS = False

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

# ── Paths ────────────────────────────────────────────────────────────────────
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR   = os.path.join(BASE_DIR, "data")
CONFIG_FILE = os.path.join(DATA_DIR, "config.json")
PAC_FILE    = os.path.join(DATA_DIR, "proxy.pac")
os.makedirs(DATA_DIR, exist_ok=True)

REGISTRY_PROXY  = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
REGISTRY_RUN    = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_NAME        = "NetShift"

# ── UAC ──────────────────────────────────────────────────────────────────────
def is_admin():
    try: return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except: return False

def elevate():
    ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, " ".join(f'"{a}"' for a in sys.argv), None, 1)
    sys.exit()

# ── Registry proxy ───────────────────────────────────────────────────────────
def get_proxy_state():
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_PROXY)
        enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
        try: server, _ = winreg.QueryValueEx(key, "ProxyServer")
        except: server = ""
        winreg.CloseKey(key)
        return bool(enabled), server
    except: return False, ""

def set_proxy(enable, server="", proxy_type="HTTP", bypass_sites=None):
    if bypass_sites is None:
        bypass_sites = []
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_PROXY, 0, winreg.KEY_SET_VALUE)
        if enable and server:
            bypass = ";".join(bypass_sites) + ";<local>"
            if proxy_type == "HTTPS":
                proxy_val = f"https={server}"
            elif proxy_type == "SOCKS5":
                proxy_val = f"socks={server}"
            else:
                proxy_val = server
            winreg.SetValueEx(key, "ProxyEnable",   0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer",   0, winreg.REG_SZ,    proxy_val)
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ,    bypass)
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ,    "")
        else:
            winreg.SetValueEx(key, "ProxyEnable",   0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(key, "ProxyServer",   0, winreg.REG_SZ,    "")
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ,    "<local>")
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ,    "")
        winreg.CloseKey(key)
    except Exception as e:
        messagebox.showerror("Ошибка реестра", f"Не удалось изменить прокси:\n{e}")
        return
    try:
        wi = ctypes.windll.wininet
        wi.InternetSetOptionW(0, 39, 0, 0)
        wi.InternetSetOptionW(0, 37, 0, 0)
    except: pass

# ── Autostart ────────────────────────────────────────────────────────────────
def get_autostart():
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_RUN)
        val, _ = winreg.QueryValueEx(key, APP_NAME)
        winreg.CloseKey(key)
        return True
    except: return False

def set_autostart(enable):
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_RUN, 0, winreg.KEY_SET_VALUE)
    if enable:
        if getattr(sys, 'frozen', False):
            target = sys.executable
        else:
            target = os.path.join(BASE_DIR, "Запустить.bat")
        winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, f'"{target}"')
    else:
        try: winreg.DeleteValue(key, APP_NAME)
        except: pass
    winreg.CloseKey(key)

# ── Credential Manager (fixed) ────────────────────────────────────────────────
CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL = 2

class CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_ulong),
        ("Type", ctypes.c_ulong),
        ("TargetName", ctypes.c_wchar_p),
        ("Comment", ctypes.c_wchar_p),
        ("LastWritten", ctypes.c_ulonglong),
        ("CredentialBlobSize", ctypes.c_ulong),
        ("CredentialBlob", ctypes.c_void_p),
        ("Persist", ctypes.c_ulong),
        ("AttributeCount", ctypes.c_ulong),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]

def save_credential(target, username, password):
    try:
        blob = (password + "\0").encode("utf-16-le")
        blob_size = len(blob)
        blob_buf = ctypes.create_string_buffer(blob)
        cred = CREDENTIAL(
            Flags=0, Type=CRED_TYPE_GENERIC,
            TargetName=target,
            Comment=f"NetShift proxy",
            LastWritten=0,
            CredentialBlobSize=blob_size,
            CredentialBlob=ctypes.cast(blob_buf, ctypes.c_void_p),
            Persist=CRED_PERSIST_LOCAL,
            AttributeCount=0, Attributes=None,
            TargetAlias=None,
            UserName=username,
        )
        return bool(ctypes.windll.advapi32.CredWriteW(ctypes.byref(cred), 0))
    except Exception as e:
        print(f"Credential Manager error: {e}")
        return False

# ── Config ───────────────────────────────────────────────────────────────────
def _b64enc(s): return base64.b64encode(s.encode()).decode()
def _b64dec(s):
    try: return base64.b64decode(s.encode()).decode()
    except: return s

PROXY_TYPES = ["HTTP", "HTTPS", "SOCKS5"]
PROXY_HOTKEYS = ["ctrl+shift+1", "ctrl+shift+2", "ctrl+shift+3",
                 "ctrl+shift+4", "ctrl+shift+5", "ctrl+shift+6",
                 "ctrl+shift+7", "ctrl+shift+8", "ctrl+shift+9"]

DEFAULT_CONFIG = {
    "active_profile": 0,
    "profiles": [
        {"name": "Основной", "host": "", "port": "", "proxy_type": "HTTP",
         "auth": False, "username": "", "password": "", "dns_via_proxy": False}
    ],
    "hotkey": "ctrl+shift+p",
    "cycle_profile_hk": "ctrl+shift+n",
    "bypass_sites": [],
    "traffic": {"baseline_rx": 0, "baseline_tx": 0, "session_rx": 0, "session_tx": 0},
    "theme": "dark",
    "overlay": {
        "opacity": 0.82, "x": -1, "y": -1,
        "show_ping": True, "show_status": True, "show_server": False,
        "show_traffic": True, "show_profile": True,
        "bg_color": "#0a0c12", "text_color": "#e2e8f0"
    }
}

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, encoding="utf-8") as f:
                d = json.load(f)
        except Exception:
            d = {}
            print(f"Config corrupted, using defaults")
        for p in d.get("profiles", []):
            if p.get("_enc"):
                p["password"] = _b64dec(p.get("password", ""))
            p.setdefault("proxy_type", "HTTP")
            p.setdefault("auth", False)
            p.setdefault("username", "")
            p.setdefault("password", "")
        d.setdefault("bypass_sites", [])
        d.setdefault("traffic", {"baseline_rx": 0, "baseline_tx": 0,
                                 "session_rx": 0, "session_tx": 0})
        d.setdefault("overlay", {}).setdefault("show_traffic", True)
        d.setdefault("overlay", {}).setdefault("show_profile", True)
        return d
    return DEFAULT_CONFIG.copy()

def save_config(cfg):
    try:
        to_save = json.loads(json.dumps(cfg))
        for p in to_save.get("profiles", []):
            p["password"] = _b64enc(p.get("password", ""))
            p["_enc"] = True
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(to_save, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"Save config error: {e}")

# ── Ping ─────────────────────────────────────────────────────────────────────
def measure_ping():
    for target in ["8.8.8.8", "1.1.1.1", "77.88.8.8"]:
        try:
            out = subprocess.check_output(
                ["ping", "-n", "1", "-w", "2000", target],
                creationflags=subprocess.CREATE_NO_WINDOW,
                stderr=subprocess.DEVNULL, timeout=5
            ).decode("cp866", errors="ignore")
            matches = re.findall(r"(?:time|время)[<=<](\d+)", out, re.IGNORECASE)
            if not matches:
                matches = re.findall(r"[<=](\d+)\s*(?:ms|мс)", out, re.IGNORECASE)
            for m in matches:
                v = int(m)
                if 0 <= v < 9999:
                    return v
        except: pass
    return None

# ── Connection test ───────────────────────────────────────────────────────────
def test_connection(host, port, username, password, proxy_type="HTTP"):
    # First check if proxy server is reachable at all
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(4)
        s.connect((host, int(port)))
        s.close()
    except Exception as e:
        return False, f"Сервер {host}:{port} недоступен ({str(e)[:40]})", 0

    if proxy_type == "SOCKS5":
        if not HAS_SOCKS:
            return False, "Установите pysocks: pip install pysocks", 0
        original = socket.socket
        try:
            socks.set_default_proxy(socks.SOCKS5, host, int(port),
                                    username=username or None,
                                    password=password or None)
            socket.socket = socks.socksocket
            t0 = time.time()
            resp = urllib.request.urlopen("http://api.ipify.org", timeout=8)
            ms = int((time.time() - t0) * 1000)
            data = resp.read().decode().strip()
            socket.socket = original
            return True, data, ms
        except Exception as e:
            socket.socket = original
            return False, f"SOCKS5: {str(e)[:50]}", 0

    import ssl
    ctx = ssl._create_unverified_context()
    https_h = urllib.request.HTTPSHandler(context=ctx)
    p_scheme = "https" if proxy_type == "HTTPS" else "http"
    proxy_url = f"{p_scheme}://{host}:{port}"
    if username:
        proxy_url = f"{p_scheme}://{username}:{password}@{host}:{port}"
    proxy_h = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(proxy_h, https_h)

    for test_url in [
        "http://api.ipify.org",
        "http://checkip.amazonaws.com",
        "https://api.ipify.org",
    ]:
        try:
            t0 = time.time()
            resp = opener.open(test_url, timeout=6)
            ms = int((time.time() - t0) * 1000)
            data = resp.read().decode().strip()
            ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", data)
            if ip:
                return True, ip.group(1), ms
        except Exception as e:
            last_err = f"{type(e).__name__}"
    return False, last_err or "неизвестная ошибка", 0

# ── Tray icon ─────────────────────────────────────────────────────────────────
def make_tray_icon(color):
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse([4, 4, 60, 60], fill=color)
    d.ellipse([18, 18, 46, 46], fill=(15, 17, 23))
    return img

# ── Themes ────────────────────────────────────────────────────────────────────
THEMES = {
    "dark": {
        "bg": "#0d1117", "card": "#161b22", "border": "#30363d",
        "green": "#2ea043", "green_lt": "#3fb950",
        "red": "#da3633", "red_lt": "#f85149",
        "accent": "#58a6ff", "purple": "#7c3aed",
        "text": "#e6edf3", "muted": "#8b949e",
        "entry": "#0d1117", "yellow": "#d29922", "edit_hl": "#1a2332",
    },
    "light": {
        "bg": "#f0f2f5", "card": "#ffffff", "border": "#c0c4cc",
        "green": "#1a7f37", "green_lt": "#2da44e",
        "red": "#cf222e", "red_lt": "#e0483e",
        "accent": "#0550ae", "purple": "#6f42c1",
        "text": "#0a0a0a", "muted": "#555770",
        "entry": "#ffffff", "yellow": "#9a6700", "edit_hl": "#ddf4ff",
    },
}

def detect_system_theme():
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
        winreg.CloseKey(key)
        return "light" if val == 1 else "dark"
    except:
        return "dark"

# ════════════════════════════════════════════════════════════════════════════
#  MAIN APP
# ════════════════════════════════════════════════════════════════════════════
class App(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("NetShift")
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Unmap>", self._on_minimize)
        self.bind("<Map>",   self._on_restore)

        w, h = 390, 620
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")

        self.cfg = load_config()
        self._load_theme()
        self.configure(bg=self.BG)

        self._overlay     = None
        self._tray        = None
        self._ping_val    = tk.StringVar(value="…")
        self._ping_color  = self.MUTED
        self._ping_running = True
        self._hotkey_registered = False
        self._traffic_active = False
        self._minimizing = False
        self._pulse_id    = None

        self._graph_win = None
        self._editing_profile_idx = None
        self._pass_visible = False
        self._build_ui()
        self._refresh_status()
        self._start_ping_loop()
        self._register_hotkey()
        if HAS_TRAY:
            threading.Thread(target=self._start_tray, daemon=True).start()
        self._fade_in_window()
        self.after(1000, self._auto_test_proxy)

    # ── Theme ─────────────────────────────────────────────────────────────────
    def _load_theme(self):
        name = self.cfg.get("theme", "dark")
        if name == "system":
            name = detect_system_theme()
        t = THEMES.get(name, THEMES["dark"])
        for k, v in t.items():
            setattr(self, k.upper(), v)
        self._theme_name = self.cfg.get("theme", "dark")

    def _on_theme_change(self):
        name = self._theme_var.get()
        self.cfg["theme"] = name
        save_config(self.cfg)
        self._load_theme()
        self.configure(bg=self.BG)
        self._update_header()
        self._tab_bar.config(bg=self.CARD)
        # Rebuild tab content
        for frame in self._tab_frames:
            for w in list(frame.winfo_children()):
                w.destroy()
        self._main_canvas = None
        self._settings_canvas = None
        self._build_main_tab()
        self._build_profiles_tab()
        self._build_settings_tab()
        self._setup_global_scroll()
        self._switch_tab(self._current_tab)
        style = ttk.Style()
        style.configure("TCombobox", fieldbackground=self.ENTRY, background=self.CARD,
                        foreground=self.TEXT, arrowcolor=self.TEXT)
        # Update status bar
        self._status_bar.config(bg=self.CARD)
        self._status_msg.config(bg=self.CARD, fg=self.MUTED)
        self._status_bar_hl.config(bg=self.BORDER)
        # Restore toggle/pulse
        self._refresh_status()
        self._flash_status(f"Тема: {name}", self.ACCENT, 3000)

    # ── Pulse animation ───────────────────────────────────────────────────────
    def _start_pulse(self):
        self._stop_pulse()
        self._pulse_dir = 1
        self._pulse_val = 0
        self._pulse_step()

    def _stop_pulse(self):
        if self._pulse_id:
            self.after_cancel(self._pulse_id)
            self._pulse_id = None
        try:
            self._dot.config(fg=self.GREEN_LT)
        except: pass

    def _pulse_step(self):
        try:
            self._pulse_val += self._pulse_dir * 0.12
            if self._pulse_val >= 1.0:
                self._pulse_val = 1.0
                self._pulse_dir = -1
            elif self._pulse_val <= 0.0:
                self._pulse_val = 0.0
                self._pulse_dir = 1
            r1, g1, b1 = 46, 160, 67
            r2, g2, b2 = 63, 185, 80
            v = self._pulse_val
            r = int(r1 + (r2 - r1) * v)
            g = int(g1 + (g2 - g1) * v)
            b = int(b1 + (b2 - b1) * v)
            self._dot.config(fg=f"#{r:02x}{g:02x}{b:02x}")
            self._pulse_id = self.after(60, self._pulse_step)
        except: pass

    # ── Header ─────────────────────────────────────────────────────────────────
    def _build_header(self):
        hdr = tk.Frame(self, bg=self.CARD, height=36)
        hdr.pack(fill="x", side="top")
        hdr.pack_propagate(False)
        inner = tk.Frame(hdr, bg=self.CARD)
        inner.pack(fill="both", expand=True, padx=14)
        self._hdr_icon = tk.Label(inner, text="⬡  NetShift", font=("Segoe UI", 12, "bold"),
                                  fg=self.ACCENT, bg=self.CARD)
        self._hdr_icon.pack(side="left")
        self._hdr_sub = tk.Label(inner, text="Proxy Manager", font=("Segoe UI", 8),
                                fg=self.MUTED, bg=self.CARD)
        self._hdr_sub.pack(side="left", padx=(10, 0), pady=(2, 0))
        self._hdr_frame = hdr
        self._hdr_inner = inner
        tk.Frame(self, bg=self.BORDER, height=1).pack(fill="x")

    def _update_header(self):
        try:
            self._hdr_frame.config(bg=self.CARD)
            self._hdr_inner.config(bg=self.CARD)
            self._hdr_icon.config(bg=self.CARD, fg=self.ACCENT)
            self._hdr_sub.config(bg=self.CARD, fg=self.MUTED)
        except: pass

    # ── Custom tab bar ─────────────────────────────────────────────────────────
    def _build_tabs(self):
        self._tab_bar = tk.Frame(self, bg=self.CARD, height=30)
        self._tab_bar.pack(fill="x", pady=(6, 0))
        self._tab_bar.pack_propagate(False)
        self._tab_frames = []
        self._tab_btns = []
        for i, name in enumerate(["Главная", "Профили", "Настройки"]):
            frame = tk.Frame(self, bg=self.BG)
            self._tab_frames.append(frame)
            btn = tk.Button(self._tab_bar, text=name,
                           font=("Segoe UI", 9),
                           bg=self.CARD, fg=self.MUTED,
                           bd=0, padx=10, pady=5,
                           activebackground=self.BG, activeforeground=self.TEXT,
                           cursor="hand2",
                           command=lambda i=i: self._switch_tab(i))
            btn.pack(side="left", fill="x", expand=True)
            self._tab_btns.append(btn)
        self._current_tab = 0
        self._tab_btns[0].config(bg=self.BG, fg=self.TEXT)
        self._tab_frames[0].pack(fill="both", expand=True)

    def _switch_tab(self, idx):
        for i, btn in enumerate(self._tab_btns):
            btn.config(bg=self.BG if i == idx else self.CARD,
                      fg=self.TEXT if i == idx else self.MUTED)
        for i, frame in enumerate(self._tab_frames):
            if i == idx:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()
        self._current_tab = idx

    # ── Helpers ──────────────────────────────────────────────────────────────
    def _lbl(self, parent, text, font_size=9, bold=False, fg=None, **kw):
        f = ("Segoe UI", font_size, "bold" if bold else "normal")
        return tk.Label(parent, text=text, font=f, fg=fg or self.TEXT,
                        bg=kw.pop("bg", self.CARD), **kw)

    def _entry(self, parent, var, show=None, width=None):
        kw = dict(textvariable=var, font=("Segoe UI", 10),
                  bg=self.ENTRY, fg=self.TEXT, insertbackground=self.TEXT,
                  relief="flat", bd=0, highlightthickness=1,
                  highlightbackground=self.BORDER, highlightcolor=self.ACCENT)
        if show: kw["show"] = show
        if width: kw["width"] = width
        e = tk.Entry(parent, **kw)
        e.configure(highlightbackground=self.BORDER)
        self._bind_entry_copy_paste(e)
        return e

    def _bind_entry_copy_paste(self, widget):
        widget.bind("<Control-c>", lambda e: self._do_copy(widget) or "break")
        widget.bind("<Control-C>", lambda e: self._do_copy(widget) or "break")
        widget.bind("<Control-v>", lambda e: self._do_paste(widget) or "break")
        widget.bind("<Control-V>", lambda e: self._do_paste(widget) or "break")
        widget.bind("<Control-a>", lambda e: self._do_select_all(widget) or "break")
        widget.bind("<Control-A>", lambda e: self._do_select_all(widget) or "break")
        widget.bind("<Control-x>", lambda e: self._do_cut(widget) or "break")
        widget.bind("<Control-X>", lambda e: self._do_cut(widget) or "break")

    def _do_copy(self, widget):
        try:
            sel = widget.selection_get()
            self.clipboard_clear()
            self.clipboard_append(sel)
        except: pass

    def _do_paste(self, widget):
        try:
            txt = self.clipboard_get()
            widget.insert(tk.INSERT, txt)
        except: pass

    def _do_select_all(self, widget):
        widget.select_range(0, tk.END)
        widget.icursor(tk.END)

    def _do_cut(self, widget):
        try:
            sel = widget.selection_get()
            self.clipboard_clear()
            self.clipboard_append(sel)
            widget.delete(tk.SEL_FIRST, tk.SEL_LAST)
        except: pass

    def _btn(self, parent, text, cmd, bg=None, fg=None, font_size=9, padx=14, pady=6):
        bg = bg or self.ACCENT
        fg = fg or "#0d1117"
        b = tk.Button(parent, text=text, command=cmd,
                      font=("Segoe UI", font_size, "bold"),
                      bg=bg, fg=fg, activebackground=bg,
                      activeforeground=fg, relief="flat", bd=0,
                      padx=padx, pady=pady, cursor="hand2")
        self._add_hover_effect(b, bg)
        return b

    def _add_hover_effect(self, btn, base_color):
        def on_enter(e):
            if base_color == self.ACCENT:
                btn.config(bg="#70b8ff")
            elif base_color == self.GREEN:
                btn.config(bg="#3fb950")
            elif base_color == self.RED:
                btn.config(bg="#f85149")
            elif base_color == self.PURPLE:
                btn.config(bg="#8b5cf6")
            elif base_color == self.CARD:
                btn.config(bg="#1c2333")
            elif base_color == self.BORDER:
                btn.config(bg="#3d4455")
            else:
                btn.config(bg=base_color)
        def on_leave(e):
            btn.config(bg=base_color)
        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)

    def _copy_btn(self, parent, var):
        b = tk.Button(parent, text="⎘", font=("Segoe UI", 9),
                      bg=self.BORDER, fg=self.MUTED,
                      activebackground=self.ACCENT, activeforeground="#fff",
                      relief="flat", bd=0, padx=8, pady=4, cursor="hand2")
        def _do():
            self.clipboard_clear(); self.clipboard_append(var.get())
            b.config(text="✓", fg=self.GREEN_LT)
            self.after(1500, lambda: b.config(text="⎘", fg=self.MUTED))
        b.config(command=_do)
        return b

    def _card(self, parent=None, pady_top=8):
        parent = parent or self
        f = tk.Frame(parent, bg=self.CARD, highlightthickness=1,
                     highlightbackground=self.BORDER)
        f.pack(fill="x", padx=20, pady=(pady_top, 0))
        inner = tk.Frame(f, bg=self.CARD)
        inner.pack(fill="x", padx=16, pady=10)
        return inner

    # ── Build UI ─────────────────────────────────────────────────────────────
    def _build_ui(self):
        # ── Header
        self._build_header()
        # ── Tab bar
        self._build_tabs()
        # ── Combobox style
        style = ttk.Style()
        style.theme_use("default")
        style.configure("TCombobox", fieldbackground=self.ENTRY, background=self.CARD,
                        foreground=self.TEXT, arrowcolor=self.TEXT, selectbackground=self.ACCENT)
        style.map("TCombobox",
                  fieldbackground=[("readonly", self.ENTRY)],
                  foreground=[("readonly", self.TEXT)])
        self._build_main_tab()
        self._build_profiles_tab()
        self._build_settings_tab()
        self._setup_global_scroll()

        # ── Status bar ──
        self._status_bar = tk.Frame(self, bg=self.CARD, height=24)
        self._status_bar.pack(fill="x", side="bottom")
        self._status_msg = tk.Label(self._status_bar, text="", font=("Segoe UI", 8),
                                     fg=self.MUTED, bg=self.CARD)
        self._status_msg.pack(side="left", padx=10)
        self._status_bar_hl = tk.Frame(self._status_bar, bg=self.BORDER, height=1)
        self._status_bar_hl.pack(fill="x", side="top")

    def _draw_round_btn(self, on):
        try:
            self._pwr_canvas.delete("all")
            bg = self.GREEN if on else self.RED
            txt = "ВКЛ" if on else "ВЫКЛ"
            x, y, r = 60, 60, 52
            self._pwr_canvas.create_oval(x-r, y-r, x+r, y+r, fill=bg, outline="", width=0)
            self._pwr_canvas.create_text(x, y, text=txt, fill="#ffffff",
                                          font=("Segoe UI", 18, "bold"))
        except: pass

    def _show_spinner(self):
        self._spinner_canvas.pack(pady=(0, 4))
        self._spinner_angle = 0
        self._spinner_running = True
        self._spin_step()

    def _hide_spinner(self):
        self._spinner_running = False
        self._spinner_canvas.pack_forget()

    def _spin_step(self):
        if not self._spinner_running: return
        try:
            self._spinner_canvas.delete("all")
            self._spinner_angle = (self._spinner_angle + 30) % 360
            x, y, r = 10, 10, 7
            self._spinner_canvas.create_arc(x-r, y-r, x+r, y+r,
                                             start=self._spinner_angle, extent=240,
                                             outline=self.ACCENT, width=2.5, style="arc")
            self._spinner_canvas.after(60, self._spin_step)
        except: pass

    def _flash_status(self, msg, fg=None, duration=3000):
        self._status_msg.config(text=msg, fg=fg or self.MUTED)
        self.after(duration, lambda: self._status_msg.config(text=""))

    # ── MAIN TAB ─────────────────────────────────────────────────────────────
    def _build_main_tab(self):
        outer = self._tab_frames[0]
        self._main_canvas = tk.Canvas(outer, bg=self.BG, highlightthickness=0)
        sb = tk.Scrollbar(outer, orient="vertical", command=self._main_canvas.yview)
        self._main_canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._main_canvas.pack(side="left", fill="both", expand=True)
        t = tk.Frame(self._main_canvas, bg=self.BG)
        win_id = self._main_canvas.create_window((0,0), window=t, anchor="nw")
        def _on_frame(e): self._main_canvas.configure(scrollregion=self._main_canvas.bbox("all"))
        def _on_canvas(e): self._main_canvas.itemconfig(win_id, width=e.width)
        t.bind("<Configure>", _on_frame)
        self._main_canvas.bind("<Configure>", _on_canvas)

        # ── Status card ──
        s = self._card(t, pady_top=14)
        tk.Label(s, text="СТАТУС", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        row = tk.Frame(s, bg=self.CARD); row.pack(fill="x", pady=(8,0))
        self._dot = tk.Label(row, text="●", font=("Arial", 22),
                             bg=self.CARD, fg=self.RED_LT)
        self._dot.pack(side="left")
        self._status_lbl = tk.Label(row, text="ОТКЛЮЧЁН",
                                    font=("Segoe UI", 16, "bold"),
                                    fg=self.RED_LT, bg=self.CARD)
        self._status_lbl.pack(side="left", padx=(8, 0))
        self._server_lbl = tk.Label(s, text="", font=("Segoe UI", 9),
                                    fg=self.MUTED, bg=self.CARD)
        self._server_lbl.pack(anchor="w", pady=(4,0))

        # Ping
        pr = tk.Frame(s, bg=self.CARD); pr.pack(anchor="w", pady=(2,0))
        tk.Label(pr, text="Пинг:", font=("Courier New", 9),
                 fg=self.MUTED, bg=self.CARD).pack(side="left")
        self._ping_lbl = tk.Label(pr, textvariable=self._ping_val,
                                  font=("Segoe UI", 9, "bold"),
                                  fg=self.ACCENT, bg=self.CARD)
        self._ping_lbl.pack(side="left", padx=(8, 0))

        # ── Active profile ──
        ap = self._card(t, pady_top=10)
        tk.Label(ap, text="АКТИВНЫЙ ПРОФИЛЬ", font=("Courier New", 8),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        prow = tk.Frame(ap, bg=self.CARD); prow.pack(fill="x", pady=(8, 0))
        self._profile_var = tk.StringVar()
        self._profile_combo = ttk.Combobox(prow, textvariable=self._profile_var,
                                            state="readonly", font=("Segoe UI", 10))
        self._profile_combo.pack(side="left", fill="x", expand=True)
        self._btn(prow, "Применить", self._apply_profile,
                  bg=self.PURPLE, fg="#fff", pady=4).pack(side="left", padx=(8, 0))
        self._update_profile_combo()

        # ── Round toggle button ──
        pwr_frame = tk.Frame(t, bg=self.BG)
        pwr_frame.pack(pady=(18, 0))
        self._pwr_canvas = tk.Canvas(pwr_frame, width=120, height=120,
                                      bg=self.BG, highlightthickness=0, cursor="hand2")
        self._pwr_canvas.pack()
        self._pwr_canvas.bind("<Button-1>", lambda e: self._toggle_proxy())
        self._draw_round_btn(False)

        # ── Test connection ──
        test_row = tk.Frame(t, bg=self.BG); test_row.pack(fill="x", padx=20, pady=(10, 0))
        self._test_btn = self._btn(test_row, "⚡  Проверить соединение",
                                   self._test_connection,
                                   bg=self.CARD, fg=self.ACCENT,
                                   font_size=9, pady=9)
        self._test_btn.pack(fill="x")
        self._test_lbl = tk.Label(t, text="", font=("Segoe UI", 8),
                                  fg=self.MUTED, bg=self.BG, wraplength=340, justify="left")
        self._test_lbl.pack(pady=(4, 0))
        self._spinner_canvas = tk.Canvas(t, width=20, height=20,
                                          bg=self.BG, highlightthickness=0)
        self._spinner_canvas.pack(pady=(0, 4))
        self._spinner_canvas.pack_forget()

        # ── Traffic button ──
        tr_row = tk.Frame(t, bg=self.BG); tr_row.pack(fill="x", padx=20, pady=(10, 0))
        self._btn(tr_row, "📊  Статистика трафика", self._show_traffic,
                  bg=self.CARD, fg=self.GREEN_LT, font_size=9, pady=9).pack(fill="x")

        # ── Open-without-proxy shortcuts ──
        sc = self._card(t, pady_top=10)
        tk.Label(sc, text="ОТКРЫТЬ БЕЗ ПРОКСИ", font=("Courier New", 8),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        tk.Label(sc,
                 text="Сайт открывается в отдельном окне Яндекс Браузера без прокси.",
                 font=("Courier New", 8), fg=self.MUTED, bg=self.CARD,
                 justify="left").pack(anchor="w", pady=(4, 8))

        self._shortcuts = self.cfg.get("shortcuts", [])
        self._sc_frame = tk.Frame(sc, bg=self.CARD)
        self._sc_frame.pack(fill="x")
        self._rebuild_shortcuts()

        add_row = tk.Frame(sc, bg=self.CARD); add_row.pack(fill="x", pady=(10,0))
        self._sc_url_var  = tk.StringVar()
        self._sc_name_var = tk.StringVar()
        self._entry(add_row, self._sc_name_var, width=10).pack(side="left", ipady=4)
        tk.Label(add_row, text=" ", bg=self.CARD).pack(side="left")
        self._entry(add_row, self._sc_url_var).pack(side="left", fill="x",
                                                     expand=True, ipady=4)
        self._btn(add_row, "+", self._add_shortcut,
                  bg=self.GREEN, fg="#fff", pady=4).pack(side="left", padx=(6,0))

        tk.Label(sc, text="Название + URL  →  нажми + чтобы добавить",
                 font=("Courier New", 7), fg=self.MUTED,
                 bg=self.CARD).pack(anchor="w", pady=(4,0))

    # ── Shortcuts helpers ────────────────────────────────────────────────────
    def _rebuild_shortcuts(self):
        for w in self._sc_frame.winfo_children(): w.destroy()
        for i, sc in enumerate(self._shortcuts):
            row = tk.Frame(self._sc_frame, bg=self.CARD)
            row.pack(fill="x", pady=2)
            self._btn(row, f"🌐  {sc['name']}", lambda u=sc['url']: self._open_noproxy(u),
                      bg=self.ACCENT, fg="#0d1117", pady=5).pack(side="left", fill="x", expand=True)
            self._btn(row, "✕", lambda i=i: self._del_shortcut(i),
                      bg=self.CARD, fg=self.RED_LT, pady=5).pack(side="left", padx=(4,0))

    def _add_shortcut(self):
        name = self._sc_name_var.get().strip()
        url  = self._sc_url_var.get().strip()
        if not url: return
        if not name: name = url
        if not url.startswith("http"): url = "https://" + url
        self._shortcuts.append({"name": name, "url": url})
        self.cfg["shortcuts"] = self._shortcuts
        save_config(self.cfg)
        self._sc_name_var.set("")
        self._sc_url_var.set("")
        self._rebuild_shortcuts()

    def _del_shortcut(self, i):
        if 0 <= i < len(self._shortcuts):
            self._shortcuts.pop(i)
            self.cfg["shortcuts"] = self._shortcuts
            save_config(self.cfg)
            self._rebuild_shortcuts()

    def _open_noproxy(self, url):
        import subprocess, webbrowser
        browser = self._find_browser()
        if browser:
            subprocess.Popen([browser, "--no-proxy-server",
                              "--no-first-run", "--new-window", url])
        else:
            webbrowser.open(url)

    def _find_browser(self):
        candidates = []
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice")
            progid, _ = winreg.QueryValueEx(key, "Progid")
            winreg.CloseKey(key)
            key2 = winreg.OpenKey(winreg.HKEY_CLASSES_ROOT,
                rf"{progid}\shell\open\command")
            cmd, _ = winreg.QueryValueEx(key2, "")
            winreg.CloseKey(key2)
            cmd = cmd.strip('"').split('"')[0] if '"' in cmd else cmd.split()[0]
            if os.path.exists(cmd):
                candidates.append(cmd)
        except:
            pass
        for base in [
            os.environ.get("LOCALAPPDATA", "") + r"\Yandex\YandexBrowser\Application\browser.exe",
            os.environ.get("LOCALAPPDATA", "") + r"\Google\Chrome\Application\chrome.exe",
            os.environ.get("PROGRAMFILES", "") + r"\Google\Chrome\Application\chrome.exe",
            os.environ.get("PROGRAMFILES(X86)", "") + r"\Google\Chrome\Application\chrome.exe",
            os.environ.get("LOCALAPPDATA", "") + r"\Microsoft\Edge\Application\msedge.exe",
            os.environ.get("PROGRAMFILES", "") + r"\Microsoft\Edge\Application\msedge.exe",
            os.environ.get("LOCALAPPDATA", "") + r"\BraveSoftware\Brave-Browser\Application\brave.exe",
            os.environ.get("PROGRAMFILES", "") + r"\Mozilla Firefox\firefox.exe",
            os.environ.get("PROGRAMFILES(X86)", "") + r"\Mozilla Firefox\firefox.exe",
        ]:
            if base and os.path.exists(base):
                candidates.append(base)
        return candidates[0] if candidates else None

    # ── Bypass helpers ─────────────────────────────────────────────────────────
    def _reload_bypass(self):
        self._bypass_lb.delete(0, tk.END)
        for s in self.cfg.get("bypass_sites", []):
            self._bypass_lb.insert(tk.END, s)

    def _add_bypass(self):
        site = self._bypass_var.get().strip()
        if not site:
            return
        sites = self.cfg.setdefault("bypass_sites", [])
        if site not in sites:
            sites.append(site)
        save_config(self.cfg)
        self._reload_bypass()
        self._bypass_var.set("")

    def _del_bypass(self):
        sel = self._bypass_lb.curselection()
        if not sel:
            return
        i = sel[0]
        sites = self.cfg.get("bypass_sites", [])
        if 0 <= i < len(sites):
            sites.pop(i)
            save_config(self.cfg)
            self._reload_bypass()

    # ── Traffic tracking ──────────────────────────────────────────────────────
    def _get_net_io(self):
        if not HAS_PSUTIL:
            return None, None
        try:
            counters = psutil.net_io_counters()
            return counters.bytes_recv, counters.bytes_sent
        except:
            return None, None

    def _start_traffic_tracking(self):
        rx, tx = self._get_net_io()
        if rx is not None:
            self.cfg["traffic"]["baseline_rx"] = rx
            self.cfg["traffic"]["baseline_tx"] = tx
            self.cfg["traffic"]["session_rx"] = 0
            self.cfg["traffic"]["session_tx"] = 0
            self._traffic_active = True
            self._update_traffic()

    def _stop_traffic_tracking(self):
        self._traffic_active = False

    def _update_traffic(self):
        if not self._traffic_active or not HAS_PSUTIL:
            return
        rx, tx = self._get_net_io()
        if rx is not None:
            bl = self.cfg["traffic"]
            self.cfg["traffic"]["session_rx"] = max(0, rx - bl["baseline_rx"])
            self.cfg["traffic"]["session_tx"] = max(0, tx - bl["baseline_tx"])
        self._record_traffic()
        if self._overlay:
            self._sync_overlay_traffic()
        self.after(3000, self._update_traffic)

    def _format_bytes(self, b):
        if b < 1024:
            return f"{b} B"
        elif b < 1024**2:
            return f"{b/1024:.1f} KB"
        elif b < 1024**3:
            return f"{b/1024**2:.1f} MB"
        else:
            return f"{b/1024**3:.2f} GB"

    def _show_traffic(self):
        if not HAS_PSUTIL:
            messagebox.showinfo("Статистика",
                "Установите psutil для отслеживания трафика:\npip install psutil")
            return
        if hasattr(self, "_graph_win") and self._graph_win:
            try:
                if self._graph_win.winfo_exists():
                    self._graph_win.lift()
                    return
            except tk.TclError:
                self._graph_win = None
        self._graph_win = tk.Toplevel(self)
        self._graph_win.title("📊 Статистика трафика")
        self._graph_win.configure(bg=self.BG)
        self._graph_win.geometry("580x360")
        self._graph_win.resizable(False, False)
        self._graph_win.transient(self)
        self._graph_win.protocol("WM_DELETE_WINDOW", self._close_graph)

        self._graph_rx = []
        self._graph_tx = []
        self._graph_running = True

        # Legend + info bar at top
        top = tk.Frame(self._graph_win, bg=self.CARD)
        top.pack(fill="x")
        leg = tk.Frame(top, bg=self.CARD)
        leg.pack(pady=6)
        tk.Canvas(leg, width=16, height=3, bg=self.GREEN_LT, highlightthickness=0).pack(side="left", padx=4)
        tk.Label(leg, text="Принято", font=("Segoe UI", 8), fg=self.MUTED, bg=self.CARD).pack(side="left", padx=(0, 16))
        tk.Canvas(leg, width=16, height=3, bg=self.ACCENT, highlightthickness=0).pack(side="left", padx=4)
        tk.Label(leg, text="Отправлено", font=("Segoe UI", 8), fg=self.MUTED, bg=self.CARD).pack(side="left")

        # Graph canvas
        self._graph_cv = tk.Canvas(self._graph_win, bg=self.ENTRY, highlightthickness=0)
        self._graph_cv.pack(fill="both", expand=True, padx=10, pady=(0, 6))

        # Info bar
        info = tk.Frame(self._graph_win, bg=self.CARD)
        info.pack(fill="x")
        self._graph_info = tk.Label(info, text="", font=("Segoe UI", 9),
                                    fg=self.TEXT, bg=self.CARD)
        self._graph_info.pack(pady=6)

        self._graph_cv.bind("<Configure>", lambda e: self._redraw_graph())
        self._redraw_graph()

    def _close_graph(self):
        self._graph_running = False
        try: self._graph_win.destroy()
        except: pass
        self._graph_win = None

    def _redraw_graph(self):
        if not hasattr(self, "_graph_cv") or not self._graph_cv.winfo_exists():
            return
        self._graph_cv.delete("all")
        cw = self._graph_cv.winfo_width() or 560
        ch = self._graph_cv.winfo_height() or 280
        pad_l, pad_r, pad_t, pad_b = 50, 16, 16, 24
        gw = cw - pad_l - pad_r
        gh = ch - pad_t - pad_b

        # Collect data
        rx_data = self._graph_rx[-80:]
        tx_data = self._graph_tx[-80:]
        n = len(rx_data)

        # Find max
        all_vals = rx_data + tx_data
        if not all_vals:
            all_vals = [1]
        mx = max(all_vals)
        if mx == 0: mx = 1
        # Round up to nice number
        mx = 10 ** (len(str(int(mx))) - 1) * (int(mx / 10 ** (len(str(int(mx))) - 1)) + 1) if mx >= 10 else 1

        def y_px(v):
            return pad_t + gh - int(v / mx * gh) if gh > 0 else pad_t

        # Grid
        for i in range(5):
            y = pad_t + gh * i // 4
            self._graph_cv.create_line(pad_l, y, cw - pad_r, y, fill=self.BORDER, width=1)
            val = mx - mx * i // 4
            self._graph_cv.create_text(pad_l - 6, y, text=self._format_bytes(val),
                                        font=("Segoe UI", 7), fill=self.MUTED, anchor="e")

        # X labels
        if n > 1:
            for i in range(0, n, max(1, n // 6)):
                secs = (n - 1 - i) * 3
                label = "сейчас" if secs == 0 else f"-{secs}с"
                x = pad_l + gw * i // max(1, n - 1)
                self._graph_cv.create_text(x, ch - pad_b + 10, text=label,
                                            font=("Segoe UI", 7), fill=self.MUTED)

        # Plot lines
        for data, color in [(rx_data, self.GREEN_LT), (tx_data, self.ACCENT)]:
            if len(data) < 2:
                continue
            pts = []
            for i, v in enumerate(data):
                x = pad_l + gw * i // max(1, n - 1)
                y = y_px(v)
                pts.extend([x, y])
            self._graph_cv.create_line(*pts, fill=color, width=2, smooth=True)

        # Info text
        if rx_data:
            crx = self._graph_rx[-1] if self._graph_rx else 0
            ctx = self._graph_tx[-1] if self._graph_tx else 0
            p = self._active_profile()
            pname = p.get("name", "—") if p else "—"
            dur_s = len(self._graph_rx) * 3
            dur = f"{dur_s//60}м {dur_s%60}с"
            self._graph_info.config(
                text=f" {pname}  |  ▼ {self._format_bytes(crx)}  |  ▲ {self._format_bytes(ctx)}  |  сессия {dur}")

        # Schedule next update
        if self._graph_running:
            self.after(3000, self._redraw_graph)

    def _record_traffic(self):
        if not hasattr(self, "_graph_rx"):
            return
        t = self.cfg["traffic"]
        self._graph_rx.append(t.get("session_rx", 0))
        self._graph_tx.append(t.get("session_tx", 0))
        if len(self._graph_rx) > 120:
            self._graph_rx.pop(0)
            self._graph_tx.pop(0)

    # ── PROFILES TAB ─────────────────────────────────────────────────────────
    def _build_profiles_tab(self):
        t = self._tab_frames[1]

        # Profile list
        lf = self._card(t, pady_top=14)
        self._profiles_header = tk.Label(lf, text="ПРОФИЛИ", font=("Segoe UI", 8, "bold"),
                                         fg=self.MUTED, bg=self.CARD)
        self._profiles_header.pack(anchor="w")

        lbox_frame = tk.Frame(lf, bg=self.CARD); lbox_frame.pack(fill="x", pady=(6, 0))
        self._plist = tk.Listbox(lbox_frame, font=("Consolas", 10),
                                  bg=self.ENTRY, fg=self.TEXT,
                                  selectbackground=self.ACCENT,
                                  selectforeground="#fff",
                                  relief="flat", bd=0, height=5,
                                  highlightthickness=1,
                                  highlightbackground=self.BORDER)
        self._plist.pack(fill="x")
        self._plist.bind("<<ListboxSelect>>", self._on_plist_select)
        self._reload_plist()

        pbtn_row = tk.Frame(lf, bg=self.CARD); pbtn_row.pack(fill="x", pady=(8, 0))
        self._btn(pbtn_row, "+ Добавить", self._add_profile,
                  bg=self.GREEN, fg="#fff", pady=5).pack(side="left")
        self._btn(pbtn_row, "⃝ Дублировать", self._duplicate_profile,
                  bg=self.BORDER, fg=self.TEXT, pady=5).pack(side="left", padx=(6, 0))
        self._btn(pbtn_row, "✕ Удалить", self._del_profile,
                  bg=self.RED, fg="#fff", pady=5).pack(side="left", padx=(6, 0))

        # Profile editor
        ef = self._card(t, pady_top=10)
        self._editor_label = tk.Label(ef, text="РЕДАКТОР ПРОФИЛЯ", font=("Segoe UI", 8, "bold"),
                                       fg=self.MUTED, bg=self.CARD)
        self._editor_label.pack(anchor="w")

        # Editing indicator
        self._edit_indicator = tk.Label(ef, text="", font=("Courier New", 8, "bold"),
                                        fg=self.ACCENT, bg=self.CARD)
        self._edit_indicator.pack(anchor="w", pady=(4, 0))

        eg = tk.Frame(ef, bg=self.CARD); eg.pack(fill="x", pady=(6, 0))
        eg.columnconfigure(1, weight=1)

        self._pe_name  = tk.StringVar()
        self._pe_host  = tk.StringVar()
        self._pe_port  = tk.StringVar()
        self._pe_user  = tk.StringVar()
        self._pe_pass  = tk.StringVar()
        self._pe_type  = tk.StringVar(value="HTTP")
        self._pe_auth  = tk.BooleanVar(value=False)
        self._pe_dns   = tk.BooleanVar(value=False)

        # Proxy type
        tk.Label(eg, text="Тип прокси", font=("Segoe UI", 9),
                 fg=self.TEXT, bg=self.CARD).grid(row=0, column=0, sticky="w", pady=3)
        type_combo = ttk.Combobox(eg, textvariable=self._pe_type,
                                   values=PROXY_TYPES, state="readonly",
                                   font=("Courier New", 10), width=8)
        type_combo.grid(row=0, column=1, sticky="w", padx=(10, 0), pady=3)
        type_combo.bind("<<ComboboxSelected>>", self._toggle_dns_field)

        # Name
        tk.Label(eg, text="Название", font=("Segoe UI", 9),
                 fg=self.TEXT, bg=self.CARD).grid(row=1, column=0, sticky="w", pady=3)
        self._entry(eg, self._pe_name).grid(row=1, column=1, sticky="ew", padx=(10, 0), pady=3)

        # Host
        tk.Label(eg, text="Хост", font=("Segoe UI", 9),
                 fg=self.TEXT, bg=self.CARD).grid(row=2, column=0, sticky="w", pady=3)
        host_entry = self._entry(eg, self._pe_host)
        host_entry.grid(row=2, column=1, sticky="ew", padx=(10, 0), pady=3)
        host_entry.bind("<Control-v>", lambda e: self._smart_paste_proxy(e, host_entry), "+")
        host_entry.bind("<Control-V>", lambda e: self._smart_paste_proxy(e, host_entry), "+")

        # Port
        tk.Label(eg, text="Порт", font=("Segoe UI", 9),
                 fg=self.TEXT, bg=self.CARD).grid(row=3, column=0, sticky="w", pady=3)
        port_entry = self._entry(eg, self._pe_port)
        port_entry.grid(row=3, column=1, sticky="ew", padx=(10, 0), pady=3)
        port_entry.bind("<Control-v>", lambda e: self._smart_paste_proxy(e, port_entry), "+")
        port_entry.bind("<Control-V>", lambda e: self._smart_paste_proxy(e, port_entry), "+")

        # Auth checkbox
        self._auth_cb = tk.Checkbutton(eg, text="Требуется авторизация",
                                        variable=self._pe_auth,
                                        command=self._toggle_auth_fields,
                                        fg=self.TEXT, bg=self.CARD,
                                        activebackground=self.CARD, selectcolor=self.ENTRY,
                                        font=("Segoe UI", 9), bd=0, cursor="hand2")
        self._auth_cb.grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))

        # DNS via proxy checkbox (hidden by default, shown on SOCKS5)
        self._dns_cb = tk.Checkbutton(eg, text="DNS через прокси",
                                       variable=self._pe_dns,
                                       fg=self.TEXT, bg=self.CARD,
                                       activebackground=self.CARD, selectcolor=self.ENTRY,
                                       font=("Segoe UI", 9), bd=0, cursor="hand2")
        self._dns_cb.grid(row=5, column=0, columnspan=2, sticky="w", pady=(2, 0))
        self._dns_cb.grid_remove()

        # Auth fields frame (hidden by default)
        self._auth_frame = tk.Frame(eg, bg=self.CARD)
        self._auth_frame.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(4, 0))
        self._auth_frame.columnconfigure(1, weight=1)

        tk.Label(self._auth_frame, text="Логин", font=("Segoe UI", 9),
                 fg=self.TEXT, bg=self.CARD).grid(row=0, column=0, sticky="w", pady=3)
        self._entry(self._auth_frame, self._pe_user).grid(row=0, column=1, sticky="ew", padx=(10, 0), pady=3)
        self._copy_btn(self._auth_frame, self._pe_user).grid(row=0, column=2, padx=(4, 0), pady=3)

        tk.Label(self._auth_frame, text="Пароль", font=("Segoe UI", 9),
                 fg=self.TEXT, bg=self.CARD).grid(row=1, column=0, sticky="w", pady=3)
        pass_row = tk.Frame(self._auth_frame, bg=self.CARD)
        pass_row.grid(row=1, column=1, sticky="ew", padx=(10, 0), pady=3)
        pass_row.columnconfigure(0, weight=1)
        self._pe_pass_entry = self._entry(pass_row, self._pe_pass, show="●")
        self._pe_pass_entry.grid(row=0, column=0, sticky="ew")

        self._pass_toggle_btn = tk.Button(pass_row, text="👁", font=("Segoe UI", 9),
                                          bg=self.BORDER, fg=self.MUTED,
                                          activebackground=self.ACCENT, activeforeground="#fff",
                                          relief="flat", bd=0, padx=8, pady=4, cursor="hand2",
                                          command=self._toggle_password_visibility)
        self._pass_toggle_btn.grid(row=0, column=1, padx=(4, 0))
        self._copy_btn(pass_row, self._pe_pass).grid(row=0, column=2, padx=(4, 0))

        # Start hidden
        self._auth_frame.grid_remove()

        # ── Proxy string import ──
        import_frame = tk.Frame(ef, bg=self.CARD)
        import_frame.pack(fill="x", pady=(10, 0))
        tk.Label(import_frame, text="ВСТАВИТЬ ПРОКСИ СТРОКОЙ", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        tk.Label(import_frame,
                 text="Форматы: host:port  |  host:port:login:pass  |  protocol://user:pass@host:port",
                 font=("Segoe UI", 7), fg=self.MUTED, bg=self.CARD,
                 wraplength=320, justify="left").pack(anchor="w", pady=(2, 4))
        ir = tk.Frame(import_frame, bg=self.CARD)
        ir.pack(fill="x")
        self._import_proxy_var = tk.StringVar()
        import_entry = self._entry(ir, self._import_proxy_var)
        import_entry.pack(side="left", fill="x", expand=True, ipady=4)

        def _fill_from_string():
            raw = self._import_proxy_var.get()
            if not raw:
                try:
                    raw = self.clipboard_get()
                except:
                    pass
            parsed = parse_proxy_string(raw)
            if not parsed:
                self._flash_status("⛔ Не удалось разобрать строку прокси", self.RED_LT, 3000)
                return
            self._pe_host.set(parsed["host"])
            self._pe_port.set(parsed["port"])
            self._pe_type.set(parsed["proxy_type"])
            self._pe_auth.set(parsed["auth"])
            if parsed["auth"]:
                self._pe_user.set(parsed["username"])
                self._pe_pass.set(parsed["password"])
                self._auth_frame.grid()
            else:
                self._pe_user.set("")
                self._pe_pass.set("")
                self._auth_frame.grid_remove()
            self._toggle_dns_field()
            self._flash_status(f"✓ Заполнено: {parsed['proxy_type']} {parsed['host']}:{parsed['port']}",
                               self.GREEN_LT, 3000)

        self._btn(ir, "Заполнить", _fill_from_string,
                  bg=self.PURPLE, fg="#fff", pady=4).pack(side="left", padx=(6, 0))

        import_entry.bind("<Control-v>", lambda e: self.after(50, _fill_from_string) or "break")
        import_entry.bind("<Control-V>", lambda e: self.after(50, _fill_from_string) or "break")

        save_row = tk.Frame(ef, bg=self.CARD); save_row.pack(fill="x", pady=(10, 0))
        self._btn(save_row, "💾  Сохранить профиль", self._save_profile,
                  bg=self.ACCENT, fg="#0d1117", pady=7).pack(fill="x")

        self._btn(save_row, "🔑  Сохранить в Credential Manager",
                  self._save_cred, bg=self.CARD, fg=self.PURPLE,
                  pady=5).pack(fill="x", pady=(6, 0))

        # Quick copy proxy string
        self._quick_copy_btn = self._btn(save_row, "📋  Копировать прокси-строку",
                                         self._copy_proxy_string,
                                         bg=self.CARD, fg=self.GREEN_LT,
                                         pady=5)
        self._quick_copy_btn.pack(fill="x", pady=(6, 0))

        # Import/Export row
        ie_row = tk.Frame(t, bg=self.BG)
        ie_row.pack(fill="x", padx=20, pady=(10, 16))
        self._btn(ie_row, "📥 Импорт профилей", self._import_profiles,
                  bg=self.BORDER, fg=self.ACCENT, pady=5).pack(side="left", fill="x", expand=True)
        self._btn(ie_row, "📤 Экспорт профилей", self._export_profiles,
                  bg=self.BORDER, fg=self.ACCENT, pady=5).pack(side="left", padx=(10, 0), fill="x", expand=True)

    # ── SETTINGS TAB ─────────────────────────────────────────────────────────
    def _build_settings_tab(self):
        outer = self._tab_frames[2]
        self._settings_canvas = tk.Canvas(outer, bg=self.BG, highlightthickness=0)
        sb = tk.Scrollbar(outer, orient="vertical", command=self._settings_canvas.yview)
        self._settings_canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._settings_canvas.pack(side="left", fill="both", expand=True)
        t = tk.Frame(self._settings_canvas, bg=self.BG)
        win_id = self._settings_canvas.create_window((0,0), window=t, anchor="nw")
        def _on_frame(e): self._settings_canvas.configure(scrollregion=self._settings_canvas.bbox("all"))
        def _on_canvas(e): self._settings_canvas.itemconfig(win_id, width=e.width)
        t.bind("<Configure>", _on_frame)
        self._settings_canvas.bind("<Configure>", _on_canvas)

        # Hotkey
        hf = self._card(t, pady_top=14)
        tk.Label(hf, text="ГОРЯЧАЯ КЛАВИША", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        hr = tk.Frame(hf, bg=self.CARD); hr.pack(fill="x", pady=(8, 0))
        self._hk_var = tk.StringVar(value=self.cfg.get("hotkey", "ctrl+shift+p"))
        hk_entry = self._entry(hr, self._hk_var)
        hk_entry.pack(side="left", fill="x", expand=True)
        self._btn(hr, "Применить", self._apply_hotkey,
                  bg=self.PURPLE, fg="#fff", pady=4).pack(side="left", padx=(8, 0))
        tk.Label(hf, text="Формат: ctrl+shift+p  /  alt+F9  /  ctrl+alt+x",
                 font=("Segoe UI", 7), fg=self.MUTED, bg=self.CARD).pack(anchor="w", pady=(4, 0))

        # Profile cycle hotkey
        pf = self._card(t, pady_top=10)
        tk.Label(pf, text="ПЕРЕКЛЮЧЕНИЕ ПРОФИЛЕЙ", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        pr = tk.Frame(pf, bg=self.CARD); pr.pack(fill="x", pady=(8, 0))
        self._cycle_hk_var = tk.StringVar(value=self.cfg.get("cycle_profile_hk", "ctrl+shift+n"))
        hk_entry = self._entry(pr, self._cycle_hk_var)
        hk_entry.pack(side="left", fill="x", expand=True)
        self._btn(pr, "Применить", self._apply_cycle_hk,
                  bg=self.PURPLE, fg="#fff", pady=4).pack(side="left", padx=(8, 0))
        tk.Label(pf, text="Переключает на следующий профиль и включает прокси",
                 font=("Segoe UI", 7), fg=self.MUTED, bg=self.CARD).pack(anchor="w", pady=(4, 0))

        # Autostart
        af = self._card(t, pady_top=10)
        tk.Label(af, text="АВТОЗАПУСК", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        arow = tk.Frame(af, bg=self.CARD); arow.pack(fill="x", pady=(8, 0))
        self._autostart_var = tk.BooleanVar(value=get_autostart())
        tk.Checkbutton(arow, text="Запускать NetShift вместе с Windows",
                       variable=self._autostart_var,
                       command=self._toggle_autostart,
                       fg=self.TEXT, bg=self.CARD,
                       activebackground=self.CARD, activeforeground=self.TEXT,
                       selectcolor=self.ENTRY, font=("Segoe UI", 9),
                       bd=0, cursor="hand2").pack(anchor="w")

        # Overlay settings
        of = self._card(t, pady_top=10)
        tk.Label(of, text="ВИДЖЕТ (ОВЕРЛЕЙ)", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")

        ov_cfg = self.cfg.get("overlay", DEFAULT_CONFIG["overlay"])

        self._ov_show_ping   = tk.BooleanVar(value=ov_cfg.get("show_ping", True))
        self._ov_show_status = tk.BooleanVar(value=ov_cfg.get("show_status", True))
        self._ov_show_server = tk.BooleanVar(value=ov_cfg.get("show_server", False))
        self._ov_show_traffic = tk.BooleanVar(value=ov_cfg.get("show_traffic", True))
        self._ov_show_profile = tk.BooleanVar(value=ov_cfg.get("show_profile", True))
        self._ov_opacity     = tk.DoubleVar(value=ov_cfg.get("opacity", 0.82))

        checks = [
            ("Показывать статус", self._ov_show_status),
            ("Показывать пинг",   self._ov_show_ping),
            ("Показывать сервер", self._ov_show_server),
            ("Показывать профиль", self._ov_show_profile),
            ("Показывать трафик", self._ov_show_traffic),
        ]
        for text, var in checks:
            tk.Checkbutton(of, text=text, variable=var,
                           fg=self.TEXT, bg=self.CARD,
                           activebackground=self.CARD, selectcolor=self.ENTRY,
                           font=("Segoe UI", 9), bd=0, cursor="hand2").pack(anchor="w", pady=2)

        op_row = tk.Frame(of, bg=self.CARD); op_row.pack(fill="x", pady=(8, 0))
        tk.Label(op_row, text="Прозрачность:", font=("Segoe UI", 9),
                 fg=self.TEXT, bg=self.CARD).pack(side="left")
        tk.Scale(op_row, variable=self._ov_opacity, from_=0.3, to=1.0,
                 resolution=0.05, orient="horizontal",
                 bg=self.CARD, fg=self.TEXT, troughcolor=self.BORDER,
                 highlightthickness=0, bd=0, font=("Segoe UI", 8),
                 length=160).pack(side="left", padx=(8, 0))

        self._btn(of, "Сохранить настройки виджета", self._save_overlay_settings,
                  bg=self.ACCENT, fg="#0d1117", pady=6).pack(fill="x", pady=(10, 0))

        # Theme selector
        tf = self._card(t, pady_top=10)
        tk.Label(tf, text="ТЕМА ОФОРМЛЕНИЯ", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        tr = tk.Frame(tf, bg=self.CARD); tr.pack(fill="x", pady=(8, 0))
        self._theme_var = tk.StringVar(value=self._theme_name)
        theme_combo = ttk.Combobox(tr, textvariable=self._theme_var,
                                    values=["dark", "light", "system"],
                                    state="readonly", font=("Courier New", 10), width=12)
        theme_combo.pack(side="left")
        self._btn(tr, "Применить", self._on_theme_change,
                  bg=self.PURPLE, fg="#fff", pady=4).pack(side="left", padx=(8, 0))
        tk.Label(tf, text="dark — тёмная  |  light — светлая  |  system — системная",
                 font=("Segoe UI", 7), fg=self.MUTED, bg=self.CARD).pack(anchor="w", pady=(4, 0))

        # Bypass list
        bf = self._card(t, pady_top=10)
        tk.Label(bf, text="СПИСОК ОБХОДА ПРОКСИ", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        tk.Label(bf, text="Сайты из этого списка открываются напрямую, без прокси.",
                 font=("Segoe UI", 8), fg=self.MUTED, bg=self.CARD,
                 wraplength=300, justify="left").pack(anchor="w", pady=(4, 6))

        bypass_frame = tk.Frame(bf, bg=self.CARD)
        bypass_frame.pack(fill="x")
        self._bypass_lb = tk.Listbox(bypass_frame, font=("Consolas", 9),
                                      bg=self.ENTRY, fg=self.TEXT,
                                      selectbackground=self.ACCENT,
                                      relief="flat", bd=0, height=4,
                                      highlightthickness=1,
                                      highlightbackground=self.BORDER)
        self._bypass_lb.pack(fill="x")
        self._reload_bypass()

        bypass_row = tk.Frame(bf, bg=self.CARD)
        bypass_row.pack(fill="x", pady=(6, 0))
        self._bypass_var = tk.StringVar()
        self._entry(bypass_row, self._bypass_var).pack(side="left", fill="x", expand=True, ipady=4)
        self._btn(bypass_row, "+", self._add_bypass,
                  bg=self.GREEN, fg="#fff", pady=4).pack(side="left", padx=(6, 0))
        self._btn(bypass_row, "✕", self._del_bypass,
                  bg=self.RED, fg="#fff", pady=4).pack(side="left", padx=(6, 0))

        tk.Label(bf, text="Введите домен и нажмите +",
                 font=("Segoe UI", 7), fg=self.MUTED, bg=self.CARD).pack(anchor="w", pady=(4, 0))

        # Window always on top
        wf = self._card(t, pady_top=10)
        tk.Label(wf, text="ОКНО", font=("Segoe UI", 8, "bold"),
                 fg=self.MUTED, bg=self.CARD).pack(anchor="w")
        self._topmost_var = tk.BooleanVar(value=False)
        tk.Checkbutton(wf, text="Окно всегда поверх других",
                       variable=self._topmost_var,
                       command=lambda: self.attributes("-topmost", self._topmost_var.get()),
                       fg=self.TEXT, bg=self.CARD,
                       activebackground=self.CARD, selectcolor=self.ENTRY,
                       font=("Segoe UI", 9), bd=0, cursor="hand2").pack(anchor="w")

    # ── Global scroll ─────────────────────────────────────────────────────────
    def _setup_global_scroll(self):
        def _on_mw(e):
            tab = self._current_tab
            if tab == 0 and hasattr(self, "_main_canvas"):
                self._main_canvas.yview_scroll(-1 if e.delta>0 else 1, "units")
            elif tab == 2 and hasattr(self, "_settings_canvas"):
                self._settings_canvas.yview_scroll(-1 if e.delta>0 else 1, "units")
            return "break"
        self.bind_all("<MouseWheel>", _on_mw, "+")

    # ── Password toggle ──────────────────────────────────────────────────────
    def _toggle_password_visibility(self):
        self._pass_visible = not self._pass_visible
        if self._pass_visible:
            self._pe_pass_entry.config(show="")
            self._pass_toggle_btn.config(text="◉")
        else:
            self._pe_pass_entry.config(show="●")
            self._pass_toggle_btn.config(text="👁")

    def _toggle_auth_fields(self):
        if self._pe_auth.get():
            self._auth_frame.grid()
        else:
            self._auth_frame.grid_remove()

    def _toggle_dns_field(self, _=None):
        if self._pe_type.get() == "SOCKS5":
            self._dns_cb.grid()
        else:
            self._dns_cb.grid_remove()

    # ── Profile logic ─────────────────────────────────────────────────────────
    def _reload_plist(self):
        self._plist.delete(0, tk.END)
        active = self.cfg.get("active_profile", 0)
        for i, p in enumerate(self.cfg.get("profiles", [])):
            prefix = "▶ " if i == active else "   "
            ptype = p.get("proxy_type", "HTTP")
            self._plist.insert(tk.END, f"{prefix}{p['name']}  [{ptype}]")

    def _update_profile_combo(self):
        names = [p["name"] for p in self.cfg.get("profiles", [])]
        self._profile_combo["values"] = names
        idx = self.cfg.get("active_profile", 0)
        if names:
            self._profile_combo.current(min(idx, len(names)-1))

    def _apply_profile(self):
        idx = self._profile_combo.current()
        if idx < 0: return
        self.cfg["active_profile"] = idx
        save_config(self.cfg)
        self._reload_plist()

    def _on_plist_select(self, _=None):
        sel = self._plist.curselection()
        if not sel:
            if self._editing_profile_idx is not None:
                return
            self._editing_profile_idx = None
            self._edit_indicator.config(text="")
            self._pe_name.set("")
            self._pe_host.set("")
            self._pe_port.set("")
            self._pe_user.set("")
            self._pe_pass.set("")
            self._pe_type.set("HTTP")
            self._pe_auth.set(False)
            self._pe_dns.set(False)
            self._auth_frame.grid_remove()
            self._dns_cb.grid_remove()
            return
        i = sel[0]
        self._editing_profile_idx = i
        p = self.cfg["profiles"][i]
        self._pe_name.set(p.get("name", ""))
        self._pe_host.set(p.get("host", ""))
        self._pe_port.set(p.get("port", ""))
        self._pe_user.set(p.get("username", ""))
        self._pe_pass.set(p.get("password", ""))
        self._pe_type.set(p.get("proxy_type", "HTTP"))
        self._pe_auth.set(p.get("auth", False))
        self._pe_dns.set(p.get("dns_via_proxy", False))
        self._toggle_dns_field()
        if self._pe_auth.get():
            self._auth_frame.grid()
        else:
            self._auth_frame.grid_remove()

        # Show editing indicator
        is_active = i == self.cfg.get("active_profile", 0)
        active_tag = " [АКТИВНЫЙ]" if is_active else ""
        self._edit_indicator.config(
            text=f"✎ Редактируется: {p['name']}{active_tag}",
            fg=self.ACCENT if not is_active else self.GREEN_LT
        )

        # Highlight the edited item
        self._plist.selection_clear(0, tk.END)
        self._plist.selection_set(i)
        self._plist.activate(i)
        self._plist.see(i)

    def _add_profile(self):
        self.cfg["profiles"].append(
            {"name": f"Профиль {len(self.cfg['profiles'])+1}",
             "host": "", "port": "", "proxy_type": "HTTP",
             "auth": False, "username": "", "password": ""})
        save_config(self.cfg)
        self._reload_plist()
        self._update_profile_combo()
        self._plist.selection_set(len(self.cfg["profiles"])-1)
        self._on_plist_select()

    def _duplicate_profile(self):
        sel = self._plist.curselection()
        if not sel:
            messagebox.showwarning("Выберите профиль", "Сначала выберите профиль для дублирования.")
            return
        i = sel[0]
        src = self.cfg["profiles"][i]
        dup = json.loads(json.dumps(src))
        dup["name"] = f"{src['name']} (копия)"
        self.cfg["profiles"].append(dup)
        save_config(self.cfg)
        self._reload_plist()
        self._update_profile_combo()
        self._plist.selection_set(len(self.cfg["profiles"])-1)
        self._on_plist_select()
        messagebox.showinfo("Готово", f"Профиль «{src['name']}» дублирован.")

    def _del_profile(self):
        sel = self._plist.curselection()
        if not sel: return
        i = sel[0]
        if len(self.cfg["profiles"]) <= 1:
            messagebox.showwarning("Нельзя", "Должен быть хотя бы один профиль.")
            return
        name = self.cfg["profiles"][i]["name"]
        if not messagebox.askyesno("Подтверждение", f"Удалить профиль «{name}»?"):
            return
        self.cfg["profiles"].pop(i)
        if self.cfg["active_profile"] >= len(self.cfg["profiles"]):
            self.cfg["active_profile"] = 0
        save_config(self.cfg)
        self._reload_plist()
        self._update_profile_combo()
        self._editing_profile_idx = None
        self._edit_indicator.config(text="")

    def _save_profile(self):
        i = getattr(self, "_editing_profile_idx", None)
        if i is None or i >= len(self.cfg["profiles"]):
            messagebox.showwarning("Выберите профиль", "Сначала выберите профиль в списке.")
            return
        self.cfg["profiles"][i] = {
            "name":     self._pe_name.get().strip() or f"Профиль {i+1}",
            "host":     self._pe_host.get().strip(),
            "port":     self._pe_port.get().strip(),
            "proxy_type": self._pe_type.get(),
            "auth":    self._pe_auth.get(),
            "username": self._pe_user.get().strip() if self._pe_auth.get() else "",
            "password": self._pe_pass.get() if self._pe_auth.get() else "",
            "dns_via_proxy": self._pe_dns.get(),
        }
        save_config(self.cfg)
        self._reload_plist()
        self._update_profile_combo()
        self._on_plist_select()

    def _smart_paste_proxy(self, event, widget):
        try:
            raw = self.clipboard_get()
        except:
            return
        parsed = parse_proxy_string(raw)
        if parsed:
            self._pe_host.set(parsed["host"])
            self._pe_port.set(parsed["port"])
            self._pe_type.set(parsed["proxy_type"])
            self._pe_auth.set(parsed["auth"])
            if parsed["auth"]:
                self._pe_user.set(parsed["username"])
                self._pe_pass.set(parsed["password"])
                self._auth_frame.grid()
            else:
                self._pe_user.set("")
                self._pe_pass.set("")
                self._auth_frame.grid_remove()
            self._toggle_dns_field()
            self._flash_status(f"✓ Распознан прокси: {parsed['proxy_type']} {parsed['host']}:{parsed['port']}",
                               self.GREEN_LT, 3000)
            return "break"
        self._do_paste(widget)
        return "break"

    def _copy_proxy_string(self):
        host = self._pe_host.get().strip()
        port = self._pe_port.get().strip()
        user = self._pe_user.get().strip()
        pwd  = self._pe_pass.get()
        scheme = self._pe_type.get().lower()
        if scheme == "socks5":
            scheme = "socks5"
        elif scheme == "https":
            scheme = "https"
        else:
            scheme = "http"
        if not host or not port:
            messagebox.showwarning("Предупреждение", "Хост и порт должны быть заполнены.")
            return
        if user and pwd:
            proxy_str = f"{scheme}://{user}:{pwd}@{host}:{port}"
        else:
            proxy_str = f"{scheme}://{host}:{port}"
        self.clipboard_clear()
        self.clipboard_append(proxy_str)
        self._quick_copy_btn.config(text="✓  Скопировано!")
        self.after(2000, lambda: self._quick_copy_btn.config(
            text="📋  Копировать прокси-строку"))

    def _save_cred(self):
        host = self._pe_host.get().strip()
        port = self._pe_port.get().strip()
        u, p = self._pe_user.get().strip(), self._pe_pass.get()
        if not u or not p:
            messagebox.showwarning("Предупреждение", "Введите логин и пароль.")
            return
        target = f"NetShift:{host}:{port}"
        ok = save_credential(target, u, p)
        if ok:
            messagebox.showinfo("Готово",
                f"Сохранено в Credential Manager.\nИмя: {target}\nПользователь: {u}")
        else:
            messagebox.showerror("Ошибка",
                "Не удалось сохранить в Credential Manager.\n"
                "Запустите от имени администратора и проверьте, "
                "что служба Credential Manager запущена.")

    # ── Proxy string parser ──────────────────────────────────────────────────
def parse_proxy_string(s):
    s = s.strip()
    if not s:
        return None
    scheme = "HTTP"
    user, pwd, host, port = "", "", "", ""
    if "://" in s:
        proto, rest = s.split("://", 1)
        proto = proto.lower()
        if proto in ("socks5", "socks"):
            scheme = "SOCKS5"
        elif proto == "https":
            scheme = "HTTPS"
        else:
            scheme = "HTTP"
    else:
        rest = s
    if "@" in rest:
        userinfo, rest = rest.rsplit("@", 1)
        if ":" in userinfo:
            user, pwd = userinfo.split(":", 1)
        else:
            user = userinfo
    if ":" in rest:
        candidate = rest.rsplit(":", 1)
        try:
            int(candidate[1])
            host, port = candidate[0], candidate[1]
        except ValueError:
            if rest.count(":") >= 2:
                parts = rest.split(":")
                int_indices = [i for i, p in enumerate(parts) if p.isdigit()]
                if int_indices and int_indices[-1] > 0:
                    port_idx = int_indices[-1]
                    host = ":".join(parts[:port_idx])
                    port = parts[port_idx]
                    if port_idx + 1 < len(parts):
                        user = parts[port_idx + 1]
                    if port_idx + 2 < len(parts):
                        pwd = parts[port_idx + 2]
                else:
                    return None
            else:
                return None
    else:
        host = rest
    if not host or not port:
        return None
    try:
        int(port)
    except ValueError:
        return None
    auth = bool(user)
    return {"host": host, "port": port, "username": user, "password": pwd,
            "proxy_type": scheme, "auth": auth}

# ── Import / Export ──────────────────────────────────────────────────────
    def _export_profiles(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            title="Экспорт профилей"
        )
        if not path: return
        data = {
            "profiles": json.loads(json.dumps(self.cfg.get("profiles", []))),
            "exported": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        for p in data["profiles"]:
            if p.get("password"):
                p["password"] = _b64enc(p["password"])
                p["_enc"] = True
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            messagebox.showinfo("Готово", f"Профили экспортированы:\n{path}")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def _import_profiles(self):
        path = filedialog.askopenfilename(
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            title="Импорт профилей"
        )
        if not path: return
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            imported = data.get("profiles", [])
            if not imported:
                messagebox.showwarning("Пусто", "В файле нет профилей.")
                return
            # Merge with existing (append)
            existing_count = len(self.cfg.get("profiles", []))
            for p in imported:
                pw = p.get("password", "")
                if p.get("_enc"):
                    pw = _b64dec(pw)
                p_copy = {
                    "name": p.get("name", "Импорт"),
                    "host": p.get("host", ""),
                    "port": p.get("port", ""),
                    "proxy_type": p.get("proxy_type", "HTTP"),
                    "auth": p.get("auth", False),
                    "username": p.get("username", ""),
                    "password": pw,
                }
                self.cfg["profiles"].append(p_copy)
            save_config(self.cfg)
            self._reload_plist()
            self._update_profile_combo()
            msg = f"Импортировано {len(imported)} профилей."
            if existing_count > 0:
                msg += f"\nВсего профилей: {len(self.cfg['profiles'])}"
            messagebox.showinfo("Готово", msg)
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось импортировать:\n{e}")

    # ── Proxy toggle ─────────────────────────────────────────────────────────
    def _active_profile(self):
        idx = self.cfg.get("active_profile", 0)
        profiles = self.cfg.get("profiles", [])
        return profiles[min(idx, len(profiles)-1)] if profiles else {}

    def _toggle_proxy(self):
        p = self._active_profile()
        host, port = p.get("host","").strip(), p.get("port","").strip()
        if not host or not port:
            messagebox.showerror("Ошибка", "В активном профиле не указан хост или порт.\nПерейдите во вкладку «Профили».")
            return
        enabled, _ = get_proxy_state()
        ptype = p.get("proxy_type", "HTTP")
        new_state = not enabled
        dns_proxy = p.get("dns_via_proxy", False) and ptype == "SOCKS5" and HAS_SOCKS
        set_proxy(new_state, f"{host}:{port}", ptype, self.cfg.get("bypass_sites"))
        if new_state:
            if dns_proxy:
                self._patch_socket(host, port, p.get("username",""), p.get("password",""))
            self._start_traffic_tracking()
        else:
            self._restore_socket()
            self._stop_traffic_tracking()
        self._refresh_status()
        self._sync_tray()

    def _patch_socket(self, host, port, username="", password=""):
        try:
            socks.set_default_proxy(socks.SOCKS5, host, int(port),
                                    username=username or None,
                                    password=password or None)
            self._original_socket = socket.socket
            socket.socket = socks.socksocket
        except Exception:
            pass

    def _restore_socket(self):
        if hasattr(self, "_original_socket") and self._original_socket:
            try:
                socket.socket = self._original_socket
            except Exception:
                pass
            self._original_socket = None

    def _auto_test_proxy(self):
        p = self._active_profile()
        host, port = p.get("host","").strip(), p.get("port","").strip()
        if not host or not port:
            return
        enabled, _ = get_proxy_state()
        if not enabled:
            return
        def _run():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect((host, int(port)))
                s.close()
                ok = True
                msg = ""
            except Exception as e:
                ok = False
                msg = str(e)
            def _upd():
                if not ok:
                    pname = p.get("name", "—")
                    ptype = p.get("proxy_type", "HTTP")
                    self._show_notification(
                        title="Прокси недоступен",
                        msg=msg,
                        proxy=f"{pname}  [{ptype}]  {host}:{port}"
                    )
            self.after(500, _upd)
        threading.Thread(target=_run, daemon=True).start()

    def _show_notification(self, title, msg, proxy):
        for w in self.winfo_children():
            if isinstance(w, tk.Toplevel) and getattr(w, "_notif", False):
                w.destroy()
        win = tk.Toplevel(self)
        win._notif = True
        win.overrideredirect(True)
        win.configure(bg=self.BG)
        win.attributes("-topmost", True)
        win.resizable(False, False)

        self.update_idletasks()
        x = self.winfo_x() + self.winfo_width() + 8
        y = self.winfo_y()
        scr_w = self.winfo_screenwidth()
        if x + 340 > scr_w:
            x = self.winfo_x() + self.winfo_width() - 340
            y = self.winfo_y() + self.winfo_height() + 4

        win.geometry(f"340x180+{x}+{y}")

        # Card frame
        card = tk.Frame(win, bg=self.CARD, highlightbackground=self.RED_LT, highlightthickness=1)
        card.pack(fill="both", expand=True)

        # Header
        hdr = tk.Frame(card, bg=self.RED, height=32)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="✕  " + title, font=("Segoe UI", 10, "bold"),
                 fg="#fff", bg=self.RED).pack(side="left", padx=10)
        close_btn = tk.Label(hdr, text="✕", font=("Segoe UI", 10, "bold"),
                             fg="#fff", bg=self.RED, cursor="hand2")
        close_btn.pack(side="right", padx=8)
        close_btn.bind("<Button-1>", lambda e: win.destroy())

        # Body
        body = tk.Frame(card, bg=self.CARD, padx=12, pady=10)
        body.pack(fill="both", expand=True)

        tk.Label(body, text=proxy, font=("Segoe UI", 8),
                 fg=self.MUTED, bg=self.CARD, anchor="w").pack(fill="x")
        tk.Label(body, text=msg, font=("Segoe UI", 9),
                 fg=self.TEXT, bg=self.CARD, anchor="w", wraplength=300,
                 justify="left").pack(fill="both", expand=True, pady=(6, 0))

        btn_row = tk.Frame(card, bg=self.CARD)
        btn_row.pack(fill="x", padx=10, pady=(0, 8))
        tk.Button(btn_row, text="Понятно", font=("Segoe UI", 9),
                  bg=self.ACCENT, fg="#fff", relief="flat", bd=0,
                  padx=16, pady=4, cursor="hand2",
                  command=win.destroy).pack(side="right")

        self._notif_win = win
        self._notif_dismiss = win.after(10000, win.destroy)
        win.protocol("WM_DELETE_WINDOW", win.destroy)

    def _dismiss_notification(self):
        if hasattr(self, "_notif_dismiss") and self._notif_dismiss:
            try: self.after_cancel(self._notif_dismiss)
            except: pass
            self._notif_dismiss = None
        if hasattr(self, "_notif_win") and self._notif_win:
            try: self._notif_win.destroy()
            except: pass
            self._notif_win = None

    def _refresh_status(self):
        enabled, server = get_proxy_state()
        if enabled:
            self._start_pulse()
            self._status_lbl.config(text="ВКЛЮЧЁН", fg=self.GREEN_LT)
            self._server_lbl.config(text=f"→  {server}")
            self._draw_round_btn(True)
        else:
            self._stop_pulse()
            self._dot.config(fg=self.RED_LT)
            self._status_lbl.config(text="ОТКЛЮЧЁН", fg=self.RED_LT)
            self._server_lbl.config(text="")
            self._draw_round_btn(False)
        if self._overlay:
            self._sync_overlay_status()

    # ── Connection test ───────────────────────────────────────────────────────
    def _test_connection(self):
        p = self._active_profile()
        host, port = p.get("host","").strip(), p.get("port","").strip()
        if not host or not port:
            messagebox.showerror("Ошибка", "Хост или порт не указаны в активном профиле.")
            return
        enabled, _ = get_proxy_state()
        proxy_on = " [ПРОКСИ ВКЛЮЧЁН]" if enabled else ""
        self._test_lbl.config(text=f"⏳  Проверяю…{proxy_on}", fg=self.MUTED)
        self._test_btn.config(state="disabled")
        self._show_spinner()
        def _run():
            ok, msg, ms = test_connection(host, port, p.get("username",""), p.get("password",""),
                                           p.get("proxy_type", "HTTP"))
            def _upd():
                self._test_btn.config(state="normal")
                self._hide_spinner()
                if ok:
                    self._test_lbl.config(
                        text=f"✓  {msg}  •  {ms} мс", fg=self.GREEN_LT)
                else:
                    self._test_lbl.config(text=f"✕  {msg}", fg=self.RED_LT)
            self.after(0, _upd)
        threading.Thread(target=_run, daemon=True).start()

    # ── Hotkey ───────────────────────────────────────────────────────────────
    def _register_hotkey(self):
        if not HAS_KB: return
        if self._hotkey_registered:
            try: kb.unhook_all_hotkeys()
            except: pass
        hk = self.cfg.get("hotkey", "ctrl+shift+p")
        cycle_hk = self.cfg.get("cycle_profile_hk", "ctrl+shift+n")
        try:
            kb.add_hotkey(hk, lambda: self.after(0, self._toggle_proxy))
            kb.add_hotkey(cycle_hk, lambda: self.after(0, self._cycle_profile))
            profiles = self.cfg.get("profiles", [])
            for i, p in enumerate(profiles[:9]):
                idx = i
                khk = PROXY_HOTKEYS[i]
                kb.add_hotkey(khk, lambda idx=idx: self.after(0, self._quick_switch, idx))
            self._hotkey_registered = True
        except Exception as e:
            print(f"Hotkey error: {e}")

    def _cycle_profile(self):
        profiles = self.cfg.get("profiles", [])
        if not profiles: return
        cur = self.cfg.get("active_profile", 0)
        nxt = (cur + 1) % len(profiles)
        self.cfg["active_profile"] = nxt
        save_config(self.cfg)
        self._reload_plist()
        self._update_profile_combo()
        self._toggle_proxy()

    def _quick_switch(self, idx):
        if idx >= len(self.cfg.get("profiles", [])):
            return
        self.cfg["active_profile"] = idx
        save_config(self.cfg)
        self._reload_plist()
        self._update_profile_combo()
        self._toggle_proxy()

    def _apply_hotkey(self):
        hk = self._hk_var.get().strip().lower()
        if not hk: return
        self.cfg["hotkey"] = hk
        save_config(self.cfg)
        self._register_hotkey()
        messagebox.showinfo("Готово", f"Горячая клавиша установлена:\n{hk.upper()}")

    def _apply_cycle_hk(self):
        hk = self._cycle_hk_var.get().strip().lower()
        if not hk: return
        self.cfg["cycle_profile_hk"] = hk
        save_config(self.cfg)
        self._register_hotkey()
        messagebox.showinfo("Готово", f"Клавиша переключения профилей:\n{hk.upper()}")

    # ── Autostart ────────────────────────────────────────────────────────────
    def _toggle_autostart(self):
        try:
            set_autostart(self._autostart_var.get())
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    # ── Overlay settings ─────────────────────────────────────────────────────
    def _save_overlay_settings(self):
        self.cfg.setdefault("overlay", {}).update({
            "opacity":     self._ov_opacity.get(),
            "show_ping":   self._ov_show_ping.get(),
            "show_status": self._ov_show_status.get(),
            "show_server": self._ov_show_server.get(),
            "show_traffic": self._ov_show_traffic.get(),
            "show_profile": self._ov_show_profile.get(),
        })
        save_config(self.cfg)
        if self._overlay:
            self._destroy_overlay()
            self._overlay = self._build_overlay()
        messagebox.showinfo("Сохранено", "Настройки виджета применены.")

    # ── Overlay ──────────────────────────────────────────────────────────────
    def _build_overlay(self):
        ov_cfg = self.cfg.get("overlay", DEFAULT_CONFIG["overlay"])
        ov = tk.Toplevel(self)
        ov.overrideredirect(True)
        ov.attributes("-topmost", True)
        target_alpha = ov_cfg.get("opacity", 0.82)
        ov.attributes("-alpha", 0.0)
        bg = ov_cfg.get("bg_color", "#0a0c12")
        ov.configure(bg=bg)

        sw, sh = ov.winfo_screenwidth(), ov.winfo_screenheight()
        ow, oh = 220, 170
        ox = ov_cfg.get("x", -1)
        oy = ov_cfg.get("y", -1)
        if ox < 0 or oy < 0:
            ox, oy = sw - ow - 16, sh - oh - 50
        ov.geometry(f"{ow}x{oh}+{ox}+{oy}")

        # Drag
        ov._dx = ov._dy = 0
        def _start(e): ov._dx, ov._dy = e.x, e.y
        def _drag(e):
            nx, ny = ov.winfo_x()+e.x-ov._dx, ov.winfo_y()+e.y-ov._dy
            ov.geometry(f"+{nx}+{ny}")
            self.cfg.setdefault("overlay", {}).update({"x": nx, "y": ny})
        def _save_pos(e):
            nx, ny = ov.winfo_x(), ov.winfo_y()
            self.cfg.setdefault("overlay", {}).update({"x": nx, "y": ny})
            save_config(self.cfg)
        ov.bind("<ButtonPress-1>",   _start)
        ov.bind("<B1-Motion>",       _drag)
        ov.bind("<ButtonRelease-1>", _save_pos)
        ov.bind("<Double-Button-1>", lambda e: self._on_overlay_dblclick())

        # Right-click menu
        menu = tk.Menu(ov, tearoff=0, bg=self.CARD, fg=self.TEXT,
                       activebackground=self.ACCENT, font=("Segoe UI", 9))
        menu.add_command(label="⚙  Настройки виджета",
                         command=lambda: [self._on_overlay_dblclick(),
                                          self._switch_tab(2)])
        menu.add_separator()
        menu.add_command(label="✕  Закрыть виджет", command=self._destroy_overlay)
        menu.add_separator()
        menu.add_command(label="⏻  Выйти", command=self._on_quit)
        ov.bind("<Button-3>", lambda e: menu.tk_popup(e.x_root, e.y_root))

        ring = tk.Frame(ov, bg="#2a2d3e", highlightthickness=0)
        ring.pack(fill="both", expand=True, padx=0, pady=0)
        border = tk.Frame(ring, bg=bg, highlightthickness=0)
        border.pack(fill="both", expand=True, padx=1, pady=1)

        hdr = tk.Frame(border, bg=bg); hdr.pack(fill="x", padx=10, pady=(8,2))
        tk.Label(hdr, text="◈ NetShift", font=("Courier New", 8, "bold"),
                 fg=self.ACCENT, bg=bg).pack(side="left")
        tk.Label(hdr, text="2× развернуть", font=("Courier New", 6),
                 fg="#2a2d3e", bg=bg).pack(side="right")

        if ov_cfg.get("show_status", True):
            sr = tk.Frame(border, bg=bg); sr.pack(pady=(4,0))
            self._ov_dot = tk.Label(sr, text="●", font=("Arial", 14),
                                    bg=bg, fg=self.RED_LT)
            self._ov_dot.pack(side="left")
            self._ov_status = tk.Label(sr, text="ОТКЛЮЧЁН",
                                       font=("Courier New", 11, "bold"),
                                       fg=self.RED_LT, bg=bg)
            self._ov_status.pack(side="left", padx=(5,0))

        if ov_cfg.get("show_profile", True):
            self._ov_profile = tk.Label(border, text="",
                                        font=("Courier New", 8),
                                        fg=self.PURPLE, bg=bg)
            self._ov_profile.pack(pady=(2,0))

        if ov_cfg.get("show_server", False):
            self._ov_server = tk.Label(border, text="",
                                       font=("Courier New", 7), fg="#64748b", bg=bg)
            self._ov_server.pack()

        if ov_cfg.get("show_ping", True):
            pr = tk.Frame(border, bg=bg); pr.pack(pady=(4,0))
            tk.Label(pr, text="ping", font=("Courier New", 7),
                     fg="#2a2d3e", bg=bg).pack(side="left")
            self._ov_ping = tk.Label(pr, textvariable=self._ping_val,
                                     font=("Courier New", 9, "bold"),
                                     fg=self._ping_color, bg=bg)
            self._ov_ping.pack(side="left", padx=(6,0))

        if ov_cfg.get("show_traffic", True) and HAS_PSUTIL:
            tf = tk.Frame(border, bg=bg); tf.pack(pady=(4,0))
            tk.Label(tf, text="▼", font=("Courier New", 7),
                     fg=self.YELLOW, bg=bg).pack(side="left")
            self._ov_rx = tk.Label(tf, text="0 B", font=("Courier New", 8),
                                   fg=self.GREEN_LT, bg=bg)
            self._ov_rx.pack(side="left", padx=(4,0))
            tk.Label(tf, text="▲", font=("Courier New", 7),
                     fg=self.ACCENT, bg=bg).pack(side="left", padx=(8,0))
            self._ov_tx = tk.Label(tf, text="0 B", font=("Courier New", 8),
                                   fg=self.GREEN_LT, bg=bg)
            self._ov_tx.pack(side="left", padx=(4,0))

        self._overlay = ov
        self._sync_overlay_status()
        self._schedule_overlay_refresh()
        threading.Thread(target=self._force_ping_update, daemon=True).start()
        # Fade in overlay
        self._fade_in_overlay(ov, target_alpha)
        return ov

    def _fade_in_overlay(self, ov, target, step=0):
        try:
            a = min(step * 0.1, target)
            ov.attributes("-alpha", a)
            if a < target:
                ov.after(30, lambda: self._fade_in_overlay(ov, target, step+1))
        except: pass

    def _fade_in_window(self, step=0):
        try:
            a = min(step * 0.12, 1.0)
            self.attributes("-alpha", a)
            if a < 1.0:
                self.after(20, lambda: self._fade_in_window(step+1))
        except: pass

    def _sync_overlay_status(self):
        if not self._overlay: return
        enabled, server = get_proxy_state()
        ov_cfg = self.cfg.get("overlay", DEFAULT_CONFIG["overlay"])
        try:
            if hasattr(self, "_ov_dot"):
                c = self.GREEN_LT if enabled else self.RED_LT
                self._ov_dot.config(fg=c)
            if hasattr(self, "_ov_status"):
                t = "ВКЛЮЧЁН" if enabled else "ОТКЛЮЧЁН"
                c = self.GREEN_LT if enabled else self.RED_LT
                self._ov_status.config(text=t, fg=c)
            if hasattr(self, "_ov_profile") and ov_cfg.get("show_profile"):
                p = self._active_profile()
                pname = p.get("name", "—") if p else "—"
                self._ov_profile.config(text=f"◈ {pname}")
            if hasattr(self, "_ov_server") and ov_cfg.get("show_server"):
                self._ov_server.config(text=server if enabled else "")
        except: pass
        self._sync_overlay_traffic()

    def _sync_overlay_traffic(self):
        if not self._overlay or not HAS_PSUTIL:
            return
        try:
            if hasattr(self, "_ov_rx"):
                rx = self.cfg["traffic"].get("session_rx", 0)
                self._ov_rx.config(text=self._format_bytes(rx))
            if hasattr(self, "_ov_tx"):
                tx = self.cfg["traffic"].get("session_tx", 0)
                self._ov_tx.config(text=self._format_bytes(tx))
        except: pass

    def _schedule_overlay_refresh(self):
        if not self._overlay: return
        self._sync_overlay_status()
        try: self._overlay.after(2000, self._schedule_overlay_refresh)
        except: pass

    def _on_overlay_dblclick(self):
        self._destroy_overlay()
        self.deiconify()
        self.state("normal")

    def _destroy_overlay(self):
        if self._overlay:
            try: self._overlay.destroy()
            except: pass
            self._overlay = None

    # ── Minimize / Restore ───────────────────────────────────────────────────
    def _on_minimize(self, _=None):
        if self._minimizing:
            return
        self._minimizing = True
        try:
            if self.state() == "iconic" and not self._overlay:
                self.withdraw()
                self._build_overlay()
        finally:
            self._minimizing = False

    def _on_restore(self, _=None):
        if self._overlay:
            self._destroy_overlay()

    # ── Ping loop ────────────────────────────────────────────────────────────
    def _start_ping_loop(self):
        def _loop():
            while self._ping_running:
                ms = measure_ping()
                if ms is None:
                    txt, color = "недоступно", self.RED_LT
                else:
                    txt = f"{ms} мс"
                    color = (self.GREEN_LT if ms < 80
                             else self.YELLOW if ms < 200
                             else self.RED_LT)
                self._ping_color = color
                self.after(0, self._apply_ping, txt, color)
                time.sleep(5)
        threading.Thread(target=_loop, daemon=True).start()

    def _force_ping_update(self):
        ms = measure_ping()
        if ms is None:
            txt, color = "недоступно", self.RED_LT
        else:
            txt = f"{ms} мс"
            color = self.GREEN_LT if ms < 80 else self.YELLOW if ms < 200 else self.RED_LT
        self._ping_color = color
        self.after(0, self._apply_ping, txt, color)

    def _apply_ping(self, txt, color):
        self._ping_val.set(txt)
        try: self._ping_lbl.config(fg=color)
        except: pass
        try:
            if self._overlay and hasattr(self, "_ov_ping"):
                self._ov_ping.config(fg=color)
        except: pass

    # ── Tray ─────────────────────────────────────────────────────────────────
    def _start_tray(self):
        if not HAS_TRAY: return
        try:
            def _toggle_action(icon, item):
                self.after(0, self._toggle_proxy)
            def _show_action(icon, item):
                self.after(0, self._on_overlay_dblclick)
            def _quit_action(icon, item):
                icon.stop()
                self.after(0, self._on_quit)

            img = make_tray_icon((88, 166, 255))
            self._tray = pystray.Icon(
                APP_NAME, img, APP_NAME,
                menu=pystray.Menu(
                    pystray.MenuItem("Показать", _show_action, default=True),
                    pystray.MenuItem("Вкл/Выкл прокси", _toggle_action),
                    pystray.Menu.SEPARATOR,
                    pystray.MenuItem("Выйти", _quit_action),
                )
            )
            self._tray.run()
        except Exception as e:
            print(f"Tray error: {e}")

    def _sync_tray(self):
        if not HAS_TRAY or not self._tray: return
        enabled, _ = get_proxy_state()
        color = (46, 160, 67) if enabled else (218, 54, 51)
        try: self._tray.icon = make_tray_icon(color)
        except: pass

    # ── Close / Quit ─────────────────────────────────────────────────────────
    def _on_close(self):
        self._destroy_overlay()
        self._dismiss_notification()
        self.withdraw()

    def _on_quit(self):
        self._ping_running = False
        self._destroy_overlay()
        if self._tray:
            try: self._tray.stop()
            except: pass
        try:
            if HAS_KB: kb.unhook_all_hotkeys()
        except: pass
        self.destroy()


# ── Entry ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    if not is_admin():
        elevate()
    app = App()
    app.mainloop()
