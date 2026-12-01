# cython: language_level=3, boundscheck=False, embedsignature=False
"""
Plendes Telegram Userbot — Hardened & Feature-Rich Core (Compiled Cython .so).
Runs strictly from in-memory StringSession decrypted by vault.so (zero plaintext .session on disk).
"""
import os
import hmac
import getpass
import hashlib
import secrets
import io
import re
import ast
import sys
import json
import time
import math
import base64
import socket
import asyncio
import operator
import platform
import warnings
import subprocess
import urllib.parse
from datetime import datetime

import psutil
import aiohttp
from dotenv import load_dotenv
from telethon import TelegramClient, events, functions
from telethon.sessions import StringSession
from telethon.tl import types

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:
    Image = None

import vault

warnings.filterwarnings("ignore", category=DeprecationWarning)

BASE_DIR = vault.LOCKED_BASE_DIR
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
load_dotenv(os.path.join(BASE_DIR, ".env"))

IMAGE_INFO = os.path.join(DATA_DIR, "i.jpeg")
DB_AFK = os.path.join(DATA_DIR, "afk_logs.json")
DB_WHITE = os.path.join(DATA_DIR, "pm_whitelist.json")
DB_SPAM = os.path.join(DATA_DIR, "spam_tracker.json")
DB_CFG = os.path.join(DATA_DIR, "config.json")

GEMINI_KEYS = [k.strip() for k in (os.getenv("GEMINI_KEYS") or "").split(",") if k.strip()]
MODEL_NAME = (os.getenv("MODEL_NAME") or "gemini-3.5-flash-lite").strip()
GROQ_KEY = (os.getenv("GROQ_KEY") or "").strip()
GROQ_MODEL = (os.getenv("GROQ_MODEL") or "llama-3.3-70b-versatile").strip()

_GEMINI_FALLBACKS = [
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.0-flash",
]
DEFAULT_AI_STYLE = "Gaya ngomong santai, natural, pake lo/gue, padat & nggak kaku."
_START_TIME = time.time()
TEMP_MUTE = {}

def _load_json(p, as_set=False, default=None):
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                d = json.load(f)
            if as_set:
                return set(int(x) for x in d)
            return d
        except Exception:
            pass
    if as_set:
        return set()
    return {} if default is None else dict(default)


def _save_json(p, d):
    try:
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(list(d) if isinstance(d, set) else d, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    except Exception:
        pass


whitelist_pm = _load_json(DB_WHITE, as_set=True)
afk_data = _load_json(DB_AFK, as_set=False)
spam_tracker = _load_json(DB_SPAM, as_set=False)
ubot_cfg = _load_json(
    DB_CFG,
    as_set=False,
    default={"pmguard": True, "ai_style": "", "ghost": False, "max_pm_warns": 5},
)


def _fmt_dur(seconds):
    diff = max(0, int(seconds))
    if diff < 60:
        return f"{diff} detik"
    m = diff // 60
    if m < 60:
        return f"{m} menit"
    h = m // 60
    m = m % 60
    if h < 24:
        return f"{h} jam {m} menit"
    d = h // 24
    h = h % 24
    return f"{d} hari {h} jam"


_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}
_FUNCS = {
    "sqrt": math.sqrt, "sin": math.sin, "cos": math.cos, "tan": math.tan,
    "log": math.log, "log10": math.log10, "abs": abs, "round": round,
    "pi": math.pi, "e": math.e,
}


def _safe_calc(expr: str):
    node = ast.parse(expr.strip(), mode="eval").body
    def _eval(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
            return n.value
        if isinstance(n, ast.Name) and n.id in _FUNCS and isinstance(_FUNCS[n.id], (int, float)):
            return _FUNCS[n.id]
        if isinstance(n, ast.UnaryOp) and type(n.op) in _OPS:
            return _OPS[type(n.op)](_eval(n.operand))
        if isinstance(n, ast.BinOp) and type(n.op) in _OPS:
            if isinstance(n.op, ast.Pow):
                right = _eval(n.right)
                if abs(right) > 1000:
                    raise ValueError("Pangkat terlalu besar")
                return _OPS[type(n.op)](_eval(n.left), right)
            return _OPS[type(n.op)](_eval(n.left), _eval(n.right))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in _FUNCS:
            fn = _FUNCS[n.func.id]
            if callable(fn):
                return fn(*[_eval(a) for a in n.args])
        raise ValueError("Ekspresi matematika tidak didukung.")
    return _eval(node)


_HTTP_SESS = None


def _get_http():
    global _HTTP_SESS
    if _HTTP_SESS is None or _HTTP_SESS.closed:
        conn = aiohttp.TCPConnector(family=socket.AF_INET, limit=16, keepalive_timeout=60)
        _HTTP_SESS = aiohttp.ClientSession(connector=conn)
    return _HTTP_SESS


async def _ask_gemini(prompt: str, image_bytes: bytes = None) -> str:
    if not GEMINI_KEYS:
        return "❌ `GEMINI_KEYS` belum diisi di `.env`."
    style = ubot_cfg.get("ai_style") or DEFAULT_AI_STYLE
    parts = [{"text": prompt}]
    if image_bytes and len(image_bytes) <= 15 * 1024 * 1024:
        parts.append({"inlineData": {"mimeType": "image/jpeg", "data": base64.b64encode(image_bytes).decode("ascii")}})
    payload = {
        "systemInstruction": {"parts": [{"text": f"Jawab ringkas, cerdas, dan natural di Telegram. Gaya: {style}"}]},
        "contents": [{"role": "user", "parts": parts}],
        "generationConfig": {"maxOutputTokens": 3072, "temperature": 0.7},
    }
    sess = _get_http()
    models = [MODEL_NAME] + [m for m in _GEMINI_FALLBACKS if m != MODEL_NAME]
    last_err = "Gemini tidak merespons."
    for m_id in models:
        for key in GEMINI_KEYS:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{m_id}:generateContent?key={key}"
            try:
                async with sess.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=45)) as r:
                    if r.status == 200:
                        js = await r.json()
                        ps = (js.get("candidates") or [{}])[0].get("content", {}).get("parts") or []
                        txt = "".join(p.get("text", "") for p in ps if isinstance(p, dict)).strip()
                        if txt:
                            return txt
                    else:
                        last_err = f"HTTP {r.status}"
            except Exception as e:
                last_err = str(e)[:120]
    return f"❌ Gemini gagal: `{last_err}`"


async def _ask_groq(prompt: str) -> str:
    if not GROQ_KEY:
        return "❌ `GROQ_KEY` belum diisi di `.env`."
    style = ubot_cfg.get("ai_style") or DEFAULT_AI_STYLE
    sess = _get_http()
    try:
        async with sess.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {GROQ_KEY}", "Content-Type": "application/json"},
            json={
                "model": GROQ_MODEL,
                "messages": [
                    {"role": "system", "content": f"Jawab ringkas, cerdas, dan natural. Gaya: {style}"},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.7,
                "max_tokens": 2048,
            },
            timeout=aiohttp.ClientTimeout(total=30),
        ) as r:
            if r.status == 200:
                js = await r.json()
                txt = ((js.get("choices") or [{}])[0].get("message") or {}).get("content", "").strip()
                if txt:
                    return txt
            return f"❌ Groq HTTP {r.status}"
    except Exception as e:
        return f"❌ Groq error: `{str(e)[:120]}`"


async def _translate_text(text: str, target_lang: str = "id") -> str:
    sess = _get_http()
    url = f"https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl={urllib.parse.quote(target_lang)}&dt=t&q={urllib.parse.quote(text[:3000])}"
    async with sess.get(url, timeout=aiohttp.ClientTimeout(total=10)) as r:
        if r.status != 200:
            raise RuntimeError(f"Translate HTTP {r.status}")
        data = await r.json(content_type=None)
    translated = "".join(seg[0] for seg in data[0] if isinstance(seg, list) and seg and seg[0])
    src_lang = data[2] if len(data) > 2 else "auto"
    return f"🌐 **Translate (`{src_lang}` → `{target_lang}`):**\n{translated}"


BG_MAIN = (20, 19, 23)
CARD_BG = (32, 31, 38)
TEXT_TITLE = (230, 224, 233)
TEXT_BODY = (202, 196, 208)
TEXT_MUTED = (147, 143, 153)
BAR_BG = (54, 52, 59)
ACCENT_BLUE = (168, 199, 250)
ACCENT_GREEN = (155, 214, 124)
ACCENT_RED = (240, 128, 128)
ACCENT_PURPLE = (200, 170, 240)
ACCENT_YELLOW = (240, 200, 120)
PLACEHOLDER_BG = (44, 42, 50)
FONT_DIR = "/usr/share/fonts/truetype/dejavu/"


def _human_bytes(n):
    try:
        f = float(n)
    except Exception:
        return "N/A"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if f < 1024 or unit == "TB":
            return f"{f:.1f}{unit}"
        f /= 1024.0
    return f"{f:.1f}B"


def _clamp_pct(x):
    try:
        val = float(x)
    except Exception:
        return 0.0
    return max(0.0, min(100.0, val))


def _draw_rr(draw, xy, radius, fill=None, outline=None, width=1):
    x0, y0, x1, y1 = xy
    try:
        draw.rounded_rectangle([x0, y0, x1, y1], radius=radius, fill=fill, outline=outline, width=width)
    except Exception:
        draw.rectangle([x0, y0, x1, y1], fill=fill, outline=outline, width=width)


def _draw_bar(draw, x, y, w, h, pct, bg, fg, radius=None):
    pct = _clamp_pct(pct)
    radius = radius if radius is not None else h // 2
    _draw_rr(draw, (x, y, x + w, y + h), radius, fill=bg)
    fill_w = int(round(w * (pct / 100.0)))
    if fill_w > 0:
        fill_w = max(fill_w, radius * 2)
        _draw_rr(draw, (x, y, x + min(fill_w, w), y + h), radius, fill=fg)


def _draw_hdr(draw, x, y, title, font, color, dot_color):
    r = 6
    draw.ellipse([x, y + 8, x + r * 2, y + 8 + r * 2], fill=dot_color)
    draw.text((x + r * 2 + 12, y), title, font=font, fill=color)


def _fit_cover(img, tw, th):
    sw, sh = img.size
    sr, tr = sw / sh, tw / th
    if sr > tr:
        nh = th; nw = int(nh * sr)
    else:
        nw = tw; nh = int(nw / sr)
    img = img.resize((nw, nh), Image.LANCZOS)
    return img.crop(((nw - tw) // 2, (nh - th) // 2, (nw + tw) // 2, (nh + th) // 2))


def _paste_avatar(canvas, image_path, x, y, w, h, radius=16):
    box_img = Image.new("RGB", (w, h), PLACEHOLDER_BG)
    try:
        avatar = Image.open(image_path).convert("RGB")
        box_img = _fit_cover(avatar, w, h)
    except Exception:
        bdraw = ImageDraw.Draw(box_img)
        _draw_rr(bdraw, (0, 0, w - 1, h - 1), radius, outline=ACCENT_RED, width=2)
        f_small = ImageFont.truetype(FONT_DIR + "DejaVuSans-Bold.ttf", 13)
        text = "IMAGE\nNOT FOUND"
        bbox = bdraw.multiline_textbbox((0, 0), text, font=f_small, align="center", spacing=6)
        tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
        bdraw.multiline_text(((w - tw) / 2, (h - th) / 2), text, font=f_small, fill=ACCENT_RED, align="center", spacing=6)
    mask = Image.new("L", (w, h), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, w, h], radius=radius, fill=255)
    canvas.paste(box_img, (x, y), mask)


def _render_dashboard(stats, net_speed, avatar_path):
    width = 1920
    row_h = [320, 340, 300]
    margin, gap, title_h = 40, 24, 90

    img = Image.new("RGB", (width, margin + title_h + sum(row_h) + gap * 2 + margin), BG_MAIN)
    draw = ImageDraw.Draw(img)

    f_title = ImageFont.truetype(FONT_DIR + "DejaVuSans-Bold.ttf", 40)
    f_head = ImageFont.truetype(FONT_DIR + "DejaVuSans-Bold.ttf", 26)
    f_body = ImageFont.truetype(FONT_DIR + "DejaVuSans.ttf", 20)
    f_body_b = ImageFont.truetype(FONT_DIR + "DejaVuSans-Bold.ttf", 20)

    draw.text((margin, margin), "System Stats", font=f_title, fill=TEXT_TITLE)
    draw.text((margin + 2, margin + 52), "Raffzz Userbot Dashboard", font=f_body, fill=TEXT_MUTED)

    col_w = (width - margin * 2 - gap) // 2
    l_x, r_x = margin, margin + col_w + gap
    y0 = margin + title_h
    row_y = [y0]
    for h in row_h[:-1]:
        row_y.append(row_y[-1] + h + gap)

    cards = {}
    for ri, ry in enumerate(row_y):
        cards[(ri, 0)] = (l_x, ry, l_x + col_w, ry + row_h[ri])
        cards[(ri, 1)] = (r_x, ry, r_x + col_w, ry + row_h[ri])
    for rect in cards.values():
        _draw_rr(draw, rect, 22, fill=CARD_BG)

    PAD = 28

    # ---- CPU ----
    x0, y0c, x1, y1c = cards[(0, 0)]
    _draw_hdr(draw, x0 + PAD, y0c + PAD, "CPU", f_head, TEXT_TITLE, ACCENT_BLUE)
    draw.text((x0 + PAD, y0c + PAD + 50), f"Cores : {stats['cpu']['cores']}", font=f_body, fill=TEXT_MUTED)
    draw.text((x0 + PAD, y0c + PAD + 82), f"Freq  : {stats['cpu']['freq']}", font=f_body, fill=TEXT_MUTED)
    _draw_bar(draw, x0 + PAD, y0c + PAD + 140, col_w - PAD * 2, 18, stats['cpu']['load'], BAR_BG, ACCENT_BLUE)
    draw.text((x0 + PAD, y0c + PAD + 168), f"Load: {stats['cpu']['load']:.1f}%", font=f_body, fill=TEXT_BODY)

    # ---- MEMORY ----
    x0, y0c, x1, y1c = cards[(0, 1)]
    _draw_hdr(draw, x0 + PAD, y0c + PAD, "MEMORY", f_head, TEXT_TITLE, ACCENT_GREEN)
    ram = stats["ram"]
    draw.text((x0 + PAD, y0c + PAD + 50), f"RAM : {_human_bytes(ram['used'])} / {_human_bytes(ram['total'])}", font=f_body, fill=TEXT_BODY)
    _draw_bar(draw, x0 + PAD, y0c + PAD + 86, col_w - PAD * 2, 16, ram['pct'], BAR_BG, ACCENT_GREEN)
    swap = stats["swap"]
    draw.text((x0 + PAD, y0c + PAD + 136), f"SWAP: {_human_bytes(swap['used'])} / {_human_bytes(swap['total'])}", font=f_body, fill=TEXT_BODY)
    _draw_bar(draw, x0 + PAD, y0c + PAD + 172, col_w - PAD * 2, 16, swap['pct'], BAR_BG, ACCENT_GREEN)

    # ---- SYSTEM INFO ----
    x0, y0c, x1, y1c = cards[(1, 0)]
    _draw_hdr(draw, x0 + PAD, y0c + PAD, "System Info", f_head, TEXT_TITLE, ACCENT_BLUE)
    sysi = stats["sys"]
    fields = [("CPU", sysi['cpu']), ("OS", sysi['os']), ("Host", sysi['hostname']), ("Host OS", sysi['host_os']), ("Uptime", sysi['uptime'])]
    fy = y0c + PAD + 52
    for label, val in fields:
        draw.text((x0 + PAD, fy), f"{label} :", font=f_body_b, fill=TEXT_MUTED)
        draw.text((x0 + PAD + 130, fy), str(val)[:44], font=f_body, fill=TEXT_BODY)
        fy += 40

    # ---- USER INFORMATION ----
    x0, y0c, x1, y1c = cards[(1, 1)]
    _draw_hdr(draw, x0 + PAD, y0c + PAD, "User Information", f_head, TEXT_TITLE, ACCENT_PURPLE)
    user = stats["user"]
    draw.text((x0 + PAD, y0c + PAD + 52), "Username :", font=f_body_b, fill=TEXT_MUTED)
    draw.text((x0 + PAD + 150, y0c + PAD + 52), user['username'], font=f_body, fill=TEXT_BODY)
    draw.text((x0 + PAD, y0c + PAD + 92), "User ID  :", font=f_body_b, fill=TEXT_MUTED)
    draw.text((x0 + PAD + 150, y0c + PAD + 92), str(user['id']), font=f_body, fill=TEXT_BODY)
    avatar_size = row_h[1] - PAD * 2
    _paste_avatar(img, avatar_path, x1 - PAD - avatar_size, y0c + PAD, avatar_size, avatar_size, radius=16)

    # ---- DISK INFO ----
    x0, y0c, x1, y1c = cards[(2, 0)]
    _draw_hdr(draw, x0 + PAD, y0c + PAD, "Disk Info", f_head, TEXT_TITLE, ACCENT_GREEN)
    disk = stats["disk"]
    draw.text((x0 + PAD, y0c + PAD + 52), f"Total : {disk['total']:.1f} GB", font=f_body, fill=TEXT_MUTED)
    draw.text((x0 + PAD, y0c + PAD + 84), f"Used  : {disk['used']:.1f} GB", font=f_body, fill=TEXT_MUTED)
    draw.text((x0 + PAD, y0c + PAD + 116), f"Free  : {disk['free']:.1f} GB", font=f_body, fill=TEXT_MUTED)
    _draw_bar(draw, x0 + PAD, y0c + PAD + 168, col_w - PAD * 2, 18, disk['pct'], BAR_BG, ACCENT_GREEN)
    draw.text((x0 + PAD, y0c + PAD + 196), f"Usage: {disk['pct']:.1f}%", font=f_body, fill=TEXT_BODY)

    # ---- NETWORK TRAFFIC ----
    x0, y0c, x1, y1c = cards[(2, 1)]
    _draw_hdr(draw, x0 + PAD, y0c + PAD, "Network Traffic", f_head, TEXT_TITLE, ACCENT_YELLOW)
    draw.text((x0 + PAD, y0c + PAD + 56), f"↓ Download : {_human_bytes(net_speed['rxps'])}/s", font=f_body, fill=TEXT_BODY)
    draw.text((x0 + PAD, y0c + PAD + 96), f"↑ Upload   : {_human_bytes(net_speed['txps'])}/s", font=f_body, fill=TEXT_BODY)
    draw.text((x0 + PAD, y0c + PAD + 148), f"Total RX : {_human_bytes(net_speed['total_rx'])}", font=f_body, fill=TEXT_MUTED)
    draw.text((x0 + PAD, y0c + PAD + 180), f"Total TX : {_human_bytes(net_speed['total_tx'])}", font=f_body, fill=TEXT_MUTED)

    bio = io.BytesIO()
    bio.name = "info.png"
    img.save(bio, "PNG")
    bio.seek(0)
    return bio


def _clean_text(s):
    if not isinstance(s, str):
        return s
    return "".join(c for c in s if c.isprintable()).strip()


async def _collect_stats(me):
    svmem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disk = psutil.disk_usage("/")
    try:
        distro = subprocess.check_output("lsb_release -ds 2>/dev/null", shell=True).decode().strip().replace('"', "")
    except Exception:
        distro = f"{platform.system()} {platform.release()}"
    host_os = "Unknown / Gembok Rapat"
    try:
        build_prop = subprocess.check_output("cat /system/build.prop 2>/dev/null", shell=True).decode()
        host_ver = re.search(r"ro\.axion\.version=(.+)", build_prop)
        if host_ver:
            host_os = host_ver.group(1).strip()
        else:
            android_ver = re.search(r"ro\.build\.version\.release=(.+)", build_prop)
            if android_ver:
                host_os = f"Android {android_ver.group(1).strip()}"
    except Exception:
        host_os = "Not Detected (Akses Root/Chroot Ditolak)"
    try:
        with open("/sys/firmware/devicetree/base/model", "r") as f:
            cpu_model = f.read().replace("\x00", "").strip()
    except Exception:
        try:
            with open("/sys/devices/soc0/machine", "r") as f:
                cpu_model = f.read().replace("\x00", "").strip()
        except Exception:
            try:
                cpu_model = subprocess.check_output("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2", shell=True).decode().strip()
                if not cpu_model:
                    raise Exception()
            except Exception:
                try:
                    cpu_model = subprocess.check_output("grep -m1 'Hardware' /proc/cpuinfo | cut -d: -f2", shell=True).decode().strip()
                    if not cpu_model:
                        raise Exception()
                except Exception:
                    cpu_model = platform.processor() or "Unknown CPU"
    try:
        p = await asyncio.create_subprocess_shell("uptime -p", stdout=asyncio.subprocess.PIPE)
        out, _ = await p.communicate()
        up = out.decode().replace("up ", "").strip()
    except Exception:
        up = "Unknown"
    try:
        freq = psutil.cpu_freq()
        freq_str = f"{freq.current:.0f} MHz" if freq and getattr(freq, "current", None) else "N/A"
    except Exception:
        freq_str = "N/A"
    return {
        "cpu": {"cores": os.cpu_count() or 1, "freq": freq_str, "load": psutil.cpu_percent(interval=0.5), "model": _clean_text(cpu_model)},
        "ram": {"total": svmem.total, "used": svmem.used, "pct": svmem.percent},
        "swap": {"total": swap.total, "used": swap.used, "pct": swap.percent},
        "disk": {"total": disk.total / (1024**3), "used": disk.used / (1024**3), "free": disk.free / (1024**3), "pct": disk.percent},
        "sys": {"cpu": _clean_text(cpu_model), "os": _clean_text(distro), "hostname": _clean_text(platform.node()), "host_os": _clean_text(host_os), "uptime": _clean_text(up)},
        "user": {"username": f"@{me.username}" if getattr(me, "username", None) else (me.first_name or "User"), "id": me.id},
    }


HELP_TEXT = """🚀 **HARDENED TELEGRAM USERBOT**

**🛡️ SISTEM & KEAMANAN**
• `.info` — Dashboard telemetry HD + status vault
• `.ping` — Cek latency & uptime
• `.speedtest` — Tes kecepatan internet VPS
• `.secstatus` — Cek kunci enkripsi AES-256-GCM & anti-copy lock
• `.restart` — Muat ulang userbot

**💤 AFK & PM GUARD**
• `.afk [alasan]` — Aktifkan mode AFK (auto-off saat kamu chat)
• `.pmguard on|off` — Nyalakan/matikan anti-spam PM (5 strike = block)
• `.approve` / `.disapprove` — Whitelist / hapus whitelist PM
• `.list` — Lihat daftar whitelist PM & pengaturan

**🤖 AI SUITE**
• `.aigm <tanya>` — Tanya Gemini AI (support reply teks & foto!)
• `.aigr <tanya>` — Tanya Groq AI (super cepat)
• `.setstyle <gaya|reset>` — Atur gaya bahasa AI
• `.statusai` — Cek style & koneksi AI

**🧰 UTILITAS HARIAN**
• `.id` — Cek ID user, chat, DC, & reply
• `.save` — Simpan pesan/media (termasuk view-once/restricted) ke Saved Messages
• `.tr [lang] [teks]` — Translate cepat (default `id`, bisa reply pesan)
• `.calc <ekspresi>` — Kalkulator cepat (mis. `.calc (125*4)+sqrt(144)`)
• `.del` — Hapus pesan yang di-reply + perintahmu
• `.purge [jumlah]` — Hapus massal dari pesan yang di-reply / N pesanmu
• `.tagall [pesan]` — Mention anggota grup secara bertahap

**🔨 MODERASI GRUP**
• `.ban` • `.unban` • `.kick` • `.mute [menit]` • `.unmute`
• `.pin` • `.unpin` • `.promote [title]` • `.demote` • `.add`"""


def _register_handlers(client: TelegramClient):
    @client.on(events.NewMessage(incoming=True))
    async def handler_incoming(event):
        if not event.sender_id:
            return
        me = await client.get_me()
        sid = int(event.sender_id)
        if sid == me.id:
            return
        sid_s, mid_s = str(sid), str(me.id)
        is_white = sid in whitelist_pm
        is_muted = sid in TEMP_MUTE and time.time() < TEMP_MUTE[sid]
        pm_on = bool(ubot_cfg.get("pmguard", True))
        max_w = int(ubot_cfg.get("max_pm_warns", 5))

        if mid_s in afk_data:
            reason = afk_data[mid_s].get("reason", "YNDTKTS")
            dur = _fmt_dur(time.time() - afk_data[mid_s].get("since", time.time()))
            if event.is_private:
                if is_white or not pm_on:
                    return await event.reply(f"💤 **Bentar yaa lagi AFK — Alasan:** {reason}\n⏳ `(Sejak {dur} yang lalu)`")
                c = int(spam_tracker.get(sid_s, 0)) + 1
                spam_tracker[sid_s] = c
                _save_json(DB_SPAM, spam_tracker)
                if c >= max_w:
                    await event.reply("🚫 **Limit spam PM tercapai. Lo diblock.**")
                    return await client(functions.contacts.BlockRequest(id=sid))
                if not is_muted:
                    return await event.reply(
                        f"🙏 **PM belum di-approve, tunggu dibalas ya.**\n"
                        f"💤 **AFK:** {reason} `(Sejak {dur})` — **({c}/{max_w})**"
                    )
            else:
                is_rep_me = False
                if event.is_reply:
                    rep = await event.get_reply_message()
                    if rep and rep.sender_id == me.id:
                        is_rep_me = True
                if event.mentioned or is_rep_me:
                    return await event.reply(f"💤 **Bentar yaa lagi AFK — Alasan:** {reason}\n⏳ `(Sejak {dur} yang lalu)`")
        elif event.is_private and pm_on and not is_white:
            sender = await event.get_sender()
            if getattr(sender, "bot", False) or sid == 777000:
                return
            c = int(spam_tracker.get(sid_s, 0)) + 1
            spam_tracker[sid_s] = c
            _save_json(DB_SPAM, spam_tracker)
            if c >= max_w:
                await event.reply("🚫 **Limit chat PM tercapai. Lo diblock.**")
                return await client(functions.contacts.BlockRequest(id=sid))
            if not is_muted:
                return await event.reply(f"🙏 **Minta approve dulu kalo mau bebas chat.**\n⏳ **Status: {c}/{max_w} sebelum auto-block.**")

    @client.on(events.NewMessage(outgoing=True))
    async def handler_outgoing(event):
        txt = (event.raw_text or "").strip()
        me = await client.get_me()
        mid_s = str(me.id)
        t_l = txt.lower()

        if event.is_private and not txt.startswith("."):
            TEMP_MUTE[event.chat_id] = time.time() + 300
            if str(event.chat_id) in spam_tracker:
                spam_tracker[str(event.chat_id)] = 0
                _save_json(DB_SPAM, spam_tracker)

        if mid_s in afk_data and not t_l.startswith(".afk"):
            reason = afk_data[mid_s].get("reason", "YNDTKTS")
            dur = _fmt_dur(time.time() - afk_data[mid_s].get("since", time.time()))
            del afk_data[mid_s]
            _save_json(DB_AFK, afk_data)
            await event.respond(f"✨ **I'm back!**\n⏳ `(AFK selama {dur} — Alasan: {reason})`")

        if not txt.startswith("."):
            return

        parts = txt.split(None, 1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd == ".help":
            return await event.edit(HELP_TEXT)

        if cmd == ".ping":
            t0 = time.perf_counter()
            await event.edit("`Pinging...`")
            ms = (time.perf_counter() - t0) * 1000.0
            return await event.edit(f"🏓 **Pong!**\n🚀 Latency: `{ms:.2f} ms`\n⏱️ Uptime: `{_fmt_dur(time.time() - _START_TIME)}`")

        if cmd == ".secstatus":
            st = vault.get_vault_status()
            v = st.get("vault") or {}
            msg = (
                "🛡️ **STATUS KEAMANAN USERBOT**\n\n"
                f"• **Binary Mode:** `{'Compiled Cython (.so)' if st['binary_compiled'] else 'Source'}`\n"
                f"• **Enkripsi Session:** `{st['cipher']}`\n"
                f"• **Anti-Copy/Move Lock:** `{st['bindings']}`\n"
                f"• **Folder Terikat:** `{st['locked_dir']}` (`{st['dir_mode']}`)\n"
                f"• **Session Vault:** `{'Aktif' if st['vault_exists'] else 'Kosong'}` "
                f"(mode `{v.get('mode', '-')}`, inode `{v.get('inode', '-')}`, `{v.get('size', 0)} B`)\n"
                f"• **Encrypted Source Backup:** `{'Aktif (core_src.enc)' if st.get('src_backup_exists') else 'Tidak ada'}`\n"
                "• **Plaintext `.session` / `.pyx` di disk:** `TIDAK ADA`"
            )
            return await event.edit(msg)

        if cmd == ".afk":
            reason = arg if arg else "YNDTKTS"
            afk_data[mid_s] = {"reason": reason, "since": time.time()}
            _save_json(DB_AFK, afk_data)
            return await event.edit(f"💤 **AFK dulu gaiss — Alasan:** {reason}")

        if cmd == ".pmguard":
            low = arg.lower()
            if low in ("on", "1", "true", "aktif"):
                ubot_cfg["pmguard"] = True
                _save_json(DB_CFG, ubot_cfg)
                return await event.edit("🛡️ **PM Guard: AKTIF**")
            if low in ("off", "0", "false", "mati"):
                ubot_cfg["pmguard"] = False
                _save_json(DB_CFG, ubot_cfg)
                return await event.edit("🔓 **PM Guard: NONAKTIF**")
            return await event.edit(f"🛡️ PM Guard saat ini: **{'AKTIF' if ubot_cfg.get('pmguard', True) else 'NONAKTIF'}**\nGunakan `.pmguard on` atau `.pmguard off`.")

        if cmd == ".approve":
            try:
                if event.is_reply:
                    tid = (await event.get_reply_message()).sender_id
                elif arg:
                    ent = await client.get_entity(int(arg) if arg.lstrip("-").isdigit() else arg)
                    tid = ent.id
                elif event.is_private:
                    tid = event.chat_id
                else:
                    return await event.edit("❌ Reply pesan / kasih ID / jalankan di PM target.")
                whitelist_pm.add(int(tid))
                _save_json(DB_WHITE, whitelist_pm)
                spam_tracker.pop(str(tid), None)
                _save_json(DB_SPAM, spam_tracker)
                TEMP_MUTE.pop(int(tid), None)
                return await event.edit(f"✅ User `{tid}` berhasil di-whitelist PM!")
            except Exception as e:
                return await event.edit(f"❌ Gagal approve: `{e}`")

        if cmd in (".disapprove", ".unapprove"):
            try:
                if event.is_reply:
                    tid = (await event.get_reply_message()).sender_id
                elif arg:
                    ent = await client.get_entity(int(arg) if arg.lstrip("-").isdigit() else arg)
                    tid = ent.id
                elif event.is_private:
                    tid = event.chat_id
                else:
                    return await event.edit("❌ Reply pesan / kasih ID / jalankan di PM target.")
                whitelist_pm.discard(int(tid))
                _save_json(DB_WHITE, whitelist_pm)
                return await event.edit(f"🚫 User `{tid}` dihapus dari whitelist PM.")
            except Exception as e:
                return await event.edit(f"❌ Gagal: `{e}`")

        if cmd == ".list":
            wl = ", ".join(f"`{u}`" for u in sorted(whitelist_pm)) or "-"
            return await event.edit(
                f"📜 **DAFTAR IZIN & STATUS**\n"
                f"• **PM Guard:** `{'AKTIF' if ubot_cfg.get('pmguard', True) else 'OFF'}`\n"
                f"• **Whitelist PM ({len(whitelist_pm)}):** {wl}"
            )

        if cmd == ".info":
            if not Image:
                return await event.edit("❌ Pillow belum terpasang.")
            await event.edit("`Menghitung telemetry & merender dashboard...`")
            stats = await _collect_stats(me)
            n1 = psutil.net_io_counters()
            await asyncio.sleep(0.8)
            n2 = psutil.net_io_counters()
            net_spd = {
                "rxps": (n2.bytes_recv - n1.bytes_recv) / 0.8,
                "txps": (n2.bytes_sent - n1.bytes_sent) / 0.8,
                "total_rx": n2.bytes_recv,
                "total_tx": n2.bytes_sent,
            }
            bio = await asyncio.to_thread(_render_dashboard, stats, net_spd, IMAGE_INFO)
            await client.send_file(event.chat_id, bio, force_document=False)
            return await event.delete()

        if cmd == ".speedtest":
            await event.edit("`🚀 Running Speedtest...`")
            try:
                proc = await asyncio.create_subprocess_exec(
                    sys.executable, "-m", "speedtest", "--simple", "--bytes", "--secure",
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                out, err = await asyncio.wait_for(proc.communicate(), timeout=60)
                if proc.returncode == 0 and out:
                    return await event.edit(f"🚀 **Speedtest Results (MB/s):**\n```\n{out.decode().strip()}\n```")
                return await event.edit(f"❌ Speedtest error: `{(err or out).decode()[:200]}`")
            except Exception as e:
                return await event.edit(f"❌ Speedtest gagal: `{e}`")

        if cmd == ".aigm":
            rep = await event.get_reply_message() if event.is_reply else None
            img_bytes = None
            q = arg
            if rep:
                if rep.photo or (rep.document and (rep.document.mime_type or "").startswith("image/")):
                    img_bytes = await rep.download_media(bytes)
                if rep.raw_text:
                    q = f"[Konteks pesan: {rep.raw_text[:800]}]\n{q or 'Jelaskan ini.'}"
            if not q and not img_bytes:
                return await event.edit("🤖 Cara pakai: `.aigm <pertanyaan>` (bisa reply teks atau foto!)")
            await event.edit("`💭 Gemini sedang mikir...`")
            ans = await _ask_gemini(q or "Jelaskan gambar ini!", img_bytes)
            return await event.edit(ans[:4096])

        if cmd == ".aigr":
            rep = await event.get_reply_message() if event.is_reply else None
            q = arg
            if rep and rep.raw_text:
                q = f"[Konteks: {rep.raw_text[:800]}]\n{q or 'Jelaskan ini.'}"
            if not q:
                return await event.edit("⚡ Cara pakai: `.aigr <pertanyaan>`")
            await event.edit("`⚡ Groq sedang mikir...`")
            ans = await _ask_groq(q)
            return await event.edit(ans[:4096])

        if cmd == ".setstyle":
            if not arg:
                return await event.edit(f"🎭 Style aktif: `{ubot_cfg.get('ai_style') or DEFAULT_AI_STYLE}`\nUbah: `.setstyle <gaya>` atau `.setstyle reset`")
            ubot_cfg["ai_style"] = "" if arg.lower() in ("reset", "default", "clear") else arg[:400]
            _save_json(DB_CFG, ubot_cfg)
            return await event.edit(f"✅ Style AI diupdate:\n`{ubot_cfg['ai_style'] or DEFAULT_AI_STYLE}`")

        if cmd == ".statusai":
            return await event.edit(
                f"🧠 **Status AI Userbot**\n"
                f"• Gemini Keys: `{len(GEMINI_KEYS)}` aktif (`{MODEL_NAME}`)\n"
                f"• Groq Key: `{'Aktif' if GROQ_KEY else 'Kosong'}` (`{GROQ_MODEL}`)\n"
                f"• Style: `{ubot_cfg.get('ai_style') or DEFAULT_AI_STYLE}`"
            )

        if cmd == ".id":
            lines = [f"🆔 **Chat ID:** `{event.chat_id}`", f"👤 **My ID:** `{me.id}`"]
            if event.is_reply:
                rep = await event.get_reply_message()
                s = await rep.get_sender()
                lines.append(f"↩️ **Reply Msg ID:** `{rep.id}`")
                if s:
                    uname = f"@{s.username}" if getattr(s, "username", None) else "-"
                    lines.append(f"🎯 **Target ID:** `{s.id}` ({uname})")
            return await event.edit("\n".join(lines))

        if cmd == ".del":
            ids = [event.id]
            if event.is_reply:
                ids.append(event.reply_to_msg_id)
            try:
                await client.delete_messages(event.chat_id, ids)
            except Exception:
                await event.delete()
            return

        if cmd == ".purge":
            try:
                if event.is_reply:
                    start_id = event.reply_to_msg_id
                    to_del = []
                    async for m in client.iter_messages(event.chat_id, min_id=start_id - 1, max_id=event.id + 1):
                        to_del.append(m.id)
                        if len(to_del) >= 100:
                            await client.delete_messages(event.chat_id, to_del)
                            to_del.clear()
                    if to_del:
                        await client.delete_messages(event.chat_id, to_del)
                    return
                if arg.isdigit():
                    ids = [m.id async for m in client.iter_messages(event.chat_id, from_user="me", limit=min(100, int(arg)) + 1)]
                    if ids:
                        await client.delete_messages(event.chat_id, ids)
                    return
                return await event.edit("❌ Reply pesan awal lalu ketik `.purge`, atau `.purge 10`.")
            except Exception as e:
                return await event.edit(f"❌ Purge gagal: `{e}`")

        if cmd == ".save":
            if not event.is_reply:
                return await event.edit("❌ Reply pesan/media yang mau disimpan ke Saved Messages!")
            rep = await event.get_reply_message()
            await event.edit("`💾 Menyimpan ke Saved Messages...`")
            try:
                if rep.media:
                    raw_path = await rep.download_media(file=os.path.join(DATA_DIR, f"tmp_save_{int(time.time())}"))
                    if raw_path and os.path.exists(raw_path):
                        await client.send_file("me", raw_path, caption=rep.raw_text or f"💾 Saved from `{event.chat_id}`")
                        try:
                            os.remove(raw_path)
                        except OSError:
                            pass
                        return await event.delete()
                if rep.raw_text:
                    await client.send_message("me", f"💾 **Saved from** `{event.chat_id}`:\n\n{rep.raw_text}")
                    return await event.delete()
                return await event.edit("⚠️ Pesan kosong / tidak ada media.")
            except Exception as e:
                return await event.edit(f"❌ Gagal save: `{e}`")

        if cmd == ".tr":
            lang = "id"
            src_text = arg
            if arg:
                sp = arg.split(None, 1)
                if len(sp[0]) <= 5 and re.match(r"^[a-zA-Z]{2}(-[a-zA-Z]{2})?$", sp[0]):
                    lang = sp[0].lower()
                    src_text = sp[1] if len(sp) > 1 else ""
            if not src_text and event.is_reply:
                src_text = (await event.get_reply_message()).raw_text or ""
            if not src_text:
                return await event.edit("🌐 Cara pakai: reply pesan lalu `.tr` (atau `.tr en halo dunia`)")
            try:
                return await event.edit(await _translate_text(src_text, lang))
            except Exception as e:
                return await event.edit(f"❌ Translate gagal: `{e}`")

        if cmd == ".calc":
            if not arg:
                return await event.edit("🧮 Cara pakai: `.calc (25*4) + sqrt(144)`")
            try:
                return await event.edit(f"🧮 `{arg}` = **`{_safe_calc(arg)}`**")
            except Exception as e:
                return await event.edit(f"❌ Calc error: `{e}`")

        if cmd == ".tagall":
            if event.is_private:
                return await event.edit("ℹ️ `.tagall` khusus di grup.")
            note = arg or "📣 Perhatian semuanya!"
            await event.delete()
            mentions = []
            async for u in client.iter_participants(event.chat_id, limit=150):
                if u.bot or u.deleted:
                    continue
                name = (u.first_name or "User").replace("[", "").replace("]", "")[:20]
                mentions.append(f"[{name}](tg://user?id={u.id})")
            for i in range(0, len(mentions), 8):
                await client.send_message(event.chat_id, f"{note}\n" + " ".join(mentions[i : i + 8]))
                await asyncio.sleep(1.2)
            return

        async def _get_target():
            if event.is_reply:
                return (await event.get_reply_message()).sender_id
            if arg:
                tok = arg.split()[0]
                return int(tok) if tok.lstrip("-").isdigit() else tok
            return None

        if cmd == ".ban":
            t = await _get_target()
            if not t: return await event.edit("❌ Reply atau kasih username/ID target.")
            try:
                await client.edit_permissions(event.chat_id, t, view_messages=False)
                return await event.edit(f"🔨 **Banned `{t}`!**")
            except Exception as e: return await event.edit(f"❌ Gagal ban: `{e}`")

        if cmd == ".unban":
            t = await _get_target()
            if not t: return await event.edit("❌ Reply atau kasih username/ID target.")
            try:
                await client.edit_permissions(event.chat_id, t, view_messages=True)
                return await event.edit(f"🕊️ **Unbanned `{t}`!**")
            except Exception as e: return await event.edit(f"❌ Gagal unban: `{e}`")

        if cmd == ".kick":
            t = await _get_target()
            if not t: return await event.edit("❌ Reply atau kasih username/ID target.")
            try:
                await client.kick_participant(event.chat_id, t)
                return await event.edit(f"🥾 **Kicked `{t}`!**")
            except Exception as e: return await event.edit(f"❌ Gagal kick: `{e}`")

        if cmd == ".mute":
            t = await _get_target()
            if not t: return await event.edit("❌ Reply atau kasih target (opsional: `.mute 30`).")
            mins = 0
            for tok in arg.split():
                if tok.isdigit() and str(t) != tok:
                    mins = int(tok); break
            try:
                until = int(time.time() + mins * 60) if mins > 0 else None
                await client.edit_permissions(event.chat_id, t, send_messages=False, until_date=until)
                return await event.edit(f"🔇 **Muted `{t}`**" + (f" selama `{mins}` menit." if mins else " permanen."))
            except Exception as e: return await event.edit(f"❌ Gagal mute: `{e}`")

        if cmd == ".unmute":
            t = await _get_target()
            if not t: return await event.edit("❌ Reply atau kasih target.")
            try:
                await client.edit_permissions(event.chat_id, t, send_messages=True)
                return await event.edit(f"🔊 **Unmuted `{t}`!**")
            except Exception as e: return await event.edit(f"❌ Gagal unmute: `{e}`")

        if cmd == ".pin":
            try:
                if event.is_reply:
                    await client.pin_message(event.chat_id, event.reply_to_msg_id, notify=True)
                    return await event.edit("📌 **Pinned!**")
                if arg:
                    m = await event.edit(arg)
                    await client.pin_message(event.chat_id, m.id, notify=True)
                    return
                return await event.edit("❌ Reply pesan atau ketik `.pin <teks>`")
            except Exception as e: return await event.edit(f"❌ Gagal pin: `{e}`")

        if cmd == ".unpin":
            try:
                if event.is_reply:
                    await client.unpin_message(event.chat_id, event.reply_to_msg_id)
                else:
                    await client.unpin_message(event.chat_id)
                return await event.edit("📌 **Unpinned!**")
            except Exception as e: return await event.edit(f"❌ Gagal unpin: `{e}`")

        if cmd == ".promote":
            t = await _get_target()
            if not t: return await event.edit("❌ Reply atau kasih target.")
            title = "Admin"
            sp = arg.split(None, 1)
            if event.is_reply and arg: title = arg[:16]
            elif len(sp) > 1: title = sp[1][:16]
            try:
                await client.edit_admin(
                    event.chat_id, t,
                    change_info=True, delete_messages=True, ban_users=True,
                    invite_users=True, pin_messages=True, manage_call=True, title=title,
                )
                return await event.edit(f"👑 **`{t}` dipromote jadi `{title}`!**")
            except Exception as e: return await event.edit(f"❌ Gagal promote: `{e}`")

        if cmd == ".demote":
            t = await _get_target()
            if not t: return await event.edit("❌ Reply atau kasih target.")
            try:
                await client.edit_admin(
                    event.chat_id, t,
                    change_info=False, delete_messages=False, ban_users=False,
                    invite_users=False, pin_messages=False, manage_call=False,
                )
                return await event.edit(f"📉 **`{t}` di-demote!**")
            except Exception as e: return await event.edit(f"❌ Gagal demote: `{e}`")

        if cmd == ".add":
            t = await _get_target()
            if not t: return await event.edit("❌ Reply atau kasih username/ID target.")
            await event.edit("⏳ `Menyeret target ke grup...`")
            try:
                u_ent = await client.get_input_entity(t)
                await client(functions.channels.InviteToChannelRequest(channel=event.chat_id, users=[u_ent]))
                return await event.edit("➕ **Berhasil mengundang target ke grup!**")
            except Exception as e:
                if "privacy" in str(e).lower() or "mutual" in str(e).lower():
                    return await event.edit("❌ Target menyalakan privasi undangan grup.")
                return await event.edit(f"❌ Gagal add: `{e}`")

        if cmd == ".restart":
            await event.edit("♻️ **Restarting userbot...**")
            await client.disconnect()
            os._exit(0)


def _hash_owner_pin(pin: str, salt_hex: str = None):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.scrypt(pin.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return salt.hex(), dk.hex()


def _guard_existing_session():
    """Fail-closed Owner PIN guard: blocks ./login.sh from overwriting an active session."""
    pin_file = os.path.join(vault.LOCKED_VAULT_DIR, ".pin_lock")
    if not vault.session_exists():
        print("🔒 Setup Owner PIN (mengunci ./login.sh agar session tidak bisa ditimpa orang lain)")
        while True:
            p1 = getpass.getpass("   Buat Owner PIN (min 4 karakter): ").strip()
            if len(p1) < 4:
                print("   ⚠️ Minimal 4 karakter!")
                continue
            p2 = getpass.getpass("   Ulangi Owner PIN: ").strip()
            if p1 != p2:
                print("   ⚠️ PIN tidak cocok, ulangi!")
                continue
            salt_hex, dk_hex = _hash_owner_pin(p1)
            return {"salt": salt_hex, "hash": dk_hex}

    print("🛡️ PERINGATAN: Session aktif SUDAH ADA di vault/session.enc!")
    if not os.path.isfile(pin_file):
        raise PermissionError("🚫 Overwrite DITOLAK! File PIN lock tidak ada (fail-closed).")
    try:
        with open(pin_file, "r", encoding="utf-8") as f:
            rec = json.load(f)
    except Exception:
        raise PermissionError("🚫 File PIN lock rusak. Overwrite DITOLAK!")

    for attempt in range(1, 4):
        entered = getpass.getpass(f"   Masukkan Owner PIN untuk menimpa session ({attempt}/3): ").strip()
        _, cand = _hash_owner_pin(entered, rec["salt"])
        if hmac.compare_digest(cand, rec["hash"]):
            print("✅ Owner PIN valid!")
            return rec
        print("❌ PIN salah!")
    raise PermissionError("🚫 3x PIN salah! Overwrite session DITOLAK.")


def _save_pin_lock(pin_rec: dict):
    pin_file = os.path.join(vault.LOCKED_VAULT_DIR, ".pin_lock")
    with open(pin_file, "w", encoding="utf-8") as f:
        json.dump(pin_rec, f)
    os.chmod(pin_file, 0o600)


async def _async_login(migrate_path: str = None):
    api_id = int(os.getenv("TG_API_ID") or "0")
    api_hash = (os.getenv("TG_API_HASH") or "").strip()
    if not api_id or not api_hash:
        raise RuntimeError("TG_API_ID / TG_API_HASH belum diset di .env")

    pin_rec = _guard_existing_session()

    if migrate_path:
        print("🔐 Mengonversi SQLite session -> AES-256-GCM Vault...")
        ss_str = vault.sqlite_to_string_session(migrate_path)
        client = TelegramClient(StringSession(ss_str), api_id, api_hash)
        await client.connect()
        if not await client.is_user_authorized():
            await client.disconnect()
            raise RuntimeError("SQLite session sudah expired/revoked. Gunakan login OTP biasa: ./login.sh")
        me = await client.get_me()
        saved_ss = client.session.save()
        await client.disconnect()
        vault.save_session(saved_ss, {"uid": me.id, "username": me.username})
        _save_pin_lock(pin_rec)
        print(f"✅ Berhasil migrasi & enkripsi session untuk {me.first_name} (@{me.username or me.id})!")
        print(f"🛡️ Vault terkunci (AES-256-GCM + Path/Inode/Machine Lock + Owner PIN): {vault.LOCKED_VAULT_FILE}")
        return

    print("🔐 Login interaktif Telegram (100% RAM StringSession -> langsung dienkripsi AES-256-GCM)...")
    client = TelegramClient(StringSession(), api_id, api_hash)
    await client.start()
    me = await client.get_me()
    saved_ss = client.session.save()
    await client.disconnect()
    vault.save_session(saved_ss, {"uid": me.id, "username": me.username})
    _save_pin_lock(pin_rec)
    print(f"\n✅ Login & Enkripsi Vault BERHASIL untuk {me.first_name} (@{me.username or me.id})!")
    print(f"🛡️ Tidak ada file .session plaintext di disk. Vault + Owner PIN terkunci: {vault.LOCKED_VAULT_FILE}")


async def _async_run():
    vault._enforce_binary_location()
    api_id = int(os.getenv("TG_API_ID") or "0")
    api_hash = (os.getenv("TG_API_HASH") or "").strip()
    if not api_id or not api_hash:
        raise RuntimeError("TG_API_ID / TG_API_HASH belum diset di .env")

    session_str = vault.load_session()
    client = TelegramClient(StringSession(session_str), api_id, api_hash)
    _register_handlers(client)
    await client.connect()
    if not await client.is_user_authorized():
        await client.disconnect()
        raise RuntimeError("Sesi Telegram sudah logout/revoked. Jalankan ./login.sh ulang.")
    me = await client.get_me()
    print("================================================")
    print(f"🛡️ HARDENED TELEGRAM USERBOT ONLINE: {me.first_name} (@{me.username or me.id})")
    print("🔒 Vault: AES-256-GCM + Path/Inode/Machine Lock")
    print("================================================")
    try:
        await client.run_until_disconnected()
    finally:
        if _HTTP_SESS and not _HTTP_SESS.closed:
            await _HTTP_SESS.close()


def run_login(migrate_path: str = None):
    asyncio.run(_async_login(migrate_path))


def run_main():
    asyncio.run(_async_run())
