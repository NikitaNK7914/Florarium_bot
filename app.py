import asyncio
import hashlib
import hmac
import html
import io
import ipaddress
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Optional

from aiohttp import web
from aiogram import Bot, Dispatcher, F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)
from PIL import Image

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("florarium")

# ================= КОНФИГ ИЗ ENV (.env не попадает в GitHub) =================
BOT_TOKEN = os.environ["BOT_TOKEN"].strip()
DEVICE_TOKEN = os.environ["DEVICE_TOKEN"].strip()
# Если API_HMAC_KEY не задан отдельно, используется уже существующий DEVICE_TOKEN из .env
API_HMAC_KEY = (os.environ.get("API_HMAC_KEY") or DEVICE_TOKEN).strip().encode("utf-8")
ALLOWED_TG_USERS = {
    int(x.strip()) for x in os.environ.get("ALLOWED_TG_USERS", "").split(",") if x.strip()
}
ENV_ALLOWED_IP_NETS = os.environ.get("ALLOWED_IP_NETS", "")
TRUST_PROXY = os.environ.get("TRUST_PROXY", "false").lower() == "true"
HTTP_HOST = os.environ.get("HTTP_HOST", "0.0.0.0")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))
DATA_FILE = Path(os.environ.get("DATA_FILE", "/app/data/state.json"))

AUTH_MAX_SKEW_SEC = 180   # Допустимый рассинхрон часов ESP32 и VPS (±3 мин)
NONCE_TTL_SEC = 400       # Время хранения использованных nonce против replay
NONCE_MAX_ITEMS = 2048    # Лимит кеша nonce (защита памяти)
HEX16_RE = re.compile(r"^[0-9a-f]{16,32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

DAYS_RU = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"]
MODES_RU = {0: "Авто", 1: "Вкл", 2: "Выкл"}
TIME_RE = re.compile(r"^(\d{1,2}):(\d{2})\s*[-–]\s*(\d{1,2}):(\d{2})$")


# ================= БЕЛЫЙ СПИСОК IP (CIDR) =================
def normalize_cidr(raw: str) -> Optional[str]:
    s = raw.strip()
    if not s:
        return None
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None
    if net.prefixlen == 0:
        return None  # Защита от случайного открытия 0.0.0.0/0 на весь интернет
    return str(net)


def parse_nets_from_env(raw_csv: str) -> list[str]:
    res: list[str] = []
    for part in raw_csv.split(","):
        norm = normalize_cidr(part)
        if norm and norm not in res:
            res.append(norm)
    return res


def compile_nets(cidrs: list[str]) -> list:
    compiled = []
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=False)
            if net.prefixlen > 0:
                compiled.append(net)
        except ValueError:
            pass
    return compiled


# ================= СОСТОЯНИЕ И ХРАНИЛИЩЕ =================
def default_state() -> dict:
    return {
        "cfg_ver": 1,
        "utc": 3,
        "mode": 0,          # 0=Авто, 1=Вкл, 2=Выкл
        "per_day": False,
        "daily": {"en": True, "on": "09:00", "off": "21:00"},
        "days": [{"en": True, "on": "09:00", "off": "21:00"} for _ in range(7)],
        "rotate": 90,       # 0, 90, 180, 270 (по часовой)
        "swap_bytes": False,
        "allowed_nets": parse_nets_from_env(ENV_ALLOWED_IP_NETS),
    }


def load_state() -> dict:
    base = default_state()
    if DATA_FILE.exists():
        try:
            data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
            base.update(data)
            if not base.get("allowed_nets"):
                base["allowed_nets"] = parse_nets_from_env(ENV_ALLOWED_IP_NETS)
        except Exception as e:
            log.warning("Не удалось прочитать %s: %s", DATA_FILE, e)
    return base


def save_state() -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = DATA_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(app_state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(DATA_FILE)


def refresh_allowed_nets() -> None:
    global allowed_nets_parsed
    allowed_nets_parsed = compile_nets(app_state.get("allowed_nets", []))


def bump_config() -> None:
    app_state["cfg_ver"] = int(app_state["cfg_ver"]) + 1
    save_state()


app_state = load_state()
allowed_nets_parsed: list = []
refresh_allowed_nets()
save_state()

device_status = {
    "last_seen": 0.0,
    "relay": False,
    "mode": 0,
    "synced": False,
    "time": "--:--:--",
    "wday": 0,
    "rssi": 0,
    "heap": 0,
    "cfg_ver": 0,
    "ip": "",
}

last_rejected_esp = {
    "ip": "",
    "ts": 0.0,
    "notified_ts": 0.0,
}

seen_nonces: dict[str, float] = {}
photo_jobs: dict[int, dict] = {}
next_job_id = 1


# ================= БЫСТРЫЙ ДЕКОДЕР RGB565 -> JPEG (БЕЗ NUMPY) =================
def _build_lut(swap: bool) -> list[bytes]:
    lut = [b""] * 65536
    for p in range(65536):
        val = ((p & 0xFF) << 8) | (p >> 8) if swap else p
        r = ((val >> 11) & 0x1F) * 255 // 31
        g = ((val >> 5) & 0x3F) * 255 // 63
        b = (val & 0x1F) * 255 // 31
        lut[p] = bytes((r, g, b))
    return lut


LUT_NORMAL = _build_lut(False)
LUT_SWAPPED = _build_lut(True)


def assemble_jpeg(bands: list[bytes], w: int, h: int, rotate_deg: int, swap_bytes: bool) -> bytes:
    raw = b"".join(bands)
    expected = w * h * 2
    if len(raw) != expected:
        raise ValueError(f"Неверный размер кадра: {len(raw)} != {expected}")
    lut = LUT_SWAPPED if swap_bytes else LUT_NORMAL
    rgb = b"".join(lut[(raw[i] << 8) | raw[i + 1]] for i in range(0, expected, 2))
    img = Image.frombytes("RGB", (w, h), rgb)
    if rotate_deg in (90, 180, 270):
        img = img.rotate(-rotate_deg, expand=True)
    out = io.BytesIO()
    img.save(out, format="JPEG", quality=88, optimize=True)
    return out.getvalue()


# ================= HMAC-SHA256 АУТЕНТИФИКАЦИЯ (АНТИ-MITM + АНТИ-REPLAY) =================
def prune_nonces(now: float) -> None:
    expired = [k for k, ts in seen_nonces.items() if now - ts > NONCE_TTL_SEC]
    for k in expired:
        seen_nonces.pop(k, None)
    if len(seen_nonces) >= NONCE_MAX_ITEMS:
        oldest = sorted(seen_nonces.items(), key=lambda kv: kv[1])[: len(seen_nonces) - NONCE_MAX_ITEMS // 2]
        for k, _ in oldest:
            seen_nonces.pop(k, None)


def compute_request_sig(method: str, raw_path: str, ts_str: str, nonce: str, body: bytes) -> str:
    mac = hmac.new(API_HMAC_KEY, digestmod=hashlib.sha256)
    mac.update(b"REQ\n")
    mac.update(method.encode("ascii"))
    mac.update(b"\n")
    mac.update(raw_path.encode("ascii", errors="strict"))
    mac.update(b"\n")
    mac.update(ts_str.encode("ascii"))
    mac.update(b"\n")
    mac.update(nonce.encode("ascii"))
    mac.update(b"\n")
    mac.update(body)
    return mac.hexdigest()


def compute_response_sig(ts_str: str, nonce: str, body: bytes) -> str:
    mac = hmac.new(API_HMAC_KEY, digestmod=hashlib.sha256)
    mac.update(b"RESP\n")
    mac.update(ts_str.encode("ascii"))
    mac.update(b"\n")
    mac.update(nonce.encode("ascii"))
    mac.update(b"\n")
    mac.update(body)
    return mac.hexdigest()


def make_signed_response(request: web.Request, body: bytes, status: int = 200) -> web.Response:
    ts_str = request.get("auth_ts", "")
    nonce = request.get("auth_nonce", "")
    headers = {}
    if ts_str and nonce and API_HMAC_KEY:
        headers["X-Resp-Sig"] = compute_response_sig(ts_str, nonce, body)
    return web.Response(
        status=status,
        body=body,
        content_type="text/plain",
        charset="utf-8",
        headers=headers,
    )


async def verify_request_hmac(request: web.Request) -> tuple[bool, str]:
    if not API_HMAC_KEY:
        return False, "empty_key"

    ts_str = request.headers.get("X-Auth-Ts", "").strip()
    nonce = request.headers.get("X-Auth-Nonce", "").strip().lower()
    sig = request.headers.get("X-Auth-Sig", "").strip().lower()

    if not ts_str or not nonce or not sig:
        return False, "missing_headers"
    if not HEX16_RE.match(nonce) or not HEX64_RE.match(sig):
        return False, "bad_format"

    try:
        ts_val = int(ts_str)
    except ValueError:
        return False, "bad_ts"

    now = time.time()
    if abs(now - ts_val) > AUTH_MAX_SKEW_SEC:
        return False, "ts_skew"

    prune_nonces(now)
    if nonce in seen_nonces:
        return False, "replay"

    body = await request.read()
    try:
        expected = compute_request_sig(request.method, request.raw_path, ts_str, nonce, body)
    except UnicodeEncodeError:
        return False, "bad_path"

    if not hmac.compare_digest(sig, expected):
        return False, "bad_sig"

    seen_nonces[nonce] = now
    request["auth_ts"] = ts_str
    request["auth_nonce"] = nonce
    return True, "ok"


# ================= HTTP СЕРВЕР ДЛЯ ESP32 =================
def get_client_ip(request: web.Request) -> str:
    if TRUST_PROXY:
        xri = request.headers.get("X-Real-IP", "").strip()
        if xri:
            return xri
        parts = [p.strip() for p in request.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
        if parts:
            return parts[-1]
    return request.remote or ""


def is_ip_allowed(ip_str: str) -> bool:
    if not allowed_nets_parsed:
        return False  # Fail-closed: пустой белый список блокирует всё
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in allowed_nets_parsed)


def make_ip_cidr(ip_str: str, prefix: int) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version == 4 and 8 <= prefix <= 32:
            return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))
        if addr.version == 6 and 32 <= prefix <= 128:
            return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))
    except ValueError:
        pass
    return None


async def notify_new_esp_ip(bot: Bot, ip_str: str) -> None:
    kb_rows = []
    c32 = make_ip_cidr(ip_str, 32)
    c24 = make_ip_cidr(ip_str, 24)
    c16 = make_ip_cidr(ip_str, 16)
    if c32:
        kb_rows.append([InlineKeyboardButton(text=f"➕ Разрешить только {c32}", callback_data=f"wl:add:{c32}")])
    if c24:
        kb_rows.append([InlineKeyboardButton(text=f"➕ Разрешить подсеть {c24}", callback_data=f"wl:add:{c24}")])
    if c16:
        kb_rows.append([InlineKeyboardButton(text=f"➕ Разрешить подсеть {c16}", callback_data=f"wl:add:{c16}")])
    kb_rows.append([InlineKeyboardButton(text="🛡 Открыть белый список", callback_data="wl")])
    kb = InlineKeyboardMarkup(inline_keyboard=kb_rows)

    text = (
        f"⚠️ <b>ESP32 постучалась с нового IP:</b> <code>{html.escape(ip_str)}</code>\n"
        f"Подпись HMAC-SHA256 совпала, но адрес не входит в белый список (запрос отклонён с HTTP 403).\n"
        f"Если провайдер сменил пул адресов — добавь IP или подсеть кнопкой ниже:"
    )
    for uid in ALLOWED_TG_USERS:
        try:
            await bot.send_message(uid, text, reply_markup=kb, parse_mode="HTML")
        except Exception:
            pass


@web.middleware
async def security_middleware(request: web.Request, handler):
    ip = get_client_ip(request)
    ip_ok = is_ip_allowed(ip)

    # Быстрый отсев мусорных сканеров с чужих IP без чтения тела
    if not ip_ok and "X-Auth-Sig" not in request.headers:
        log.warning("HTTP 403 отклонён IP: %s (%s)", ip, request.path)
        return web.Response(status=403)

    auth_ok, reason = await verify_request_hmac(request)

    if not ip_ok:
        if auth_ok:
            now = time.time()
            should_alert = (ip != last_rejected_esp["ip"]) or (now - last_rejected_esp["notified_ts"] > 600)
            last_rejected_esp["ip"] = ip
            last_rejected_esp["ts"] = now
            log.warning("HTTP 403 (валидный HMAC, новый IP): %s", ip)
            if should_alert and "bot" in request.app:
                last_rejected_esp["notified_ts"] = now
                asyncio.create_task(notify_new_esp_ip(request.app["bot"], ip))
        else:
            log.warning("HTTP 403 отклонён IP: %s (%s)", ip, reason)
        return web.Response(status=403)

    if not auth_ok:
        log.warning("HTTP 401 отклонён HMAC (%s) с IP: %s", reason, ip)
        return web.Response(status=401)

    return await handler(request)


def build_esp_config_lines(esp_cfg_ver: int, job_id: int) -> str:
    lines = [
        f"cfg_ver={app_state['cfg_ver']}",
        f"photo_job={job_id}",
    ]
    if esp_cfg_ver != app_state["cfg_ver"]:
        d = app_state["daily"]
        lines.extend([
            f"utc={app_state['utc']}",
            f"mode={app_state['mode']}",
            f"per_day={1 if app_state['per_day'] else 0}",
            f"daily={1 if d['en'] else 0},{d['on']},{d['off']}",
        ])
        for i, day in enumerate(app_state["days"]):
            lines.append(f"d{i}={1 if day['en'] else 0},{day['on']},{day['off']}")
    return "\n".join(lines) + "\n"


async def handle_esp_poll(request: web.Request) -> web.Response:
    text = await request.text()
    kv = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    def _safe_int(key: str) -> int:
        try:
            return int(kv.get(key, "0") or 0)
        except ValueError:
            return 0

    device_status["last_seen"] = time.time()
    device_status["ip"] = get_client_ip(request)
    device_status["relay"] = kv.get("relay") == "1"
    device_status["mode"] = _safe_int("mode")
    device_status["synced"] = kv.get("synced") == "1"
    device_status["time"] = kv.get("time", "--:--:--")[:16]
    device_status["wday"] = _safe_int("wday")
    device_status["rssi"] = _safe_int("rssi")
    device_status["heap"] = _safe_int("heap")
    esp_cfg_ver = _safe_int("cfg_ver")
    device_status["cfg_ver"] = esp_cfg_ver

    job_to_dispatch = 0
    for jid, job in photo_jobs.items():
        if not job["dispatched"]:
            job["dispatched"] = True
            job_to_dispatch = jid
            break

    body_bytes = build_esp_config_lines(esp_cfg_ver, job_to_dispatch).encode("utf-8")
    return make_signed_response(request, body_bytes, status=200)


async def finalize_and_send_photo(bot: Bot, jid: int, job: dict) -> None:
    try:
        bands = [job["bands"][i] for i in range(job["total"])]
        jpeg_bytes = await asyncio.to_thread(
            assemble_jpeg,
            bands,
            job["w"],
            job["h"],
            int(app_state["rotate"]),
            bool(app_state["swap_bytes"]),
        )
        elapsed = time.time() - job["created"]
        caption = (
            f"📸 Флорариум ({job['w']}×{job['h']}, поворот {app_state['rotate']}°)\n"
            f"💡 Свет: {'ВКЛ' if device_status['relay'] else 'ВЫКЛ'} | Время передачи: {elapsed:.1f} с"
        )
        await bot.send_photo(
            chat_id=job["chat_id"],
            photo=BufferedInputFile(jpeg_bytes, filename=f"florarium_{jid}.jpg"),
            caption=caption,
        )
        if job.get("status_msg_id"):
            try:
                await bot.delete_message(job["chat_id"], job["status_msg_id"])
            except Exception:
                pass
    except Exception as e:
        log.exception("Ошибка сборки/отправки фото job=%s", jid)
        await bot.send_message(job["chat_id"], f"❌ Ошибка обработки фото: {e}")


async def handle_esp_band(request: web.Request) -> web.Response:
    try:
        jid = int(request.query["job"])
        band = int(request.query["band"])
        total = int(request.query["total"])
        w = int(request.query.get("w", "320"))
        h = int(request.query.get("h", "240"))
    except (KeyError, ValueError):
        return web.Response(status=400, text="bad params")

    job = photo_jobs.get(jid)
    if not job:
        return web.Response(status=404, text="unknown job")
    if not (1 <= total <= 16 and 0 <= band < total and w == 320 and h == 240 and h % total == 0):
        return web.Response(status=400, text="invalid geometry")
    if total != job["total"]:
        return web.Response(status=400, text="total mismatch")

    data = await request.read()
    expected_len = w * (h // total) * 2
    if len(data) != expected_len:
        return web.Response(status=400, text=f"expected {expected_len}, got {len(data)}")

    job["w"] = w
    job["h"] = h
    job["bands"][band] = data

    if len(job["bands"]) == total:
        finished = photo_jobs.pop(jid, None)
        if finished:
            asyncio.create_task(finalize_and_send_photo(request.app["bot"], jid, finished))

    return make_signed_response(request, b"OK", status=200)


# ================= TELEGRAM БОТ =================
router = Router()


class BotFSM(StatesGroup):
    waiting_interval = State()
    waiting_cidr = State()


def is_allowed_user(user_id: Optional[int]) -> bool:
    return user_id is not None and user_id in ALLOWED_TG_USERS


def format_status_text() -> str:
    age = int(time.time() - device_status["last_seen"]) if device_status["last_seen"] else -1
    online = 0 <= age <= 25
    net_str = f"🟢 Онлайн ({age} сек назад)" if online else (
        f"🔴 Оффлайн ({age} сек назад)" if age >= 0 else "🔴 Ещё не выходил на связь"
    )
    lamp_str = "🟢 ВКЛ" if device_status["relay"] else "⚫ ВЫКЛ"
    mode_str = MODES_RU.get(app_state["mode"], "?")
    ip_info = f" | IP: <code>{html.escape(str(device_status['ip']))}</code>" if device_status["ip"] else ""

    if app_state["per_day"]:
        sched_lines = [
            f"  {DAYS_RU[i]}: {d['on']}–{d['off']}" if d["en"] else f"  {DAYS_RU[i]}: выкл"
            for i, d in enumerate(app_state["days"])
        ]
        sched_txt = "По дням недели:\n" + "\n".join(sched_lines)
    else:
        d = app_state["daily"]
        sched_txt = f"Каждый день: {d['on']}–{d['off']}" if d["en"] else "Выключено"

    return (
        f"<b>🌿 Флорариум</b>\n"
        f"Связь: {net_str}{ip_info}\n"
        f"Свет: {lamp_str} | Режим: <b>{mode_str}</b>\n"
        f"Часы ESP32: <code>{html.escape(str(device_status['time']))}</code> (UTC{app_state['utc']:+d})\n"
        f"Wi-Fi: {device_status['rssi']} дБм | RAM: {device_status['heap'] // 1024} КБ\n\n"
        f"<b>Расписание</b>\n{sched_txt}"
    )


def format_whitelist_text() -> str:
    nets = app_state.get("allowed_nets", [])
    if nets:
        nets_txt = "\n".join(f"  • <code>{html.escape(n)}</code>" for n in nets)
    else:
        nets_txt = "  <i>Список пуст (все HTTP-запросы блокируются)</i>"

    rej_txt = ""
    if last_rejected_esp["ip"]:
        age = int(time.time() - last_rejected_esp["ts"])
        rej_txt = (
            f"\n\n⚠️ <b>Последний отклонённый запрос ESP32:</b>\n"
            f"IP: <code>{html.escape(last_rejected_esp['ip'])}</code> ({age} сек назад)"
        )

    return f"<b>🛡 Белый список IP для ESP32</b>\n{nets_txt}{rej_txt}"


def kb_main() -> InlineKeyboardMarkup:
    m = app_state["mode"]
    return InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="📸 Сделать фото", callback_data="photo"),
            InlineKeyboardButton(text="🔄 Обновить", callback_data="home"),
        ],
        [
            InlineKeyboardButton(text=f"{'✅ ' if m == 0 else ''}Авто", callback_data="mode:0"),
            InlineKeyboardButton(text=f"{'✅ ' if m == 1 else ''}Вкл", callback_data="mode:1"),
            InlineKeyboardButton(text=f"{'✅ ' if m == 2 else ''}Выкл", callback_data="mode:2"),
        ],
        [
            InlineKeyboardButton(text="🗓 Расписание", callback_data="sched"),
            InlineKeyboardButton(text="⚙️ Настройки", callback_data="settings"),
        ],
    ])


def kb_schedule() -> InlineKeyboardMarkup:
    pd = app_state["per_day"]
    rows = [[
        InlineKeyboardButton(
            text=f"Режим: {'По дням недели' if pd else 'Общий на все дни'} (переключить)",
            callback_data="sched:toggle_pd",
        )
    ]]
    if not pd:
        d = app_state["daily"]
        lbl = f"{d['on']}–{d['off']}" if d["en"] else "выкл"
        rows.append([
            InlineKeyboardButton(text=f"✏️ Изменить ({lbl})", callback_data="sched:edit:daily")
        ])
    else:
        row = []
        for i, d in enumerate(app_state["days"]):
            lbl = f"{DAYS_RU[i]} {d['on']}-{d['off']}" if d["en"] else f"{DAYS_RU[i]} выкл"
            row.append(InlineKeyboardButton(text=lbl, callback_data=f"sched:edit:{i}"))
            if len(row) == 2:
                rows.append(row)
                row = []
        if row:
            rows.append(row)
    rows.append([InlineKeyboardButton(text="⬅️ Назад", callback_data="home")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def kb_settings() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="UTC -1", callback_data="set:utc:-1"),
            InlineKeyboardButton(text=f"UTC{app_state['utc']:+d}", callback_data="noop"),
            InlineKeyboardButton(text="UTC +1", callback_data="set:utc:1"),
        ],
        [
            InlineKeyboardButton(text=f"Поворот фото: {app_state['rotate']}° (сменить)", callback_data="set:rot"),
        ],
        [
            InlineKeyboardButton(
                text=f"Поменять байты цвета R/B: {'ВКЛ' if app_state['swap_bytes'] else 'ВЫКЛ'}",
                callback_data="set:swap",
            ),
        ],
        [
            InlineKeyboardButton(
                text=f"🛡 Белый список IP ({len(app_state.get('allowed_nets', []))})",
                callback_data="wl",
            ),
        ],
        [InlineKeyboardButton(text="⬅️ Назад", callback_data="home")],
    ])


def kb_whitelist() -> InlineKeyboardMarkup:
    rows = []
    if last_rejected_esp["ip"]:
        ip = last_rejected_esp["ip"]
        c32 = make_ip_cidr(ip, 32)
        c24 = make_ip_cidr(ip, 24)
        quick = []
        if c32:
            quick.append(InlineKeyboardButton(text=f"➕ {c32}", callback_data=f"wl:add:{c32}"))
        if c24:
            quick.append(InlineKeyboardButton(text=f"➕ {c24}", callback_data=f"wl:add:{c24}"))
        if quick:
            rows.append(quick)

    for idx, net in enumerate(app_state.get("allowed_nets", [])):
        rows.append([InlineKeyboardButton(text=f"🗑 Удалить {net}", callback_data=f"wl:del:{idx}")])

    rows.append([InlineKeyboardButton(text="➕ Ввести IP / подсеть вручную", callback_data="wl:manual")])
    rows.append([InlineKeyboardButton(text="⬅️ К настройкам", callback_data="settings")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def safe_edit(cb: CallbackQuery, text: str, markup: InlineKeyboardMarkup) -> None:
    try:
        await cb.message.edit_text(text, reply_markup=markup, parse_mode="HTML")
    except TelegramBadRequest:
        pass


@router.message(CommandStart())
async def cmd_start(msg: Message, state: FSMContext) -> None:
    if not is_allowed_user(msg.from_user.id):
        return
    await state.clear()
    await msg.answer(format_status_text(), reply_markup=kb_main(), parse_mode="HTML")


@router.callback_query(F.data == "noop")
async def cb_noop(cb: CallbackQuery) -> None:
    await cb.answer()


@router.callback_query(F.data == "home")
async def cb_home(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    await state.clear()
    await safe_edit(cb, format_status_text(), kb_main())
    await cb.answer()


@router.callback_query(F.data.startswith("mode:"))
async def cb_mode(cb: CallbackQuery) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    m = int(cb.data.split(":")[1])
    if m in (0, 1, 2):
        app_state["mode"] = m
        bump_config()
    await safe_edit(cb, format_status_text(), kb_main())
    await cb.answer(f"Режим: {MODES_RU[m]} (применится за ~5 сек)")


@router.callback_query(F.data == "photo")
async def cb_photo(cb: CallbackQuery) -> None:
    global next_job_id
    if not is_allowed_user(cb.from_user.id):
        return

    age = time.time() - device_status["last_seen"] if device_status["last_seen"] else 9999
    if age > 30:
        await cb.answer("ESP32 сейчас не на связи!", show_alert=True)
        return
    if photo_jobs:
        await cb.answer("Фото уже передаётся, подожди пару секунд", show_alert=True)
        return

    jid = next_job_id
    next_job_id += 1
    sent = await cb.message.answer("⏳ Запрос отправлен ESP32, принимаю полосы...")
    photo_jobs[jid] = {
        "chat_id": cb.message.chat.id,
        "status_msg_id": sent.message_id,
        "created": time.time(),
        "dispatched": False,
        "bands": {},
        "total": 8,
        "w": 320,
        "h": 240,
    }
    await cb.answer("Задача поставлена")


@router.callback_query(F.data == "sched")
async def cb_sched(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    await state.clear()
    await safe_edit(cb, "<b>🗓 Настройка расписания света</b>", kb_schedule())
    await cb.answer()


@router.callback_query(F.data == "sched:toggle_pd")
async def cb_toggle_pd(cb: CallbackQuery) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    app_state["per_day"] = not app_state["per_day"]
    bump_config()
    await safe_edit(cb, "<b>🗓 Настройка расписания света</b>", kb_schedule())
    await cb.answer("Режим расписания обновлён")


@router.callback_query(F.data.startswith("sched:edit:"))
async def cb_edit_sched(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    target = cb.data.split(":")[2]
    await state.set_state(BotFSM.waiting_interval)
    await state.update_data(target=target)

    title = "общий график" if target == "daily" else f"день <b>{DAYS_RU[int(target)]}</b>"
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="09:00–21:00", callback_data=f"sched:set:{target}:09:00-21:00"),
            InlineKeyboardButton(text="08:00–20:00", callback_data=f"sched:set:{target}:08:00-20:00"),
        ],
        [
            InlineKeyboardButton(text="Выключить свет в этот день", callback_data=f"sched:set:{target}:off"),
        ],
        [InlineKeyboardButton(text="⬅️ Отмена", callback_data="sched")],
    ])
    await safe_edit(
        cb,
        f"Настройка ({title}).\nОтправь интервал текстом, например <code>09:00-21:00</code> (или слово <code>выкл</code>), либо выбери пресет:",
        kb,
    )
    await cb.answer()


def apply_schedule_target(target: str, on_str: Optional[str], off_str: Optional[str], enabled: bool) -> None:
    if target == "daily":
        app_state["daily"]["en"] = enabled
        if on_str and off_str:
            app_state["daily"]["on"] = on_str
            app_state["daily"]["off"] = off_str
    else:
        idx = int(target)
        app_state["days"][idx]["en"] = enabled
        if on_str and off_str:
            app_state["days"][idx]["on"] = on_str
            app_state["days"][idx]["off"] = off_str
    bump_config()


@router.callback_query(F.data.startswith("sched:set:"))
async def cb_preset_sched(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    _, _, target, val = cb.data.split(":", 3)
    if val == "off":
        apply_schedule_target(target, None, None, False)
    else:
        on_s, off_s = val.split("-")
        apply_schedule_target(target, on_s, off_s, True)
    await state.clear()
    await safe_edit(cb, "<b>🗓 Расписание сохранено</b>", kb_schedule())
    await cb.answer("Сохранено")


@router.message(BotFSM.waiting_interval)
async def msg_interval(msg: Message, state: FSMContext) -> None:
    if not is_allowed_user(msg.from_user.id):
        return
    data = await state.get_data()
    target = data.get("target", "daily")
    txt = (msg.text or "").strip().lower()

    if txt in ("выкл", "off", "0", "-"):
        apply_schedule_target(target, None, None, False)
    else:
        m = TIME_RE.match(txt)
        if not m:
            await msg.answer("Неверный формат. Введи интервал вида <code>09:00-21:00</code> или <code>выкл</code>.", parse_mode="HTML")
            return
        h1, m1, h2, m2 = map(int, m.groups())
        if not (0 <= h1 <= 23 and 0 <= m1 <= 59 and 0 <= h2 <= 23 and 0 <= m2 <= 59):
            await msg.answer("Часы должны быть 00–23, минуты 00–59.")
            return
        apply_schedule_target(target, f"{h1:02d}:{m1:02d}", f"{h2:02d}:{m2:02d}", True)

    await state.clear()
    await msg.answer("<b>🗓 Расписание сохранено</b>", reply_markup=kb_schedule(), parse_mode="HTML")


@router.callback_query(F.data == "settings")
async def cb_settings(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    await state.clear()
    await safe_edit(cb, "<b>⚙️ Настройки контроллера и камеры</b>", kb_settings())
    await cb.answer()


@router.callback_query(F.data.startswith("set:"))
async def cb_set_param(cb: CallbackQuery) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    parts = cb.data.split(":")
    if parts[1] == "utc":
        delta = int(parts[2])
        app_state["utc"] = max(-12, min(14, int(app_state["utc"]) + delta))
        bump_config()
    elif parts[1] == "rot":
        app_state["rotate"] = (int(app_state["rotate"]) + 90) % 360
        save_state()
    elif parts[1] == "swap":
        app_state["swap_bytes"] = not bool(app_state["swap_bytes"])
        save_state()
    await safe_edit(cb, "<b>⚙️ Настройки контроллера и камеры</b>", kb_settings())
    await cb.answer("Сохранено")


# --- Управление белым списком IP из Telegram ---
def add_cidr_to_whitelist(raw: str) -> Optional[str]:
    norm = normalize_cidr(raw)
    if not norm:
        return None
    nets = app_state.setdefault("allowed_nets", [])
    if norm not in nets:
        nets.append(norm)
        refresh_allowed_nets()
        save_state()
    if last_rejected_esp["ip"] and is_ip_allowed(last_rejected_esp["ip"]):
        last_rejected_esp["ip"] = ""
    return norm


@router.callback_query(F.data == "wl")
async def cb_whitelist(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    await state.clear()
    await safe_edit(cb, format_whitelist_text(), kb_whitelist())
    await cb.answer()


@router.callback_query(F.data.startswith("wl:add:"))
async def cb_wl_add(cb: CallbackQuery) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    cidr = cb.data.split(":", 2)[2]
    added = add_cidr_to_whitelist(cidr)
    if added:
        await safe_edit(cb, format_whitelist_text(), kb_whitelist())
        await cb.answer(f"Добавлено: {added}")
    else:
        await cb.answer("Некорректный адрес", show_alert=True)


@router.callback_query(F.data.startswith("wl:del:"))
async def cb_wl_del(cb: CallbackQuery) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    idx = int(cb.data.split(":")[2])
    nets = app_state.get("allowed_nets", [])
    if 0 <= idx < len(nets):
        removed = nets.pop(idx)
        refresh_allowed_nets()
        save_state()
        await safe_edit(cb, format_whitelist_text(), kb_whitelist())
        await cb.answer(f"Удалено: {removed}")
    else:
        await cb.answer()


@router.callback_query(F.data == "wl:manual")
async def cb_wl_manual(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_allowed_user(cb.from_user.id):
        return
    await state.set_state(BotFSM.waiting_cidr)
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="⬅️ Отмена", callback_data="wl")]
    ])
    await safe_edit(
        cb,
        "Отправь IP или подсеть в формате CIDR, например:\n"
        "<code>95.24.0.0/14</code> или <code>95.27.14.8</code>\n"
        "(подсеть <code>0.0.0.0/0</code> запрещена из соображений безопасности).",
        kb,
    )
    await cb.answer()


@router.message(BotFSM.waiting_cidr)
async def msg_cidr(msg: Message, state: FSMContext) -> None:
    if not is_allowed_user(msg.from_user.id):
        return
    added = add_cidr_to_whitelist(msg.text or "")
    if not added:
        await msg.answer(
            "Неверный формат (или запрещённый 0.0.0.0/0). Пример: <code>95.24.0.0/14</code>.",
            parse_mode="HTML",
        )
        return
    await state.clear()
    await msg.answer(format_whitelist_text(), reply_markup=kb_whitelist(), parse_mode="HTML")


async def cleanup_stale_jobs(bot: Bot) -> None:
    while True:
        await asyncio.sleep(15)
        now = time.time()
        expired = [jid for jid, job in photo_jobs.items() if now - job["created"] > 90]
        for jid in expired:
            job = photo_jobs.pop(jid, None)
            if job:
                try:
                    await bot.send_message(
                        job["chat_id"],
                        f"⏱ ESP32 не прислала все полосы фото (получено {len(job['bands'])}/{job['total']}).",
                    )
                except Exception:
                    pass


async def main() -> None:
    if not allowed_nets_parsed:
        log.warning("Белый список IP пуст — добавь подсети в .env или через Telegram-бота!")

    bot = Bot(token=BOT_TOKEN)
    dp = Dispatcher(storage=MemoryStorage())
    dp.include_router(router)

    web_app = web.Application(middlewares=[security_middleware], client_max_size=65536)
    web_app["bot"] = bot
    web_app.router.add_post("/esp/poll", handle_esp_poll)
    web_app.router.add_post("/esp/photo/band", handle_esp_band)

    runner = web.AppRunner(web_app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, HTTP_HOST, HTTP_PORT)
    await site.start()
    log.info("HTTP API (HMAC-SHA256) запущен на %s:%d | Белый список: %s", HTTP_HOST, HTTP_PORT, app_state.get("allowed_nets"))

    cleaner = asyncio.create_task(cleanup_stale_jobs(bot))
    try:
        await dp.start_polling(bot)
    finally:
        cleaner.cancel()
        await runner.cleanup()
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())
