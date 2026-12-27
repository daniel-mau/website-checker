#!/usr/bin/env python3
"""
Website-Checker (verschluesselt)
================================
Prueft alle Aufgaben und schickt bei Aenderungen eine Push-Nachricht ueber ntfy.
Laeuft in GitHub Actions, bedient wird es ueber die Steuerseite in docs/.

Datenschutz: Das Repo ist oeffentlich, deshalb liegen Aufgaben (config.enc) und
Status (state.enc) nur verschluesselt darin (AES-256-GCM). Der Schluessel wird aus
dem Login-Passwort abgeleitet (PBKDF2-SHA256, Salt und Runden in vault.json).
Der Lauf bekommt das Passwort ueber das Secret VAULT_PASSWORD. Protokolle,
Zusammenfassungen und Commit-Nachrichten enthalten keine Namen oder Adressen.

Aufgabentypen
- "website":     meldet, wenn sich der sichtbare Text einer Seite (oder eines
                 Bereichs per CSS-Selektor) aendert.
- "hostelworld": meldet, wenn auf Hostelworld fuer einen Zeitraum ein Bett frei wird.

ntfy-Themen: Secret NTFY_TOPIC ist das Basisthema. Eine Aufgabe meldet an
"<Basisthema>-<topic_suffix>", bei leerem topic_suffix an das Basisthema selbst.
"""
from __future__ import annotations

import base64
import datetime as dt
import difflib
import hashlib
import json
import os
import re
import sys
import unicodedata
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_FILE = Path("vault.json")
CONFIG_FILE = Path("config.enc")
STATE_FILE = Path("state.enc")

NTFY_BASE = os.environ.get("NTFY_TOPIC", "").strip()
NTFY_SERVER = os.environ.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
VAULT_PASSWORD = os.environ.get("VAULT_PASSWORD", "")
TEST_PUSH = os.environ.get("TEST_PUSH", "").lower() == "true"
ONLY_TASK = os.environ.get("ONLY_TASK", "").strip()
FAILS_BEFORE_ALERT = int(os.environ.get("FAILS_BEFORE_ALERT", "3"))
MAX_TEXT = 20_000   # gespeicherter Seitentext je Aufgabe (Zeichen)
MAX_EVENTS = 40     # Verlaufseintraege im Status

BLOCK_PATTERNS = [
    r"access denied", r"zugriff verweigert", r"captcha", r"verify you are (a )?human",
    r"are you a robot", r"just a moment", r"unusual traffic", r"request blocked",
]
SOLD_OUT_PATTERNS = [
    r"ausgebucht", r"keine verfügbarkeit", r"nicht verfügbar", r"keine (freien )?(betten|zimmer)",
    r"sold out", r"no availability", r"fully booked", r"not available",
]


# --- Verschluesselung -------------------------------------------------------
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def derive_key(password: str, vault: dict) -> bytes:
    pw = unicodedata.normalize("NFC", password).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", pw, b64d(vault["salt"]), int(vault["iterations"]), dklen=32)


def open_box(key: bytes, text: str):
    box = json.loads(text)
    return json.loads(AESGCM(key).decrypt(b64d(box["iv"]), b64d(box["data"]), None).decode("utf-8"))


def seal_box(key: bytes, obj) -> str:
    iv = os.urandom(12)
    data = AESGCM(key).encrypt(iv, json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), None)
    return json.dumps({"v": 1, "iv": b64e(iv), "data": b64e(data)}) + "\n"


def unlock() -> bytes | None:
    """Liefert den Schluessel oder None, wenn noch nichts eingerichtet ist."""
    if not VAULT_FILE.exists() or not CONFIG_FILE.exists():
        return None
    if not VAULT_PASSWORD:
        print("FEHLER: Secret VAULT_PASSWORD fehlt. Einrichtung auf der Steuerseite abschliessen.")
        sys.exit(1)
    vault = json.loads(VAULT_FILE.read_text(encoding="utf-8"))
    key = derive_key(VAULT_PASSWORD, vault)
    try:
        open_box(key, json.dumps(vault["check"]) if isinstance(vault["check"], dict) else vault["check"])
    except Exception:  # noqa: BLE001
        print("FEHLER: Secret VAULT_PASSWORD passt nicht zum Login-Passwort.")
        sys.exit(1)
    return key


# --- Allgemeines ------------------------------------------------------------
def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def stamp() -> str:
    return now().isoformat(timespec="seconds")


def topic_for(task: dict) -> str:
    if not NTFY_BASE:
        return ""
    suffix = str(task.get("topic_suffix") or "").strip()
    return f"{NTFY_BASE}-{suffix}" if suffix else NTFY_BASE


def notify(task: dict, title: str, message: str, priority: int = 3, tags=None, click=None, actions=None) -> bool:
    topic = topic_for(task)
    if not topic:
        print("WARNUNG: Secret NTFY_TOPIC fehlt, keine Push-Nachricht gesendet.")
        return False
    payload = {"topic": topic, "title": title, "message": message, "priority": priority}
    if tags:
        payload["tags"] = tags
    if click:
        payload["click"] = click
    if actions:
        payload["actions"] = actions
    req = urllib.request.Request(
        NTFY_SERVER + "/", data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            ok = 200 <= resp.status < 300
        print("Push gesendet." if ok else "Push fehlgeschlagen.")
        return ok
    except Exception:  # noqa: BLE001
        print("Push fehlgeschlagen.")
        return False


# --- Aufgaben-Helfer --------------------------------------------------------
def task_name(task: dict) -> str:
    return str(task.get("name") or task.get("id") or "Aufgabe")


def hw_base(task: dict) -> str:
    return str(task.get("hostel_url") or "").split("?")[0].split("#")[0]


def hw_url(task: dict) -> str:
    return f"{hw_base(task)}?from={task['check_in']}&to={task['check_out']}&guests={int(task.get('guests', 1))}"


def hw_label(task: dict) -> str:
    ci = dt.date.fromisoformat(task["check_in"])
    co = dt.date.fromisoformat(task["check_out"])
    g = int(task.get("guests", 1))
    return f"{ci:%d.%m.}–{co:%d.%m.%Y}, {g} {'Person' if g == 1 else 'Personen'}"


def task_url(task: dict) -> str:
    return hw_url(task) if task.get("type") == "hostelworld" else str(task.get("url") or "")


def task_key(task: dict) -> str:
    if task.get("type") == "hostelworld":
        return f"{hw_base(task)}|{task.get('check_in')}|{task.get('check_out')}|{int(task.get('guests', 1))}"
    return f"web|{task.get('url')}|{task.get('selector') or ''}"


def is_expired(task: dict) -> bool:
    if task.get("type") != "hostelworld":
        return False
    try:
        return now().date() >= dt.date.fromisoformat(task["check_in"])
    except Exception:  # noqa: BLE001
        return False


# --- Browser ----------------------------------------------------------------
def accept_cookies(page) -> None:
    for sel in ("#onetrust-accept-btn-handler", "#didomi-notice-agree-button", "button#accept-recommended-btn-handler"):
        try:
            page.click(sel, timeout=1_000)
            return
        except Exception:  # noqa: BLE001
            pass
    for name in ("Alle akzeptieren", "Alle Cookies akzeptieren", "Akzeptieren", "Zustimmen", "Accept all", "Accept All", "Accept"):
        try:
            button = page.get_by_role("button", name=name, exact=True)
            if button.count():
                button.first.click(timeout=1_500)
                return
        except Exception:  # noqa: BLE001
            pass


def open_page(browser, url: str, capture: bool = False):
    user_agent = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/{browser.version} Safari/537.36"
    )
    context = browser.new_context(
        locale="de-DE", timezone_id="Europe/Berlin", user_agent=user_agent,
        viewport={"width": 1366, "height": 900},
    )
    context.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined});")
    page = context.new_page()
    responses = []
    if capture:
        page.on("response", lambda r: responses.append(r) if "availab" in r.url.lower() else None)
    main_response = page.goto(url, wait_until="domcontentloaded", timeout=60_000)
    http_status = main_response.status if main_response else None
    accept_cookies(page)
    try:
        page.wait_for_load_state("networkidle", timeout=20_000)
    except Exception:  # noqa: BLE001
        pass
    page.wait_for_timeout(3_000)
    return context, page, http_status, responses


def looks_blocked(http_status, text: str) -> bool:
    low = (text or "").lower()
    if http_status and http_status >= 400:
        return True
    return len(low) < 3_000 and any(re.search(p, low) for p in BLOCK_PATTERNS)


# --- Typ: Hostelworld -------------------------------------------------------
def find_room_blocks(obj, depth: int = 0):
    if depth > 8:
        return
    if isinstance(obj, dict):
        rooms = obj.get("rooms")
        if isinstance(rooms, dict) and any(k in rooms for k in ("dorms", "privates")):
            yield rooms
        for value in obj.values():
            yield from find_room_blocks(value, depth + 1)
    elif isinstance(obj, list):
        for value in obj:
            yield from find_room_blocks(value, depth + 1)


def is_bookable(room: dict) -> bool:
    for key in ("totalBedsAvailable", "bedsAvailable", "availableBeds", "numberOfBedsAvailable"):
        if key in room:
            try:
                return float(room[key]) > 0
            except (TypeError, ValueError):
                pass
    return True


def describe_room(room: dict) -> str:
    name = room.get("name") or room.get("roomTypeName") or room.get("description") or "Zimmer"
    price = None
    for key in ("lowestPricePerNight", "lowestPrice", "averagePrice", "price"):
        p = room.get(key)
        if isinstance(p, dict) and p.get("value") is not None:
            price = f"{p.get('value')} {p.get('currency', '')}".strip()
            break
        if isinstance(p, (int, float)) or (isinstance(p, str) and p):
            price = str(p)
            break
    return f"{name} (ab {price}/Nacht)" if price else str(name)


def evaluate_hostel(task: dict, api_payloads: list, page_text: str, http_status) -> dict:
    m = re.search(r"/(\d{3,})(?:[/?#]|$)", hw_base(task))
    prop = m.group(1) if m else None
    relevant = [p for p in api_payloads if prop and prop in p.get("url", "")] or api_payloads
    blocks = [b for p in relevant for b in find_room_blocks(p.get("data"))]
    if blocks:
        rooms = []
        for block in blocks:
            for kind in ("dorms", "privates"):
                for room in block.get(kind) or []:
                    if isinstance(room, dict) and is_bookable(room):
                        rooms.append(describe_room(room))
        rooms = list(dict.fromkeys(rooms))
        if rooms:
            return {"status": "available", "detail": "; ".join(rooms[:5])}
        return {"status": "sold_out", "detail": "Hostelworld meldet keine freien Zimmer."}
    if looks_blocked(http_status, page_text):
        return {"status": "error", "detail": f"Seite blockiert oder nicht erreichbar (HTTP {http_status})."}
    if any(re.search(p, (page_text or "").lower()) for p in SOLD_OUT_PATTERNS):
        return {"status": "sold_out", "detail": "Seite zeigt keine Verfügbarkeit."}
    return {"status": "error", "detail": "Verfügbarkeit nicht eindeutig erkennbar."}


def check_hostel(browser, task: dict) -> dict:
    context, page, http_status, responses = open_page(browser, hw_url(task), capture=True)
    try:
        payloads = []
        for r in responses:
            try:
                if "json" in (r.headers.get("content-type") or "").lower():
                    payloads.append({"url": r.url, "status": r.status, "data": r.json()})
            except Exception:  # noqa: BLE001
                pass
        text = page.inner_text("body") if page.query_selector("body") else ""
        return evaluate_hostel(task, payloads, text, http_status)
    finally:
        context.close()


def decide_hostel(task: dict, st: dict, result: dict):
    name, url, label = task_name(task), hw_url(task), hw_label(task)
    status, prev = result["status"], st.get("status")
    if status == "error":
        return fail(task, st, result, url)
    summary = recovered(task, st, result)
    if status == "available":
        last = st.get("last_alert")
        remind = int(task.get("remind_minutes", 60) or 0)
        due = prev != "available" or not last or (
            remind > 0 and (now() - dt.datetime.fromisoformat(last)).total_seconds() >= remind * 60)
        if due:
            notify(task, f"Bett frei: {name}" if prev != "available" else f"Immer noch frei: {name}",
                   f"{label}\n{result['detail']}\nTippen öffnet die Buchungsseite.",
                   priority=5, tags=["bed", "tada"], click=url,
                   actions=[{"action": "view", "label": "Jetzt buchen", "url": url}])
            st["last_alert"] = stamp()
        if prev != "available":
            summary = "Bett frei!"
    else:
        if prev == "available":
            notify(task, f"Wieder ausgebucht: {name}", label, priority=2, tags=["no_entry"])
            summary = "wieder ausgebucht"
        elif prev is None:
            notify(task, f"Aufgabe aktiv: {name}",
                   f"{label}: aktuell ausgebucht. Du bekommst eine Nachricht, sobald ein Bett frei wird.",
                   priority=2, tags=["eyes"], click=url)
            summary = "ausgebucht, wird überwacht"
        st.pop("last_alert", None)
    if prev != status:
        st["since"] = stamp()
    st["status"], st["detail"] = status, result["detail"]
    return st, summary


# --- Typ: Website -----------------------------------------------------------
def normalize(text: str) -> str:
    lines = [re.sub(r"\s+", " ", line).strip() for line in (text or "").splitlines()]
    return "\n".join(line for line in lines if line)[:MAX_TEXT]


def check_website(browser, task: dict) -> dict:
    url = str(task.get("url") or "")
    if not url.startswith(("http://", "https://")):
        return {"status": "error", "detail": "Ungültige Adresse."}
    selector = str(task.get("selector") or "").strip()
    context, page, http_status, _ = open_page(browser, url)
    try:
        if selector:
            loc = page.locator(selector)
            if loc.count() == 0:
                return {"status": "error", "detail": f"Bereich „{selector}“ nicht gefunden."}
            raw = "\n".join(loc.all_inner_texts())
        else:
            raw = page.inner_text("body") if page.query_selector("body") else ""
        text = normalize(raw)
        if looks_blocked(http_status, text):
            return {"status": "error", "detail": f"Seite blockiert oder nicht erreichbar (HTTP {http_status})."}
        if not text:
            return {"status": "error", "detail": "Kein Text auf der Seite gefunden."}
        return {"status": "ok", "text": text, "detail": f"{len(text)} Zeichen gelesen"}
    finally:
        context.close()


def diff_summary(old: str, new: str):
    added, removed = [], []
    for line in difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0):
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith("+"):
            added.append(line[1:].strip())
        elif line.startswith("-"):
            removed.append(line[1:].strip())
    return [a for a in added if a], [r for r in removed if r]


def short(text: str, n: int = 120) -> str:
    return text if len(text) <= n else text[: n - 1] + "…"


def decide_website(task: dict, st: dict, result: dict):
    name, url = task_name(task), str(task.get("url") or "")
    if result["status"] == "error":
        return fail(task, st, result, url)
    summary = recovered(task, st, result)
    text = result["text"]
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if not st.get("hash"):
        notify(task, f"Aufgabe aktiv: {name}",
               "Ausgangsstand gespeichert. Du bekommst eine Nachricht, sobald sich die Seite ändert.",
               priority=2, tags=["eyes"], click=url)
        st.update(hash=digest, text=text, since=stamp(), status="watching", detail="Ausgangsstand gespeichert")
        return st, "Ausgangsstand gespeichert"
    if digest != st["hash"]:
        added, removed = diff_summary(st.get("text", ""), text)
        parts = [f"+ {short(a)}" for a in added[:4]] + [f"− {short(r)}" for r in removed[:3]]
        more = max(0, len(added) - 4) + max(0, len(removed) - 3)
        if more:
            parts.append(f"… und {more} weitere Zeilen")
        message = "\n".join(parts) or "Der Inhalt hat sich geändert."
        notify(task, f"Geändert: {name}", message[:1500], priority=4, tags=["bell"], click=url,
               actions=[{"action": "view", "label": "Seite öffnen", "url": url}])
        headline = short(added[0], 80) if added else (f"entfernt: {short(removed[0], 70)}" if removed else "Inhalt geändert")
        st.update(hash=digest, text=text, last_change=stamp(), status="changed", detail=headline,
                  changes=int(st.get("changes", 0)) + 1)
        return st, f"geändert: {headline}"
    return st, summary


# --- Gemeinsam: Fehler ------------------------------------------------------
def fail(task: dict, st: dict, result: dict, url: str):
    st["fail_count"] = int(st.get("fail_count", 0)) + 1
    st["error_detail"] = result["detail"]
    summary = None
    if st["fail_count"] >= FAILS_BEFORE_ALERT and not st.get("error_notified"):
        notify(task, f"Prüfung klappt nicht: {task_name(task)}",
               f"{st['fail_count']} Fehlversuche in Folge. {result['detail']}", priority=3, tags=["warning"], click=url)
        st["error_notified"] = True
        summary = f"Fehler: {result['detail']}"
    return st, summary


def recovered(task: dict, st: dict, result: dict):
    summary = None
    if st.get("error_notified"):
        notify(task, f"Läuft wieder: {task_name(task)}", result.get("detail", ""), priority=2, tags=["white_check_mark"])
        summary = "läuft wieder"
    st["fail_count"] = 0
    st["error_notified"] = False
    st.pop("error_detail", None)
    return summary


# --- Ablauf -----------------------------------------------------------------
def main() -> int:
    key = unlock()
    if key is None:
        print("Noch nicht eingerichtet, nichts zu tun.")
        return 0

    cfg = open_box(key, CONFIG_FILE.read_text(encoding="utf-8"))
    tasks = [t for t in cfg.get("tasks", []) if isinstance(t, dict) and t.get("id")]
    state = open_box(key, STATE_FILE.read_text(encoding="utf-8")) if STATE_FILE.exists() else {}
    before = json.dumps(state, sort_keys=True, ensure_ascii=False)
    tstates = state.setdefault("tasks", {})
    events = state.setdefault("events", [])
    ids = {t["id"] for t in tasks}
    for k in list(tstates):
        if k not in ids:
            del tstates[k]

    selected = [t for t in tasks if not ONLY_TASK or t["id"] == ONLY_TASK]
    if TEST_PUSH:
        for t in selected:
            notify(t, f"Test: {task_name(t)}", "Push funktioniert. Diese Nachricht kam über GitHub vom Website-Checker.",
                   priority=3, tags=["test_tube"], click=task_url(t) or None)

    runnable = [t for t in selected if t.get("active", True) and not is_expired(t)]
    counts = {"geprüft": 0, "Änderungen": 0, "Fehler": 0}
    if runnable:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--disable-blink-features=AutomationControlled"])
            for i, t in enumerate(runnable, 1):
                st = tstates.get(t["id"]) or {}
                tkey = task_key(t)
                if st.get("key") != tkey:
                    st = {"key": tkey}
                try:
                    result = check_hostel(browser, t) if t.get("type") == "hostelworld" else check_website(browser, t)
                except Exception as exc:  # noqa: BLE001  (keine Details ins oeffentliche Protokoll)
                    result = {"status": "error", "detail": f"Technischer Fehler: {type(exc).__name__}: {exc}"[:300]}
                counts["geprüft"] += 1
                if result["status"] == "error":
                    counts["Fehler"] += 1
                print(f"Aufgabe {i}: {'Fehler' if result['status'] == 'error' else 'geprüft'}")
                decide = decide_hostel if t.get("type") == "hostelworld" else decide_website
                st, summary = decide(t, st, result)
                st["key"] = tkey
                tstates[t["id"]] = st
                if summary:
                    if "geändert" in summary or "frei" in summary:
                        counts["Änderungen"] += 1
                    events.append({"t": stamp(), "task": t["id"], "name": task_name(t), "text": summary})
            browser.close()

    del events[:-MAX_EVENTS]
    if json.dumps(state, sort_keys=True, ensure_ascii=False) != before:
        STATE_FILE.write_text(seal_box(key, state), encoding="utf-8")

    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("## Website-Checker\n\n" + ", ".join(f"{v} {k}" for k, v in counts.items()) + "\n")
    print(", ".join(f"{v} {k}" for k, v in counts.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
