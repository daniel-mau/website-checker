"""Stellt den Takt-Job bei cron-job.org passend zu schedule.json ein.

Laeuft in GitHub Actions (takt.yml), sobald die Steuerseite schedule.json aendert.
Braucht das Secret CRONJOB_API_KEY (cron-job.org Console > Settings > API).
Der Job wird ueber seine Adresse gefunden; Adresse, Methode, Kopfzeilen und
Inhalt werden jedes Mal komplett gesetzt. Die Anmeldung (GitHub-Schluessel)
bleibt unberuehrt.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = os.environ.get("CRONJOB_API", "https://api.cron-job.org")
REPO = os.environ.get("GITHUB_REPOSITORY", "daniel-mau/website-checker")
DISPATCH_URL = f"https://api.github.com/repos/{REPO}/actions/workflows/checker.yml/dispatches"
ALLOWED = (5, 10, 15, 30, 60)


def load_schedule(path="schedule.json"):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    interval = data.get("interval", 5)
    if interval not in ALLOWED:
        interval = 5
    return {"interval": interval, "active": data.get("active", True) is not False}


def minutes_for(interval):
    return [0] if interval >= 60 else list(range(0, 60, interval))


def desired_job(schedule):
    return {
        "enabled": schedule["active"],
        "url": DISPATCH_URL,
        "requestMethod": 1,  # POST
        "schedule": {
            "timezone": "Europe/Berlin",
            "expiresAt": 0,
            "hours": [-1],
            "mdays": [-1],
            "minutes": minutes_for(schedule["interval"]),
            "months": [-1],
            "wdays": [-1],
        },
        "extendedData": {
            "headers": {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
            "body": json.dumps({"ref": "main", "inputs": {"test_push": "false", "task": "", "source": "takt"}},
                               separators=(",", ":")),
        },
    }


def call(method, path, key, payload=None):
    req = urllib.request.Request(API + path, method=method, headers={
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }, data=json.dumps(payload).encode() if payload is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            body = res.read().decode() or "{}"
            return res.status, json.loads(body)
    except urllib.error.HTTPError as e:
        return e.code, {}


def fail(msg):
    print("Fehler: " + msg)
    sys.exit(1)


def main():
    key = os.environ.get("CRONJOB_API_KEY", "").strip()
    if not key:
        fail("Secret CRONJOB_API_KEY fehlt.")
    schedule = load_schedule()
    print(f"Gewuenscht: {'aktiv' if schedule['active'] else 'pausiert'}, alle {schedule['interval']} Minuten")

    status, data = call("GET", "/jobs", key)
    if status == 401:
        fail("cron-job.org lehnt den API-Schluessel ab (CRONJOB_API_KEY pruefen).")
    if status != 200:
        fail(f"Job-Liste nicht abrufbar (HTTP {status}).")
    jobs = [j for j in data.get("jobs", []) if j.get("url", "").rstrip("/") == DISPATCH_URL]
    if not jobs:
        fail("Kein Job mit der GitHub-Adresse bei cron-job.org gefunden.")
    if len(jobs) > 1:
        print(f"Hinweis: {len(jobs)} passende Jobs gefunden, alle werden eingestellt.")

    want = desired_job(schedule)
    for job in jobs:
        jid = job["jobId"]
        status, _ = call("PATCH", f"/jobs/{jid}", key, {"job": want})
        if status != 200:
            fail(f"Job {jid} liess sich nicht aendern (HTTP {status}).")
        time.sleep(0.3)
        status, got = call("GET", f"/jobs/{jid}", key)
        d = got.get("jobDetails", {})
        ok = (status == 200 and d.get("enabled") == want["enabled"]
              and sorted(d.get("schedule", {}).get("minutes", [])) == want["schedule"]["minutes"]
              and (d.get("extendedData") or {}).get("headers", {}).get("Accept") == "application/vnd.github+json"
              and ("auth" not in d or (d.get("auth") or {}).get("enable") is True))
        if not ok:
            fail(f"Job {jid} wurde geaendert, zeigt aber nicht den gewuenschten Stand.")
        print(f"Job {jid}: eingestellt.")
    print("Fertig.")


if __name__ == "__main__":
    main()
