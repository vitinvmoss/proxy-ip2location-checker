from flask import Flask, render_template, request, jsonify, redirect, url_for, make_response
from werkzeug.middleware.proxy_fix import ProxyFix
import os
import time
import hmac
import hashlib
import secrets
import threading
import copy
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

from checker import check_proxy, detect_exit_ip, parse_proxy, parse_bare_ip, proxy_url, sanitize_error

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

SECRET = os.environ.get("FLASK_SECRET_KEY", "").strip() or secrets.token_urlsafe(48)
APP_PASSWORD = os.environ.get("APP_PASSWORD", "").strip()
COOKIE = "proxy_checker_auth"
MAX_AGE = 30 * 24 * 3600
MAX_PROXIES = 20
MAX_CONCURRENT = 4
# Phase 1 only spawns curl subprocesses (cheap). With 20 slow residential
# gateways, 4-wide detection could take ~10 minutes before any row resolved --
# long enough for a phone browser to suspend polling and Render Free to sleep,
# losing the job. Run detection wider; phase 3 keeps MAX_CONCURRENT because each
# full check fans out into several provider threads.
DETECT_CONCURRENT = 8

JOBS = {}
LOCK = threading.Lock()


def token():
    t = str(int(time.time()))
    sig = hmac.new(SECRET.encode(), t.encode(), hashlib.sha256).hexdigest()
    return f"{t}.{sig}"


def valid_token(value):
    try:
        ts_s, sig = value.split(".", 1)
        ts = int(ts_s)
        if abs(time.time() - ts) > MAX_AGE:
            return False
        expected = hmac.new(SECRET.encode(), ts_s.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False


def authenticated():
    return valid_token(request.cookies.get(COOKIE, ""))


@app.before_request
def gate():
    if not APP_PASSWORD or request.endpoint in {"login", "login_post", "static", "healthz"}:
        return None
    if authenticated():
        return None
    if request.path.startswith("/api/"):
        return jsonify(error="Authentication required."), 401
    return redirect(url_for("login"))


@app.get("/healthz")
def healthz():
    return "ok", 200


@app.get("/login")
def login():
    return render_template("login.html")


@app.post("/login")
def login_post():
    if hmac.compare_digest(request.form.get("password", ""), APP_PASSWORD):
        response = make_response(redirect("/"))
        response.set_cookie(
            COOKIE,
            token(),
            max_age=MAX_AGE,
            secure=True,
            httponly=True,
            samesite="Lax",
            path="/",
        )
        return response
    return render_template("login.html", error="Incorrect password."), 401


@app.get("/logout")
def logout():
    response = make_response(redirect("/login"))
    response.delete_cookie(COOKIE, path="/")
    return response


@app.get("/")
def index():
    return render_template("index.html")


def worker(job_id, lines):
    def finish_row(idx, row):
        """Publish one finished row and count it.

        Every write goes through here so `completed` can never drift from the
        rows the UI sees, and so a job that was cleaned up mid-run (rather
        than a vanished job_id) cannot raise inside this thread and leave the
        job frozen at "running" forever.
        """
        with LOCK:
            job = JOBS.get(job_id)
            if job is None:
                return
            job["results"][idx] = row
            job["completed"] += 1

    def mark_failed(idx, message):
        finish_row(idx, {
            "index": idx,
            "proxy": lines[idx],
            "status": "failed",
            "error": message,
            "summary": None,
            "ipquality_status": None,
        })

    with LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return
        job["status"] = "running"
        job["phase"] = "detecting"

    # Phase 1: exit-IP detection for every proxy (also acts as the fail-fast
    # pre-flight: dead or rejected proxies die here instead of occupying a
    # full check slot). Each row is published the moment ITS OWN detection
    # finishes: dead proxies are marked failed + counted right away, live ones
    # move to "checking". Publishing per-row (instead of only after the whole
    # pass) keeps the table and the counter moving for slow batches -- 20
    # residential proxies at 4 concurrent can spend minutes in this phase,
    # and with the old code the UI sat at a blank 0/20 the entire time, which
    # is indistinguishable from being broken. The error is kept so failed
    # rows can explain WHY (gateway HTTP rejection vs timeout vs unreachable).
    exit_ips = [None] * len(lines)
    with ThreadPoolExecutor(max_workers=DETECT_CONCURRENT) as executor:
        future_map = {
            executor.submit(_detect_for_line, line): idx
            for idx, line in enumerate(lines)
        }
        for future in as_completed(future_map):
            idx = future_map[future]
            try:
                ip, error = future.result()
            except Exception as exc:
                ip, error = None, sanitize_error(exc)
            exit_ips[idx] = ip
            if ip is None:
                _proxy, parse_error = parse_proxy(lines[idx])
                message = parse_error or (
                    f"Detection failed: {error}."
                    if error
                    else "Proxy unreachable (no exit IP returned)."
                )
                mark_failed(idx, message)
            else:
                with LOCK:
                    job = JOBS.get(job_id)
                    if job is not None and job["results"][idx]:
                        job["results"][idx]["status"] = "checking"

    # Phase 2: group proxies sharing the same exit IP. The first member of
    # each group gets the full check; the rest get its result cloned, so
    # identical exit IPs are never checked twice in a job.
    primaries = {}   # exit_ip -> index of the proxy that will be fully checked
    clone_map = {}   # idx -> primary idx
    for idx, ip in enumerate(exit_ips):
        if ip is None:
            continue
        if ip in primaries:
            clone_map[idx] = primaries[ip]
        else:
            primaries[ip] = idx

    # Phase 3: full check for each unique exit IP.
    with LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return
        job["phase"] = "checking"

    primary_results = {}
    with ThreadPoolExecutor(max_workers=MAX_CONCURRENT) as executor:
        future_map = {
            executor.submit(check_proxy, lines[p_idx], exit_ip): (p_idx, exit_ip)
            for exit_ip, p_idx in primaries.items()
        }
        for future in as_completed(future_map):
            p_idx, exit_ip = future_map[future]
            try:
                result = future.result()
            except Exception as exc:
                result = {"status": "failed", "error": sanitize_error(exc)}
            result.update({
                "index": p_idx,
                "proxy": lines[p_idx],
                "summary": result.get("summary"),
                # The direct engine either answers or doesn't per provider;
                # there is no relay/lite-mode state anymore.
                "ipquality_status": "complete" if result.get("status") == "online" else None,
                "deduplicated": False,
            })
            primary_results[exit_ip] = result
            finish_row(p_idx, result)

    # Phase 4: clone primary results onto proxies that share the same exit IP.
    for idx, p_idx in clone_map.items():
        source = primary_results.get(exit_ips[p_idx])
        if source is None:
            clone = {
                "index": idx,
                "proxy": lines[idx],
                "status": "failed",
                "error": "Primary check for this exit IP failed.",
                "summary": None,
                "ipquality_status": None,
            }
        else:
            clone = copy.deepcopy(source)
            clone["index"] = idx
            clone["proxy"] = lines[idx]
            clone["deduplicated"] = True
            clone["same_exit_ip_as"] = lines[p_idx]
            if clone.get("summary"):
                clone["summary"] = dict(clone["summary"])
                clone["summary"]["deduplicated_from"] = lines[p_idx]
        finish_row(idx, clone)

    with LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return
        job["status"] = "done"
        job["phase"] = "done"


def _detect_for_line(line):
    proxy, parse_error = parse_proxy(line)
    if proxy:
        return detect_exit_ip(proxy_url(proxy))
    # A bare IP needs no exit detection: it is its own address.
    bare_ip = parse_bare_ip(line)
    if bare_ip:
        return bare_ip, None
    return None, None


@app.post("/api/start")
def start_job():
    payload = request.get_json(silent=True) or {}
    text = payload.get("text", "")
    if not isinstance(text, str):
        return jsonify(error="Invalid proxy list."), 400

    lines = []
    seen = set()
    for raw in text.splitlines():
        line = raw.strip()
        if line and line not in seen:
            seen.add(line)
            lines.append(line)

    if not lines:
        return jsonify(error="Paste at least one proxy."), 400
    if len(lines) > MAX_PROXIES:
        return jsonify(error=f"Maximum {MAX_PROXIES} proxies per run."), 400

    job_id = uuid.uuid4().hex
    with LOCK:
        JOBS[job_id] = {
            "status": "queued",
            "phase": "queued",
            # Prefill one visible row per proxy so the table is never blank
            # while phase 1 runs (rows are replaced in place as they finish).
            "results": [
                {
                    "index": idx,
                    "proxy": line,
                    "status": "detecting",
                    "error": None,
                    "summary": None,
                    "ipquality_status": None,
                }
                for idx, line in enumerate(lines)
            ],
            "completed": 0,
            "total": len(lines),
            "created": time.time(),
        }

    threading.Thread(target=worker, args=(job_id, lines), daemon=True).start()
    return jsonify(job_id=job_id, total=len(lines))


@app.get("/api/job/<job_id>")
def get_job(job_id):
    with LOCK:
        job = JOBS.get(job_id)
    if not job:
        return jsonify(error="Job not found."), 404
    return jsonify(job)


@app.post("/api/clear")
def clear_jobs():
    cutoff = time.time() - 3600
    with LOCK:
        for job_id in list(JOBS):
            if JOBS[job_id].get("created", 0) < cutoff:
                JOBS.pop(job_id, None)
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
