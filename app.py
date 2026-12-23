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
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED

from checker import check_proxy, detect_exit_ip, parse_proxy, parse_bare_ip, proxy_url, sanitize_error

app = Flask(__name__)
app.logger.setLevel("INFO")
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

SECRET = os.environ.get("FLASK_SECRET_KEY", "").strip() or secrets.token_urlsafe(48)
APP_PASSWORD = os.environ.get("APP_PASSWORD", "").strip()
COOKIE = "proxy_checker_auth"
MAX_AGE = 30 * 24 * 3600
MAX_PROXIES = 20
MAX_CONCURRENT = 4
MAX_DETECT_CONCURRENT = 8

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
    probe_ip = request.args.get("__ipqs_probe")
    if probe_ip:
        import checker as _checker
        mode = request.args.get("__mode", "auto")
        try:
            if mode == "raw":
                body, status, headers = _checker._fetch(
                    f"{_checker.IPQS_WEB_URL}/{probe_ip}",
                    headers={
                        "Accept": "application/json",
                        "Content-Type": "application/json",
                        "Origin": "https://www.ipqualityscore.com",
                        "Referer": _checker.IPQS_WEB_REFERER,
                    },
                    allow_http_error=True,
                    method="POST",
                    data='{"request_id": null}',
                    user_agent=_checker.UA,
                    return_headers=True,
                )
                return jsonify({
                    "ok": True,
                    "mode": mode,
                    "status": status,
                    "headers": headers,
                    "body": (body or "")[:1200],
                }), 200
            if mode == "flow":
                page_url = request.args.get(
                    "__page", "https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test"
                )
                page_body, page_status, page_headers = _checker._fetch(
                    page_url,
                    headers={"Accept": "text/html,application/xhtml+xml"},
                    allow_http_error=True,
                    user_agent=_checker.UA,
                    return_headers=True,
                )
                cookie = (page_headers or {}).get("set-cookie", "").split(";", 1)[0]
                post_body, post_status, post_headers = _checker._fetch(
                    f"{_checker.IPQS_WEB_URL}/{probe_ip}",
                    headers={
                        "Accept": "application/json",
                        "Content-Type": "application/json",
                        "Origin": "https://www.ipqualityscore.com",
                        "Referer": page_url,
                        **({"Cookie": cookie} if cookie else {}),
                    },
                    allow_http_error=True,
                    method="POST",
                    data='{"request_id": null}',
                    user_agent=_checker.UA,
                    return_headers=True,
                )
                retry_cookie = (
                    (post_headers or {}).get("set-cookie", "").split(";", 1)[0]
                )
                retry_body, retry_status, retry_headers = (None, None, {})
                if retry_cookie:
                    retry_body, retry_status, retry_headers = _checker._fetch(
                        f"{_checker.IPQS_WEB_URL}/{probe_ip}",
                        headers={
                            "Accept": "application/json",
                            "Content-Type": "application/json",
                            "Origin": "https://www.ipqualityscore.com",
                            "Referer": page_url,
                            "Cookie": retry_cookie,
                        },
                        allow_http_error=True,
                        method="POST",
                        data='{"request_id": null}',
                        user_agent=_checker.UA,
                        return_headers=True,
                    )
                return jsonify({
                    "ok": True,
                    "mode": mode,
                    "page_status": page_status,
                    "page_title": (page_body or "")[:300],
                    "page_set_cookie": (page_headers or {}).get("set-cookie"),
                    "cookie_used": cookie,
                    "post_status": post_status,
                    "post_headers": post_headers,
                    "post_body": (post_body or "")[:1200],
                    "retry_cookie": retry_cookie,
                    "retry_status": retry_status,
                    "retry_headers": retry_headers,
                    "retry_body": (retry_body or "")[:1200],
                }), 200
            if mode == "variants":
                page_url = "https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test"
                page_body, page_status, page_headers = _checker._fetch(
                    page_url,
                    headers={"Accept": "text/html,application/xhtml+xml"},
                    allow_http_error=True,
                    user_agent=_checker.UA,
                    return_headers=True,
                )
                consent = (page_headers or {}).get("set-cookie", "").split(";", 1)[0]
                url = f"{_checker.IPQS_WEB_URL}/{probe_ip}"
                results = []

                def do_post(label, cookie, body, content_type="application/json"):
                    headers = {
                        "Accept": "application/json",
                        "Content-Type": content_type,
                        "Origin": "https://www.ipqualityscore.com",
                        "Referer": page_url,
                    }
                    if cookie:
                        headers["Cookie"] = cookie
                    out_body, out_status, out_headers = _checker._fetch(
                        url,
                        headers=headers,
                        allow_http_error=True,
                        method="POST",
                        data=body,
                        user_agent=_checker.UA,
                        return_headers=True,
                    )
                    results.append({
                        "label": label,
                        "cookie": cookie,
                        "body": body,
                        "status": out_status,
                        "set_cookie": (out_headers or {}).get("set-cookie"),
                        "response": (out_body or "")[:500],
                    })

                do_post("baseline", "", '{"request_id":null}')
                session = results[-1]["set_cookie"].split(";", 1)[0] if results[-1]["set_cookie"] else ""
                do_post("session", session, '{"request_id":null}')
                do_post("both", (consent + "; " if consent else "") + session, '{"request_id":null}')
                do_post("empty_json", (consent + "; " if consent else "") + session, "{}")
                do_post("text_plain", (consent + "; " if consent else "") + session,
                        '{"request_id":null}', "text/plain;charset=UTF-8")
                return jsonify({
                    "ok": True,
                    "mode": mode,
                    "page_status": page_status,
                    "consent": consent,
                    "results": results,
                }), 200
            if mode == "web":
                fields = _checker._lookup_ipqs_web(probe_ip)
            else:
                fields = _checker._lookup_ipqs(probe_ip)
            return jsonify({
                "ok": True,
                "mode": mode,
                "fields": {
                    key: fields.get(key)
                    for key in (
                        "recent_abuse", "proxy", "vpn", "tor", "hosting",
                        "fraud_score", "isp", "label", "is_crawler",
                    )
                },
            }), 200
        except Exception as exc:
            return jsonify({"ok": False, "mode": mode, "error": str(exc)}), 200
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
    started = time.monotonic()

    def finish(idx, result, primary=None):
        row = copy.deepcopy(result)
        row.update(index=idx, proxy=lines[idx],
                   ipquality_status="complete" if result.get("status") == "online" else None,
                   deduplicated=primary is not None and primary != idx)
        row.setdefault("summary", None)
        if row["deduplicated"]:
            row["same_exit_ip_as"] = lines[primary]
            if row.get("summary"):
                row["summary"]["deduplicated_from"] = lines[primary]
        with LOCK:
            job = JOBS.get(job_id)
            if job and job["results"][idx]["status"] not in {"online", "failed"}:
                job["results"][idx] = row
                job["completed"] += 1
                app.logger.info("Job %s progress %s/%s", job_id, job["completed"], job["total"])
                if row.get("error"):
                    app.logger.warning("Job %s entry %s failed: %s", job_id, idx + 1,
                                       sanitize_error(row["error"]))

    try:
        with LOCK:
            if job_id not in JOBS:
                return
            JOBS[job_id]["status"] = "running"
        # A fast proxy can finish while another is still detecting. Separate
        # pools prevent slow detection from occupying every provider slot.
        with ThreadPoolExecutor(max_workers=MAX_DETECT_CONCURRENT) as detectors, \
                ThreadPoolExecutor(max_workers=MAX_CONCURRENT) as checkers:
            pending = {detectors.submit(_detect_for_line, line): ("detect", idx)
                       for idx, line in enumerate(lines)}
            groups = {}
            while pending:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    kind, key = pending.pop(future)
                    if kind == "detect":
                        idx = key
                        try:
                            ip, error = future.result()
                        except Exception as exc:
                            ip, error = None, sanitize_error(exc)
                        if not ip:
                            _, parse_error = parse_proxy(lines[idx])
                            message = (f"Detection failed: {error}." if error else
                                       parse_error or "Proxy unreachable (no exit IP returned).")
                            finish(idx, {"status": "failed", "error": message})
                            continue
                        with LOCK:
                            job = JOBS.get(job_id)
                            if not job:
                                return
                            job["results"][idx].update(status="checking", summary={"ip": ip})
                        if ip not in groups:
                            groups[ip] = {"primary": idx, "members": [], "result": None}
                            pending[checkers.submit(check_proxy, lines[idx], ip)] = ("check", ip)
                        group = groups[ip]
                        group["members"].append(idx)
                        if group["result"] is not None:
                            finish(idx, group["result"], group["primary"])
                    else:
                        group = groups[key]
                        try:
                            result = future.result()
                        except Exception as exc:
                            result = {"status": "failed", "error": sanitize_error(exc)}
                        group["result"] = result
                        for idx in group["members"]:
                            finish(idx, result, group["primary"])
        with LOCK:
            if job_id in JOBS:
                JOBS[job_id]["status"] = "done"
        app.logger.info("Job %s done in %.1fs", job_id, time.monotonic() - started)
    except Exception as exc:
        # Never strand a job as running when its coordinator fails.
        message = "Check stopped: " + sanitize_error(exc)
        with LOCK:
            job = JOBS.get(job_id)
            if job:
                for row in job["results"]:
                    if row["status"] not in {"online", "failed"}:
                        row.update(status="failed", error=message)
                job.update(status="failed", error=message, completed=len(lines))
        app.logger.error("Job %s coordinator failed: %s", job_id, sanitize_error(exc))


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
            "results": [
                {"index": idx, "proxy": line, "status": "detecting", "summary": None}
                for idx, line in enumerate(lines)
            ],
            "completed": 0,
            "total": len(lines),
            "created": time.time(),
        }

    app.logger.info("Job %s started with %s entries", job_id, len(lines))
    threading.Thread(target=worker, args=(job_id, lines), daemon=True).start()
    return jsonify(job_id=job_id, total=len(lines))


@app.get("/api/job/<job_id>")
def get_job(job_id):
    with LOCK:
        job = copy.deepcopy(JOBS.get(job_id))
    if not job:
        return jsonify(error="Job not found."), 404
    response = jsonify(job)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/api/clear")
def clear_jobs():
    cutoff = time.time() - 3600
    with LOCK:
        for job_id in list(JOBS):
            if (JOBS[job_id].get("created", 0) < cutoff
                    and JOBS[job_id].get("status") in {"done", "failed"}):
                JOBS.pop(job_id, None)
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
