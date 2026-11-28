# Proxy IPQuality Checker v5

Cloud web UI for small personal batches of `host:port:username:password` proxies.

## Architecture
The web app checks proxies directly — no separate script runs in the container:

1. **Exit-IP detection**: each line is curled until its exit IP is known (curl handles http/socks4/socks5 uniformly, which urllib does not). Detection retries once and mixes HTTPS/HTTP endpoints because some residential gateways refuse CONNECT while still forwarding plain HTTP. Detection runs 8 at a time; every row is published as its own detection finishes, so the table and counter tick live.
2. **Dedup**: proxies sharing an exit IP are grouped. The first member gets the full check; the rest receive its result cloned (flagged `deduplicated` in the UI).
3. **Lookups**: each unique exit IP is queried in parallel against Scamalytics, the IP2Location free demo page, ipinfo.io and whoer.com, plus whoer.to through the proxy itself. Every lookup has a hard 30s wall-clock ceiling (and IPv4-first DNS ordering), so one stalled or unreachable provider can never hang a job.

Jobs run in background threads; the browser polls `/api/job/<id>`, so Gunicorn is never blocked. The UI shows per-row progress with a phase indicator, retries transient connection failures (5 tries) and a vanished job (20 tries, covering a Render cold start) before reporting it, automatically restarts a lost batch once, re-enables the button on every failure path, and gives up after 25 minutes rather than polling forever.

The upstream https://github.com/xykt/IPQuality project powered earlier versions. Its patched script is retained at `ipquality/ip.sh` but **is not invoked at runtime** — see `IPQUALITY_NOTICE.txt`, `FOCUSED_ENGINE_NOTICE.txt` and `RELAY_BLOCK_NOTICE.txt`.

## Render
Use Docker runtime. Start command is already in Dockerfile. Set `APP_PASSWORD` and `FLASK_SECRET_KEY` as Render environment variables — those are the only two; the direct lookups need no provider API keys.

## Security
Proxy credentials are used only as the proxy's own upstream (curl's `-x` argument during exit-IP detection and the whoer.to check). Provider lookups are direct, host-side requests that carry only the detected exit IP — never credentials. Never commit credentials or secrets.

## Limits
This build caps a batch at 20 unique proxy lines. A healthy batch of 20 finishes in a couple of minutes; slow residential gateways can spend several minutes in exit-IP detection (watch the phase indicator and per-row status). Render Free has its own CPU/memory/time limits, and provider sites have their own availability/rate policies — unavailable providers are reported as such instead of blocking the run.

There is no keepalive workflow — it was removed: GitHub's `*/10` cron was observed firing only a few times a day, and GitHub warns it auto-disables schedules in inactive repos. Render Free sleeps after ~15 minutes without inbound requests, so cold starts are normal; when a job is lost to one the UI says "server restarted, run again" rather than freezing, and while you are actively using the app your own 1-second status polls keep the instance awake. If you want it always ready, an external uptime monitor pinging `/healthz` (e.g. UptimeRobot free tier) is far more reliable than GitHub cron.
