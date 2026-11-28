PROXY IP INTELLIGENCE CHECKER — CLOUD

This version is designed for Render and mobile use. The Windows laptop can be off.

FEATURES
- Paste up to 20 unique proxy lines in host:port:username:password format
  (user:pass:host:port and URL-style forms also work), or a single IP address.
- Detects each proxy's exit IP first; dead or rejected lines are reported per row
  with the reason instead of failing the batch.
- Deduplicates proxies sharing an exit IP: one full check, results cloned to the rest.
- Queries each unique exit IP against Scamalytics, IP2Location (free demo page),
  ipinfo.io and whoer.com in parallel, plus whoer.to through the proxy itself.
- Every provider lookup has a hard 30s wall-clock ceiling, so one stalled site
  cannot hang a run.
- Results show which provider supplied each field; tapping a proxy or detected-IP
  cell copies it to the clipboard.
- Health endpoint: /healthz.

KEEPALIVE / RENDER FREE
Render Free suspends a service after ~15 minutes without inbound requests. Jobs
live in memory, so a suspended instance loses any in-flight job and cold-starts on
the next visit. While you are actively using the app, the status polling itself
sends a request every second and keeps the instance awake, so no keepalive is
needed during a session; it only matters for idle periods.
There is deliberately no keepalive workflow anymore: the previous GitHub Actions
one was observed firing only a few times a day despite a */10 cron (unreliable),
and GitHub warns it auto-disables schedules in inactive repos. Cold starts are
therefore normal — when a job is lost to one, the UI says so ("the server
restarted, please run again") instead of freezing.
Render grants 750 free instance hours per workspace per calendar month; a
continuously running single service is roughly 744 hours/month, so always-on
leaves almost no headroom for other free services.
Your options if you want the service always ready:
  - Use an external uptime monitor (e.g. UptimeRobot free tier, 5-minute checks)
    hitting /healthz — far more reliable than GitHub cron.
  - A paid Render instance is the clean way to get an always-on service.

ENVIRONMENT VARIABLES (RENDER)
- APP_PASSWORD: private app login password.
- FLASK_SECRET_KEY: long random secret for authentication tokens.
No provider API keys are needed; the direct lookups use public endpoints.

SECURITY
- Raw proxy credentials are only ever used as the proxy's own upstream (curl -x);
  provider lookups are host-side requests that carry just the detected exit IP.
- Do not log, screenshot, or commit real proxy credentials.
- Keep APP_PASSWORD and FLASK_SECRET_KEY in Render environment variables only.

PROVIDER DATA
Provider sites are queried directly from the app (their public HTML/JSON pages),
not through an API relay. Provider sites set their own terms and availability
policies — check them if this matters for your use case. The API-based setup
described in earlier revisions of this file (DB-IP batch API, IP2Location.io API,
Scamalytics official API) is obsolete.

ATTRIBUTION
IPinfo, IP2Location, Scamalytics, whoer.com and whoer.to results are labeled per
column in the UI. The upstream IPQuality project (AGPL-3.0) is credited in
IPQUALITY_NOTICE.txt; its patched script is retained at ipquality/ip.sh but is
not executed (see FOCUSED_ENGINE_NOTICE.txt / RELAY_BLOCK_NOTICE.txt).

DEPLOY
Build: pip install -r requirements.txt
Start: gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 180
       (matches the Dockerfile CMD)
