PROXY IP INTELLIGENCE CHECKER — CLOUD

This version is designed for Render and mobile use. The Windows laptop can be off.

FEATURES
- Paste up to 50 proxy lines in host:port:username:password format.
- Checks proxies concurrently to discover the public IP seen through each proxy.
- Deduplicates repeated detected IPs before enrichment.
- DB-IP Free API is batch queried for a whole run (documented batch API).
- VPNAPI.io (https://vpnapi.io/) replaces IP2Location. It calls the official JSON API and requires VPNAPI_API_KEY; without a key the VPNAPI column is reported as unavailable instead of falling back to scraping. It shows VPN / Proxy / Tor / Relay flags. The free tier is 1,000 checks/day, and 429s are reported as unavailable rather than treated as "No".
- IPLogs.com (https://iplogs.com/) is a separate keyless provider: POST https://iplogs.com/v1/check with {"ip": "..."}. Free tier: 2,000 full checks/day per calling IP and 60 requests/minute. After the daily cap it can still answer HTTP 200 in "fast" mode without live probes; the UI labels this "fast" so it is not mistaken for a live-probed check.
- Optional Scamalytics official API integration using credentials supplied through Render environment variables.
- Results show which provider supplied each field.
- Tapping/clicking a proxy or detected-IP cell copies the exact value to the clipboard.
- Health endpoint: /healthz.
- Optional GitHub Actions keepalive pings /healthz every 10 minutes.

KEEPALIVE / RENDER FREE
The included GitHub Actions workflow keeps the Render Free service receiving inbound requests so it normally stays awake. Render currently grants 750 free instance hours per workspace per calendar month; a continuously running single service is roughly 744 hours/month, so this leaves very little headroom for other free services. Render can still suspend services if the workspace exhausts its included free hours. A paid Render instance is the clean way to get an always-on service.

The workflow is not a background process on your phone or Windows laptop; GitHub runs it.
If you prefer to accept Render's normal cold start, simply delete .github/workflows/keepalive.yml.

ENVIRONMENT VARIABLES (RENDER)
- APP_PASSWORD: private app login password.
- FLASK_SECRET_KEY: long random secret for authentication tokens.
- VPNAPI_API_KEY: vpnapi.io API key (required for the VPNAPI column). Without it, VPNAPI reports unavailable ("VPNAPI_API_KEY is not set") and no scraping fallback is attempted. The free tier is 1,000 checks/day.
- IPLogs.com requires no API key; its 2,000 full checks/day limit is per calling IP and resets daily. On Render's shared outbound IP, the cap may downgrade checks to "fast" mode (HTTP 200, mode="fast", no live probes); the UI shows a fast marker/tooltip.
- SCAMALYTICS_ENDPOINT: optional official API endpoint supplied by Scamalytics.
- SCAMALYTICS_API_TOKEN: optional Scamalytics API token.

SECURITY
- Raw proxy credentials are never sent to vpnapi.io, IPLogs.com, DB-IP, or Scamalytics. Only the detected IP is sent to enrichment providers.
- VPNAPI_API_KEY is redacted from errors and never included in returned JSON.
- Do not log, screenshot, or commit real proxy credentials.
- Keep APP_PASSWORD, FLASK_SECRET_KEY and provider API tokens in Render environment variables only.

SCRAPING
- VPNAPI.io is used only through its official JSON API. The demo-widget scraper was removed; without VPNAPI_API_KEY the provider reports unavailable. Expired keys, 401/403 responses and 429 quota errors become "unavailable" provider errors without leaking the key.
- IPLogs.com is consumed through its official keyless HTTP API, not scraped.
- Scamalytics' July 3, 2026 Terms expressly prohibit automated scraping/data extraction without prior written consent. Its official API and free bulk portal are the appropriate routes. DB-IP also provides an official batch API. The existing Scamalytics lookup is unchanged in this update.

ATTRIBUTION
- VPNAPI.io (https://vpnapi.io/) and IPLogs.com (https://iplogs.com/) provide the VPNAPI and IPLogs columns; the UI includes links to both. DB-IP's free API/database also has attribution/licensing requirements.

DEPLOY
Build: pip install -r requirements.txt
Start: gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 120
