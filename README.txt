PROXY IP INTELLIGENCE CHECKER — CLOUD

This version is designed for Render and mobile use. The Windows laptop can be off.

FEATURES
- Paste up to 50 proxy lines in host:port:username:password format.
- Checks proxies concurrently to discover the public IP seen through each proxy.
- Deduplicates repeated detected IPs before enrichment.
- DB-IP Free API is batch queried for a whole run (documented batch API).
- IP2Proxy (https://www.ip2proxy.com/) is the proxy/VPN detection provider. It reads the keyless PX12 demo page (https://www.ip2proxy.com/demo?ip=...) and shows Proxy Type (VPN, Tor, residential/public/web proxy, data center, etc.), Fraud Score, Last Seen, ISP, and Usage Type. No API key is required; HTTP errors, rate limits, or an unexpected page are reported as unavailable instead of "No".
- IPLogs.com (https://iplogs.com/) is a separate keyless provider: POST https://iplogs.com/v1/check with {"ip": "..."}. Free tier: 2,000 full checks/day per calling IP and 60 requests/minute. After the daily cap it can still answer HTTP 200 in "fast" mode without live probes; the UI labels this "fast" so it is not mistaken for a live-probed check.
- Optional Scamalytics official API integration using credentials supplied through Render environment variables.
- Results show which provider supplied each field.
- Tapping/clicking a proxy or detected-IP cell copies that value; the IP2Proxy verdict cell copies the full proxy line.
- Health endpoint: /healthz.
- Optional GitHub Actions keepalive pings /healthz every 10 minutes.

KEEPALIVE / RENDER FREE
The included GitHub Actions workflow keeps the Render Free service receiving inbound requests so it normally stays awake. Render currently grants 750 free instance hours per workspace per calendar month; a continuously running single service is roughly 744 hours/month, so this leaves very little headroom for other free services. Render can still suspend services if the workspace exhausts its included free hours. A paid Render instance is the clean way to get an always-on service.

The workflow is not a background process on your phone or Windows laptop; GitHub runs it.
If you prefer to accept Render's normal cold start, simply delete .github/workflows/keepalive.yml.

ENVIRONMENT VARIABLES (RENDER)
- APP_PASSWORD: private app login password.
- FLASK_SECRET_KEY: long random secret for authentication tokens.
- IP2Proxy requires no API key. Its keyless PX12 demo page is queried per exit IP; HTTP errors, rate limits, and unexpected pages are reported as unavailable.
- IPLogs.com requires no API key; its 2,000 full checks/day limit is per calling IP and resets daily. On Render's shared outbound IP, the cap may downgrade checks to "fast" mode (HTTP 200, mode="fast", no live probes); the UI shows a fast marker/tooltip.
- SCAMALYTICS_ENDPOINT: optional official API endpoint supplied by Scamalytics.
- SCAMALYTICS_API_TOKEN: optional Scamalytics API token.

SECURITY
- Raw proxy credentials are never sent to ip2proxy.com, IPLogs.com, DB-IP, or Scamalytics. Only the detected IP is sent to enrichment providers.
- IP2Proxy has no API key.
- Do not log, screenshot, or commit real proxy credentials.
- Keep APP_PASSWORD, FLASK_SECRET_KEY, and optional Scamalytics tokens in Render environment variables only.

SCRAPING
- IP2Proxy is read from its public keyless PX12 demo result table (https://www.ip2proxy.com/demo?ip=...). Its official API requires a key and new registrations are closed. Only the server-rendered result table is parsed; no browser or JavaScript is used. HTTP errors, rate limits, and unexpected pages become "unavailable" rather than "No".
- IPLogs.com is consumed through its official keyless HTTP API, not scraped.
- Scamalytics' July 3, 2026 Terms expressly prohibit automated scraping/data extraction without prior written consent. Its official API and free bulk portal are the appropriate routes. DB-IP also provides an official batch API. The existing Scamalytics lookup is unchanged in this update.

ATTRIBUTION
- IP2Proxy (https://www.ip2proxy.com/) and IPLogs.com (https://iplogs.com/) provide the IP2Proxy and IPLogs columns; the UI includes links to both. IP2Proxy demo data comes from its PX12 database. DB-IP's free API/database also has attribution/licensing requirements.

DEPLOY
Build: pip install -r requirements.txt
Start: gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 120
