PROXY IP INTELLIGENCE CHECKER — CLOUD

This version is designed for Render and mobile use. The Windows laptop can be off.

FEATURES
- Paste up to 50 proxy lines in host:port:username:password format.
- Checks proxies concurrently to discover the public IP seen through each proxy.
- Deduplicates repeated detected IPs before enrichment.
- DB-IP Free API is batch queried for a whole run (documented batch API).
- IP2Proxy (https://www.ip2proxy.com/) is the proxy/VPN detection provider. It reads the keyless PX12 demo page (https://www.ip2proxy.com/demo?ip=...) and shows Proxy Type (VPN, Tor, residential/public/web proxy, data center, etc.), Fraud Score, Last Seen, ISP, and Usage Type. No API key is required; HTTP errors, rate limits, or an unexpected page are reported as unavailable instead of "No".
- IPLogs.com (https://iplogs.com/) is a separate keyless provider: POST https://iplogs.com/v1/check with {"ip": "..."}. Free tier: 2,000 full checks/day per calling IP and 60 requests/minute. After the daily cap it can still answer HTTP 200 in "fast" mode without live probes; the UI labels this "fast" so it is not mistaken for a live-probed check.
- Whoer.com supplies the per-IP proxy verdict and risk score. Whoer.to is fetched through each proxy and supplies the VPN/tunnel verdict, MTU, and its Spamhaus-backed "Black listed" row with reasons (for example unauthenticated SMTP / Illegal exploits). The Whoer.to blacklist joins the Blacklisted red flag and is also shown in Details.
- Primary verdict takes precedence over secondary signals. The six core checks are IPinfo No, IP2Proxy No, Scamalytics score below 15, Whoer Proxy No, Whoer.to VPN No, and Whoer.to blacklist No. Clean requires all six to pass; any core failure makes the verdict Flagged; an unavailable core check makes it Incomplete. Other provider flags stay visible as secondary red flags but cannot override the core verdict.
- Network class (ISP / Broadband, Mobile, Hosting / Data Center, Tor, or Unknown) and country agreement are inferred from IPinfo AS type/privacy, IP2Proxy usage/proxy type, IPLogs IP type, and Scamalytics connection/ISP data. RDAP/WHOIS was removed because the same ISP, country, and network-type evidence is already available from these providers.
- Red Flags groups duplicate provider signals into one flag per issue: Residential proxy (IP2Proxy + Scamalytics + IPinfo + IPLogs), Tor, VPN/proxy (including Whoer.to tunnel detection), Hosting/data center, IPQS recent abuse, Blacklisted (Scamalytics external blacklists, Whoer, Whoer.to), Elevated risk score (including Scamalytics score 15+), Crawler/bot, Country mismatch, and Network conflict. The table shows a count; Details lists each grouped flag with its sources and network evidence. Provider errors and missing checks are listed separately as Coverage notes, not as red flags.
- Scamalytics' keyless IP page supplies the Fraud Score/Risk and, from the same request, residential-proxy status, last proxy provider, external-blacklist rows (Firehol, IP2ProxyLite, IPsum, Spamhaus, X4Bnet Spambot), proxy tags, and ISP/connection context. Scamalytics' Terms prohibit automated scraping; use its official API or bulk portal where required.
- IPQS recent_abuse is optional. When IPQS_API_KEY is set, the official JSON API is queried first. If the key is missing or the API errors (for example, exhausted credits), the checker falls back to the same keyless JSON endpoint used by IPQS's free web lookup form, with no browser automation, anti-bot token generation, or Cloudflare challenge solving. IPQS may reject plain HTTP requests to that endpoint (HTTP 403 "Please reload the page and try again.") or rate-limit them (HTTP 429). If both the API and keyless fallback are unavailable, the Red Flags cell is marked "partial" and Details shows a separate Coverage note; the IPQS error is not counted as a red flag.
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
- IPQS_API_KEY: optional IPQualityScore API key. When set, the official IPQS API is tried first for the recent_abuse/proxy/VPN/Tor/hosting lookup and its red flags. If unset or the API fails, the keyless web fallback is attempted; if that is also unavailable, other checks still run and Red Flags is marked partial. The key is never written to results or error messages.

SECURITY
- Raw proxy credentials are never sent to ip2proxy.com, IPLogs.com, DB-IP, Scamalytics, or IPQS. Only the detected IP is sent to enrichment providers.
- IP2Proxy and IPLogs.com have no API key.
- IPQS_API_KEY is optional; if used, keep it in Render environment variables only. Request errors are redacted so the key is not shown in results or logs.
- Do not log, screenshot, or commit real proxy credentials.
- Keep APP_PASSWORD, FLASK_SECRET_KEY, optional IPQS_API_KEY, and optional Scamalytics tokens in Render environment variables only.

SCRAPING
- IP2Proxy is read from its public keyless PX12 demo result table (https://www.ip2proxy.com/demo?ip=...). Its official API requires a key and new registrations are closed. Only the server-rendered result table is parsed; no browser or JavaScript is used. HTTP errors, rate limits, and unexpected pages become "unavailable" rather than "No".
- IPLogs.com is consumed through its official keyless HTTP API, not scraped.
- IPQS uses its official JSON API first when IPQS_API_KEY is configured. As a keyless fallback it posts to the public JSON endpoint behind IPQS's free web lookup tool (the same endpoint the page's own JavaScript calls). No browser automation, anti-bot token generation, or Cloudflare challenge solver is used; the free tool's browser tracker normally makes this endpoint answer HTTP 403 "Please reload the page and try again." to plain HTTP clients, and repeated attempts can return HTTP 429. In that case IPQS is reported as unavailable in Coverage notes rather than guessing a result.
- Scamalytics' July 3, 2026 Terms expressly prohibit automated scraping/data extraction without prior written consent. Its official API and free bulk portal are the appropriate routes. The checker's existing keyless Scamalytics lookup now also reads the residential-proxy, external-blacklist, proxy-tag, and ISP/connection fields present on the same page; it does not make additional Scamalytics requests. DB-IP also provides an official batch API.

ATTRIBUTION
- IP2Proxy (https://www.ip2proxy.com/) and IPLogs.com (https://iplogs.com/) provide the IP2Proxy and IPLogs columns; the UI includes links to both. IP2Proxy demo data comes from its PX12 database. Optional IPQS data is shown when available through the API or the keyless web fallback. DB-IP's free API/database also has attribution/licensing requirements.

DEPLOY
Build: pip install -r requirements.txt
Start: gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 120
