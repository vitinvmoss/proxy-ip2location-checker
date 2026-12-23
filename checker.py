"""Direct provider checker: Scamalytics + IP2Proxy + IPLogs + IPinfo + Whoer.

Flow per proxy:
  1. Detect the proxy's exit IP by curling through the proxy (curl supports
     http/socks4/socks5 uniformly, which urllib does not).
  2. Run direct (non-proxied) HTTPS lookups against the exit IP in
     parallel: ipinfo.io, scamalytics.com/ip/<ip>, ip2proxy.com's keyless
     PX12 demo page, iplogs.com's keyless /v1/check probe API, whoer.com,
     and IPQS (API key when configured, otherwise its keyless web lookup).

Red flags group duplicate provider signals into one flag per issue: residential
proxy, Tor, VPN/proxy, hosting/data center, recent abuse, blacklists, elevated
risk scores, crawler tags, country disagreement, and network conflict. This
bypasses ipinfo.check.place (the IPQuality relay whose Cloudflare WAF caused
lite-mode partial results) entirely.
"""

import html
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

DETECT_TIMEOUT = 20          # seconds, per curl attempt through the proxy. Residential
                             # gateways can take ~10-15s to answer a CONNECT (success or an
                             # explicit HTTP rejection like Geonode's 561), so 12s was too short.
DETECT_ATTEMPTS = 2          # attempts per proxy before labeling it dead (transient gateway
                             # errors do happen; retrying once rescues those at modest cost).
DETECT_RETRY_DELAY = 3       # seconds between attempts
DETECT_BUDGET = 45          # total wall-clock budget across endpoints and retries
# Mixed HTTPS/HTTP chain: some gateways (observed on Geonode residential) refuse
# CONNECT tunneling (HTTP 561) for certain sessions while still forwarding plain
# HTTP GET requests for those same sessions, so detection must not rely on
# HTTPS-only endpoints. The HTTPS endpoint is tried first because it answers in
# <1s for healthy sessions; the HTTP endpoints rescue the CONNECT-refused ones.
DETECT_ENDPOINTS = ("https://ipinfo.io/ip", "http://icanhazip.com", "http://api.ipify.org")

LOOKUP_TIMEOUT = 15          # seconds, per direct provider lookup
LOOKUP_HARD_CAP = 35         # whole provider phase, including Whoer's two requests
WHOER_TIMEOUT = 15           # seconds, per whoer.to fetch through the proxy

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")
_GATEWAY_HTTP_RE = re.compile(r"Received HTTP code (\d+) from proxy", re.IGNORECASE)

_SCAM_SCORE_RE = re.compile(r"Fraud Score:\s*(\d+)")
_SCAM_RISK_RE = re.compile(r"(Very High|High|Medium|Low)\s+Risk")

IP2PROXY_DEMO_URL = "https://www.ip2proxy.com/demo"
IP2PROXY_DEMO_UA = "Mozilla/5.0"
IPLOGS_CHECK_URL = "https://iplogs.com/v1/check"
IPQS_API_URL = "https://ipqualityscore.com/api/json/ip"
IPQS_WEB_URL = "https://www.ipqualityscore.com/free/json/ip"
IPQS_WEB_REFERER = "https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test"

_IP2PROXY_TYPE_LABELS = {
    "VPN": "VPN",
    "TOR": "Tor",
    "RES": "Residential Proxy",
    "DCH": "Data Center",
    "PUB": "Public Proxy",
    "WEB": "Web Proxy",
    "SES": "Search Engine Spider",
    "AIC": "AI Crawler",
    "CPN": "Consumer Privacy Network",
    "EPN": "Enterprise Private Network",
}
_IPLOGS_FLAGS = ("is_vpn", "is_proxy", "is_tor", "is_relay")

_IPLOGS_TYPE_LABELS = {
    "datacenter": "Data Center",
    "hosting": "Data Center",
    "isp": "Residential",
    "mobile": "Mobile",
    "business": "Business",
    "education": "Education",
    "government": "Government",
    "library": "Library",
}
_IPLOGS_PROXY_TYPE_LABELS = {
    "residential": "Residential Proxy",
    "isp": "ISP Proxy",
    "public": "Public Proxy",
    "datacenter": "Data Center Proxy",
    "business": "Business Proxy",
    "mobile": "Mobile Proxy",
}

# Usage-column fallback labels derived only from data other providers return.
_IPINFO_PRIVACY_USAGE = (
    ("tor", "Tor"),
    ("vpn", "VPN"),
    ("proxy", "Proxy"),
    ("relay", "Relay"),
    ("hosting", "Data Center"),
)
_IPINFO_AS_TYPE_USAGE = {
    "hosting": "Data Center",
    "isp": "ISP",
}


def _bool_or_none(value):
    if isinstance(value, bool):
        return value
    if value in (0, 1):
        return bool(value)
    return None


def _ipqs_api_key():
    return os.environ.get("IPQS_API_KEY", "").strip()


def _normalize_country(value):
    if not isinstance(value, str):
        return None
    code = value.strip().upper()
    return code if len(code) == 2 and code.isalpha() else None


def _flags_detected(values, keys):
    """True if any flag is true, False only when every flag was returned false."""
    flags = [values.get(key) for key in keys]
    if any(value is True for value in flags):
        return True
    if flags and all(value is False for value in flags):
        return False
    return None


# --- proxy parsing (moved from app.py so both the Flask app and this engine share it) ---

def _split_hostport(hostport):
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1 or end + 1 >= len(hostport) or hostport[end + 1] != ":":
            return None, None
        return hostport[1:end], hostport[end + 2:]
    if ":" not in hostport:
        return None, None
    return hostport.rsplit(":", 1)


def _valid_port_text(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return False
    return 1 <= port <= 65535


def _make_proxy(raw, scheme, host, port_text, username, password):
    if not host or not username:
        return None, "Host and username are required."
    if not _valid_port_text(port_text):
        return None, "Invalid port."
    return {
        "raw": raw,
        "scheme": scheme,
        "host": host,
        "port": int(port_text),
        "user": username,
        "pwd": password,
    }, None


def parse_proxy(line):
    """Accept host:port:user:pass, user:pass:host:port, and scheme://user:pass@host:port forms."""
    line = line.strip()
    if not line:
        return None, "Empty proxy line."

    scheme = "http"
    body = line
    m = re.match(r"^(https?|socks5h?|socks4)://(.+)$", line, re.IGNORECASE)
    if m:
        scheme = m.group(1).lower()
        body = m.group(2)

    m = re.match(r"^([^@/]+)@(.+)$", body)
    if m:
        creds, hostport = m.group(1), m.group(2)
        if ":" in creds:
            username, password = creds.split(":", 1)
        else:
            username, password = creds, ""
        host, port = _split_hostport(hostport)
        return _make_proxy(line, scheme, host, port, username, password)

    parts = body.split(":")
    if len(parts) == 4:
        # Disambiguate host:port:user:pass vs user:pass:host:port by locating
        # the numeric port field.
        if _valid_port_text(parts[1]) and not _valid_port_text(parts[3]):
            return _make_proxy(line, scheme, parts[0], parts[1], parts[2], parts[3])
        if _valid_port_text(parts[3]) and not _valid_port_text(parts[1]):
            return _make_proxy(line, scheme, parts[2], parts[3], parts[0], parts[1])
        if _valid_port_text(parts[1]) and _valid_port_text(parts[3]):
            return None, "Ambiguous proxy line: two numeric fields."
        return None, "Could not identify host, port, username, and password."

    if len(parts) == 3 and _valid_port_text(parts[1]):
        return _make_proxy(line, scheme, parts[0], parts[1], parts[2], "")

    return None, "Unsupported proxy format."


def parse_bare_ip(line):
    """Return the address if the line is a bare IPv4/IPv6 address (no proxy).

    Called only after parse_proxy() rejects the line, so proxy formats such as
    host:port:user:pass are never mistaken for an address.
    """
    text = (line or "").strip()
    if not text or " " in text or "/" in text or "@" in text:
        return None
    if _IPV4_RE.match(text):
        octets = text.split(".")
        if all(octet.isdigit() and 0 <= int(octet) <= 255 for octet in octets):
            return text
        return None
    if ":" in text and _IPV6_RE.match(text):
        groups = text.split(":")
        if "::" in text:
            return text
        # A full (uncompressed) IPv6 address is exactly 8 hex groups.
        if len(groups) == 8 and all(
            1 <= len(group) <= 4 for group in groups
        ):
            return text
    return None


def proxy_url(proxy):
    host = proxy["host"]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    user = urllib.parse.quote(proxy["user"], safe="")
    pwd = urllib.parse.quote(proxy["pwd"], safe="")
    return f"{proxy['scheme']}://{user}:{pwd}@{host}:{proxy['port']}"


def sanitize_error(value):
    """Keep errors useful without leaking proxy credentials."""
    text = str(value or "")
    text = re.sub(r"(?i)(https?|socks5h?|socks4)://[^\s/@:]+:[^\s/@]+@", r"\1://***:***@", text)
    text = re.sub(r"(?i)(https?|socks5h?|socks4)://[^\s/]+", r"\1://***@***", text)
    return text[-2000:]


# --- lookups ---

def _curl_through_proxy(purl, url, timeout=DETECT_TIMEOUT):
    """Return (text, error) where error is None on success.

    Uses curl (not urllib) so all proxy schemes work, and -sS so the
    gateway's own verdict (e.g. "Received HTTP code 561 from proxy after
    CONNECT") is captured in stderr instead of being swallowed.
    """
    try:
        completed = subprocess.run(
            ["curl", "-sS", "--fail", "--noproxy", "", "-x", purl,
             "--max-time", str(timeout), url],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout + 5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "timed out"
    except Exception as exc:
        return None, str(exc)
    text = (completed.stdout or "").strip()
    if completed.returncode == 0:
        return (text, None) if text else (None, "empty response")
    error = (completed.stderr or "").strip()
    return None, error or f"curl exit {completed.returncode}"


def describe_detect_error(value):
    """Turn raw curl/gateway output into a short, user-facing reason.

    A gateway HTTP answer after CONNECT means the proxy host IS reachable
    but the provider refused the session - a very different failure from an
    unreachable proxy, and worth telling the user about.
    """
    error = str(value or "")
    match = _GATEWAY_HTTP_RE.search(error)
    if match:
        code = int(match.group(1))
        if code >= 500:
            return (
                f"proxy gateway answered HTTP {code} - provider-side error, "
                "session likely dead or expired (try fresh credentials)"
            )
        return f"proxy gateway answered HTTP {code} (connection rejected)"
    low = error.lower()
    if "timed out" in low or "timeout" in low:
        return "proxy connection timed out"
    if "failed to connect" in low or "couldn't connect" in low or "exit 7" in low:
        return "could not connect to the proxy host"
    if not error:
        return ""
    return sanitize_error(error)[:300]


def detect_exit_ip(purl):
    """Return (exit_ip, error). Retries transient failures once.

    Tries every endpoint in each attempt, including the plain-HTTP ones: a
    gateway CONNECT rejection (e.g. Geonode's 561) does NOT mean the session
    is dead - those sessions often still forward plain HTTP GET requests, so
    giving up after the HTTPS endpoint would falsely report live proxies as
    failed. The retry rides out one-off gateway blips.
    """
    last_error = None
    deadline = time.monotonic() + DETECT_BUDGET
    for attempt in range(1, DETECT_ATTEMPTS + 1):
        for endpoint in DETECT_ENDPOINTS:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, describe_detect_error(last_error or "timed out")
            text, error = _curl_through_proxy(
                purl, endpoint, timeout=min(DETECT_TIMEOUT, remaining)
            )
            ip = parse_bare_ip(text) if text else None
            if ip:
                return ip, None
            if error:
                last_error = error
        if attempt < DETECT_ATTEMPTS:
            time.sleep(min(DETECT_RETRY_DELAY, max(0, deadline - time.monotonic())))
    return None, describe_detect_error(last_error)


def _parse_header_file(text):
    """Return the last HTTP response's headers as a lowercase dict."""
    headers = {}
    for block in re.split(r"\r?\n\r?\n", text or ""):
        lines = block.splitlines()
        if not lines or not lines[0].startswith("HTTP/"):
            continue
        current = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                current[name.strip().lower()] = value.strip()
        headers = current
    return headers


def _fetch(url, headers=None, allow_http_error=False, method="GET",
           data=None, return_headers=False, user_agent=UA):
    # curl bounds DNS, connection, TLS and the complete response body. urllib's
    # socket timeout does not bound DNS or a server slowly streaming its body.
    command = [
        "curl", "-sS", "--location", "--compressed",
        "--max-time", str(LOOKUP_TIMEOUT), "--user-agent", user_agent,
    ]
    if method and method.upper() != "GET":
        command.extend(["--request", method.upper()])
    if not allow_http_error:
        command.insert(2, "--fail")
    else:
        # Keep 4xx/5xx bodies (JSON APIs explain the failure there) and return
        # the final HTTP status alongside the body.
        command.extend(["--write-out", "\n%{http_code}"])
    header_path = None
    if return_headers:
        fd, header_path = tempfile.mkstemp(prefix="provider-headers-", suffix=".txt")
        os.close(fd)
        command.extend(["--dump-header", header_path])
    if data is not None:
        command.extend(["--data-binary", data])
    for name, value in (headers or {"Accept": "*/*"}).items():
        command.extend(["--header", f"{name}: {value}"])

    header_text = ""
    try:
        try:
            completed = subprocess.run(
                command + [url], capture_output=True, timeout=LOOKUP_TIMEOUT + 2,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise ValueError("timed out") from None
        if header_path:
            try:
                with open(header_path, "r", encoding="utf-8", errors="replace") as fh:
                    header_text = fh.read()
            except OSError:
                header_text = ""
    finally:
        if header_path:
            try:
                os.unlink(header_path)
            except OSError:
                pass

    if completed.returncode:
        error = completed.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(sanitize_error(error or f"curl exit {completed.returncode}"))
    text = completed.stdout.decode("utf-8", errors="replace")
    if allow_http_error:
        body, marker, status_text = text.rpartition("\n")
        if not marker:
            body, status = text, 0
        else:
            try:
                status = int(status_text.strip())
            except ValueError:
                body, status = text, 0
    else:
        body, status = text, 200
    if return_headers:
        return body, status, _parse_header_file(header_text)
    if allow_http_error:
        return body, status
    return body


def _lookup_ipinfo(ip):
    """Fetch the ipinfo.io web page for the IP.

    The page's server-rendered Next.js payload embeds everything the JSON API
    returns keylessly, plus Privacy (vpn/proxy/tor/relay/hosting),
    Anonymization (residential proxy), and Anycast flags that the keyless
    JSON API does not include. The backslash-escaped quotes in the embedded
    JSON are normalized before regex extraction.
    """
    html = _fetch(f"https://ipinfo.io/{ip}")
    blob = html.replace('\\"', '"')

    def jstr(key, start=0):
        m = re.search(rf'"{key}"\s*:\s*"([^"]*)"', blob[start:])
        return m.group(1) if m else None

    def jbool(key, start=0):
        m = re.search(rf'"{key}"\s*:\s*(true|false)', blob[start:])
        return m.group(1) == "true" if m else None

    hostname = jstr("hostname")
    city = jstr("city")
    region = jstr("region")
    postal = jstr("postal")
    timezone = jstr("timezone")
    country_code = jstr("country_code")
    country = jstr("country")
    if not country and country_code:
        # Blob order: geolocation carries the full country name before the code.
        country = country if len(country_code) > 2 else None
    if country and len(country) == 2:
        country = None

    asn_m = re.search(r'"as"\s*:\s*\{[^{}]*?"asn"\s*:\s*"(AS\d+)"', blob)
    asn = asn_m.group(1) if asn_m else None
    as_name = None
    as_domain = None
    as_route = None
    as_type = None
    if asn_m:
        as_seg = blob[asn_m.start():]
        m = re.search(r'"name"\s*:\s*"([^"]*)"', as_seg)
        if m:
            as_name = m.group(1)
        m = re.search(r'"domain"\s*:\s*"([^"]*)"', as_seg)
        if m:
            as_domain = m.group(1)
        m = re.search(r'"route"\s*:\s*"([^"]*)"', as_seg)
        if m:
            as_route = m.group(1)
        m = re.search(r'"type"\s*:\s*"([^"]*)"', as_seg)
        if m:
            as_type = m.group(1)

    org = as_name or None
    company_m = re.search(r'"company"\s*:\s*\{[^{}]*?"name"\s*:\s*"([^"]*)"', blob)
    company = company_m.group(1) if company_m else None
    abuse_m = re.search(r'"abuse"\s*:\s*\{[^{}]*?"email"\s*:\s*"([^"]*)"', blob)

    anycast = jbool("is_anycast")
    privacy = {
        "vpn": jbool("is_vpn"),
        "proxy": jbool("is_proxy"),
        "tor": jbool("is_tor"),
        "relay": jbool("is_relay"),
        "hosting": jbool("is_hosting"),
    }
    # Anonymization section: Residential Proxy detection (provider name and
    # last-seen date are login-gated on the page, so not available keylessly).
    res_proxy = jbool("is_res_proxy")
    anonymization = {"residential_proxy": res_proxy}

    if not any(v is not None for v in privacy.values()) and anycast is None:
        raise ValueError("ipinfo page did not contain the expected data blob")

    return {
        "ip": ip,
        "hostname": hostname,
        "city": city,
        "region": region,
        "country": country or country_code,
        "country_code": country_code,
        "postal_code": postal,
        "timezone": timezone,
        "asn": asn,
        "as_name": as_name,
        "as_domain": as_domain,
        "as_route": as_route,
        "as_type": as_type,
        "organization": org,
        "company": company,
        "abuse_email": abuse_m.group(1) if abuse_m else None,
        "anycast": anycast,
        "privacy": privacy,
        "anonymization": anonymization,
    }


def _lookup_scamalytics(ip):
    page = _fetch(f"https://scamalytics.com/ip/{ip}")
    return _parse_scamalytics_html(page)


def _json_or_none(body):
    try:
        return json.loads(body)
    except (TypeError, ValueError):
        return None


def _api_error_message(payload):
    if not isinstance(payload, dict):
        return None
    message = payload.get("message")
    if isinstance(message, str) and message.strip():
        return message.strip()[:300]
    error = payload.get("error")
    if isinstance(error, str) and error.strip():
        return error.strip()[:300]
    if isinstance(error, dict):
        for key in ("message", "error_message"):
            value = error.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()[:300]
    return None


_IP2PROXY_RESULT_RE = re.compile(
    r"IP2Proxy Proxy Detection Result.*?<table[^>]*>(.*?)</table>",
    re.IGNORECASE | re.DOTALL,
)
_IP2PROXY_ROW_RE = re.compile(
    r"<tr[^>]*>\s*<t[hd][^>]*>(.*?)</t[hd]>\s*<td[^>]*>(.*?)</td>\s*</tr>",
    re.IGNORECASE | re.DOTALL,
)


def _html_text(fragment):
    value = re.sub(r"(?is)<(script|style|small)\b.*?</\1>", " ", fragment or "")
    value = re.sub(r"(?s)<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html.unescape(value)).strip()


def _text_or_none(value):
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text.lower() in {"-", "—", "n/a", "na", "none", "unknown"}:
        return None
    return text


def _yes_no_bool(value):
    if not isinstance(value, str):
        return None
    low = value.strip().lower()
    if low == "yes":
        return True
    if low == "no":
        return False
    return None


def _parse_scamalytics_html(page):
    """Parse the keyless Scamalytics IP page, including its extra risk tables.

    The page exposes, in the same request, the residential-proxy verdict,
    last proxy provider, external-blacklist rows, proxy tags, and the
    operator/location data used to judge neighborhood risk. Missing tables
    stay None; they are never treated as a clean result.
    """
    text = page or ""
    score_match = _SCAM_SCORE_RE.search(text)
    score = int(score_match.group(1)) if score_match else None
    risk_match = _SCAM_RISK_RE.search(text)
    risk = risk_match.group(1) if risk_match else None
    if score is None:
        json_score = re.search(r'"score"\s*:\s*"?(\d+)"?', text, re.IGNORECASE)
        if json_score:
            score = int(json_score.group(1))
    if risk is None:
        json_risk = re.search(r'"risk"\s*:\s*"([^"]+)"', text, re.IGNORECASE)
        if json_risk and json_risk.group(1).strip():
            risk = json_risk.group(1).strip().title()
    if score is None and risk is None:
        raise ValueError("no fraud score found on Scamalytics page")

    sections = {}
    section = None
    for row_match in re.finditer(r"(?is)<tr[^>]*>(.*?)</tr>", text):
        row = row_match.group(1)
        title_match = re.search(
            r'(?is)<th[^>]*class="[^"]*\btitle\b[^"]*"[^>]*>(.*?)</th>',
            row,
        )
        if title_match:
            section = _html_text(title_match.group(1))
            sections.setdefault(section, {})
            continue
        cells = [
            _html_text(cell)
            for cell in re.findall(r"(?is)<t[hd][^>]*>(.*?)</t[hd]>", row)
        ]
        if len(cells) < 2 or not section:
            continue
        sections.setdefault(section, {})[cells[0]] = cells[1]

    operator = sections.get("Operator", {})
    location = sections.get("Location", {})
    datacenter = sections.get("Datacenter", {})
    residential = sections.get("Residential Proxy", {})
    proxies = sections.get("Proxies", {})
    external = sections.get("External Blacklists", {})

    def section_text(values, key):
        return _text_or_none(values.get(key))

    external_blacklists = {
        name: _yes_no_bool(value) for name, value in external.items()
    }
    external_blacklists = {
        name: value for name, value in external_blacklists.items()
        if value is not None
    }
    proxy_analysis = {
        name: _yes_no_bool(value) for name, value in proxies.items()
    }
    proxy_analysis = {
        name: value for name, value in proxy_analysis.items() if value is not None
    }

    def _int_or_none(value):
        text_value = _text_or_none(value)
        if text_value is None:
            return None
        try:
            return int(text_value)
        except ValueError:
            return None

    external_any = any(value is True for value in external_blacklists.values())
    external_known = any(value is not None for value in external_blacklists.values())
    json_external = re.search(
        r'"is_blacklisted_external"\s*:\s*(true|false)', text, re.IGNORECASE
    )
    if external_any:
        blacklisted_external = True
    elif json_external:
        blacklisted_external = json_external.group(1).lower() == "true"
    elif external_known:
        blacklisted_external = False
    else:
        blacklisted_external = None

    return {
        "score": score,
        "risk": risk,
        "isp": section_text(operator, "ISP Name"),
        "organization": section_text(operator, "Organization Name"),
        "hostname": section_text(operator, "Hostname"),
        "asn": section_text(operator, "ASN"),
        "connection_type": section_text(operator, "Connection type"),
        "country": section_text(location, "Country Name"),
        "country_code": _normalize_country(location.get("Country Code")),
        "region": section_text(location, "State / Province"),
        "city": section_text(location, "City"),
        "postal_code": section_text(location, "Postal Code"),
        "latitude": section_text(location, "Latitude"),
        "longitude": section_text(location, "Longitude"),
        "datacenter": _yes_no_bool(datacenter.get("Datacenter")),
        "external_blacklists": external_blacklists,
        "is_blacklisted_external": blacklisted_external,
        "proxy_analysis": proxy_analysis,
        "residential_proxy": _yes_no_bool(residential.get("Residential Proxy")),
        "residential_datacenter": _yes_no_bool(residential.get("Datacenter")),
        "last_proxy_provider": section_text(residential, "Last Proxy Provider"),
        "first_seen": section_text(residential, "First Seen"),
        "last_seen": section_text(residential, "Last Seen"),
        "days_seen": _int_or_none(residential.get("Days Seen")),
        "residential_score": _int_or_none(residential.get("Score")),
        # Scamalytics derives this score from the ISP/neighborhood's overall
        # traffic risk, not just this individual IP.
        "neighborhood_risk": score,
        "neighborhood_isp": section_text(operator, "ISP Name"),
    }


# --- optional IPQualityScore API (recent_abuse) ---

def _redact_secret(value, secret):
    text = str(value or "")
    if secret:
        text = text.replace(secret, "***")
    return sanitize_error(text)


def _ipqs_label(fields):
    base = None
    if fields.get("recent_abuse") is True:
        base = "Recent abuse"
    elif fields.get("tor") is True:
        base = "Tor"
    elif fields.get("vpn") is True:
        base = "VPN"
    elif fields.get("proxy") is True:
        base = "Proxy"
    elif fields.get("hosting") is True:
        base = "Hosting"
    if not base:
        return None
    score = fields.get("fraud_score")
    return f"{base} ({score})" if score is not None else base


def _parse_ipqs_payload(payload):
    if not isinstance(payload, dict):
        raise ValueError("ipqualityscore.com API returned invalid JSON")
    message = _api_error_message(payload)
    if payload.get("success") is False:
        raise ValueError(
            "ipqualityscore.com API error: " + (message or "request rejected")
        )

    fields = {}
    bool_fields = (
        ("recent_abuse", "recent_abuse"),
        ("proxy", "proxy"),
        ("vpn", "vpn"),
        ("tor", "tor"),
        ("hosting", "hosting"),
        ("mobile", "mobile"),
        ("is_crawler", "is_crawler"),
        ("active_vpn", "active_vpn"),
        ("active_tor", "active_tor"),
    )
    for source_key, target_key in bool_fields:
        value = _bool_or_none(payload.get(source_key))
        if value is not None:
            fields[target_key] = value

    for source_key, target_key in (
        ("fraud_score", "fraud_score"),
        ("risk_score", "risk_score"),
        ("abuse_velocity", "abuse_velocity"),
    ):
        value = payload.get(source_key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            fields[target_key] = value

    for source_keys, target_key in (
        (("ISP", "isp"), "isp"),
        (("organization", "Organization"), "organization"),
        (("country_code",), "country_code"),
        (("region",), "region"),
        (("city",), "city"),
        (("timezone",), "timezone"),
        (("connection_type",), "connection_type"),
        (("reputation",), "reputation"),
    ):
        value = next(
            (payload.get(key) for key in source_keys if payload.get(key) is not None),
            None,
        )
        if isinstance(value, str) and value.strip():
            fields[target_key] = value.strip()

    if not any(
        key in fields for key in
        ("recent_abuse", "proxy", "vpn", "tor", "hosting", "fraud_score")
    ):
        raise ValueError("ipqualityscore.com API returned no usable IP data")

    fields["detected"] = _flags_detected(
        fields, ("proxy", "vpn", "tor", "recent_abuse")
    )
    fields["label"] = _ipqs_label(fields)
    return fields


def _lookup_ipqs_api(ip, key):
    """Official IPQS JSON API lookup using the configured key."""
    url = (
        f"{IPQS_API_URL}/{urllib.parse.quote(key, safe='')}/"
        f"{urllib.parse.quote(ip, safe=':')}"
    )
    query = urllib.parse.urlencode({"strictness": 1})
    try:
        body, status = _fetch(
            url + "?" + query,
            headers={"Accept": "application/json"},
            allow_http_error=True,
        )
    except Exception as exc:
        raise ValueError(
            "ipqualityscore.com request failed: " + _redact_secret(exc, key)
        ) from None

    payload = _json_or_none(body)
    message = _api_error_message(payload)
    if status != 200:
        detail = (
            _redact_secret(message, key) if message else "no error detail returned"
        )
        if status == 429:
            hint = "rate limit exceeded - try again later"
        elif status in (401, 403):
            hint = "invalid key or forbidden"
        else:
            hint = "unexpected response"
        raise ValueError(
            f"ipqualityscore.com API HTTP {status}: {hint} ({detail})"
        )
    if not isinstance(payload, dict):
        raise ValueError("ipqualityscore.com API returned invalid JSON")
    try:
        return _parse_ipqs_payload(payload)
    except ValueError as exc:
        raise ValueError(_redact_secret(str(exc), key)) from None


def _lookup_ipqs_web(ip):
    """Keyless fallback using the JSON endpoint behind IPQS's free web tool.

    This mirrors the site's own lookup form (POST /free/json/ip/<ip>), with
    no browser automation or challenge solving. If Cloudflare still returns a
    challenge/block page, report it as unavailable so the caller can show a
    coverage note instead of a false clean result.
    """
    url = f"{IPQS_WEB_URL}/{urllib.parse.quote(ip, safe=':')}"
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Origin": "https://www.ipqualityscore.com",
        "Referer": IPQS_WEB_REFERER,
    }
    try:
        body, status = _fetch(
            url,
            headers=headers,
            allow_http_error=True,
            method="POST",
            data=json.dumps({"request_id": None}),
            user_agent=UA,
        )
    except Exception as exc:
        raise ValueError(
            "ipqualityscore.com web lookup failed: " + sanitize_error(exc)
        ) from None

    lowered = (body or "").lower()
    cloudflare_block = any(
        marker in lowered
        for marker in (
            "just a moment", "attention required", "cf-chl", "cloudflare",
        )
    )
    payload = _json_or_none(body)
    web_message = None
    if isinstance(payload, dict):
        # The free endpoint puts the actionable error in "error" and uses
        # "message" for marketing/status text.
        raw_message = payload.get("error")
        if isinstance(raw_message, str) and raw_message.strip():
            web_message = sanitize_error(raw_message.strip())[:300]
        else:
            web_message = _api_error_message(payload)
    if status != 200:
        if cloudflare_block:
            raise ValueError(
                f"ipqualityscore.com web lookup blocked by Cloudflare (HTTP {status})"
            )
        if web_message:
            raise ValueError(
                f"ipqualityscore.com web lookup HTTP {status}: {web_message}"
            )
        raise ValueError(
            f"ipqualityscore.com web lookup HTTP {status}: unexpected response"
        )
    if not isinstance(payload, dict):
        raise ValueError("ipqualityscore.com web lookup returned invalid JSON")
    if payload.get("success") is False:
        raise ValueError(
            "ipqualityscore.com web lookup error: "
            + (web_message or "request rejected")
        )

    # The free endpoint nests the same fields under "proxy".
    nested = payload.get("proxy")
    data = dict(nested) if isinstance(nested, dict) else dict(payload)
    data.setdefault("success", True)
    return _parse_ipqs_payload(data)


def _lookup_ipqs(ip):
    """Try the API when configured, then fall back to the keyless web lookup."""
    key = _ipqs_api_key()
    primary_error = "IPQS_API_KEY not configured"
    if key:
        try:
            return _lookup_ipqs_api(ip, key)
        except Exception as exc:
            primary_error = _redact_secret(str(exc), key)
    try:
        return _lookup_ipqs_web(ip)
    except Exception as exc:
        web_error = sanitize_error(str(exc))
    message = f"{primary_error}; web lookup: {web_error}"
    if key:
        message = _redact_secret(message, key)
    raise ValueError(message)


def _ip2proxy_value(value):
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text.lower() in {"-", "—", "n/a", "na", "none", "unknown"}:
        return None
    return text


def _parse_ip2proxy_html(page):
    """Map the server-rendered IP2Proxy PX12 demo table to flat fields."""
    match = _IP2PROXY_RESULT_RE.search(page or "")
    if not match:
        raise ValueError("ip2proxy.com demo returned an unexpected page")

    rows = {}
    for row in _IP2PROXY_ROW_RE.finditer(match.group(1)):
        label = _html_text(row.group(1)).rstrip(":").strip()
        value = _html_text(row.group(2))
        if label:
            rows[label] = value
    if "Proxy Type" not in rows:
        raise ValueError("ip2proxy.com demo page had no proxy result")

    raw_type = _ip2proxy_value(rows.get("Proxy Type"))
    proxy_type = None
    detected = False
    if raw_type:
        low = raw_type.lower()
        if "no vpn" not in low and "no proxy" not in low and "not detected" not in low:
            proxy_type = raw_type.upper()
            detected = True

    fraud_score = None
    score_text = _ip2proxy_value(rows.get("Fraud Score"))
    if score_text:
        score_match = re.match(r"^\d+", score_text)
        if score_match:
            fraud_score = int(score_match.group(0))

    type_label = (
        _IP2PROXY_TYPE_LABELS.get(proxy_type, proxy_type.title())
        if proxy_type else None
    )
    if detected:
        base = type_label or "Proxy"
        label = f"{base} ({fraud_score})" if fraud_score is not None else base
    else:
        label = "No"

    fields = {"detected": detected, "label": label}
    if proxy_type:
        fields["proxy_type"] = proxy_type
        fields["proxy_type_label"] = type_label
    if fraud_score is not None:
        fields["fraud_score"] = fraud_score

    for source, target in (
        ("IP Address", "ip"),
        ("Country Code", "country_code"),
        ("Country Name", "country"),
        ("Region Name", "region"),
        ("City Name", "city"),
        ("ISP", "isp"),
        ("Domain", "domain"),
        ("Usage Type", "usage_type"),
        ("ASN", "asn"),
        ("AS", "as_name"),
        ("Last Seen", "last_seen"),
        ("Threat", "threat"),
        ("Provider", "provider"),
    ):
        value = _ip2proxy_value(rows.get(source))
        if value:
            fields[target] = value
    if fields.get("country_code"):
        fields["country_code"] = fields["country_code"].upper()
    return fields


def _lookup_ip2proxy(ip):
    """Look up proxy/VPN type through IP2Proxy's keyless PX12 demo page.

    The official API requires a key and new registrations are closed, so this
    reads the server-rendered demo result table instead. HTTP errors, rate
    limits, and unexpected pages become unavailable instead of "No".
    """
    url = IP2PROXY_DEMO_URL + "?" + urllib.parse.urlencode({"ip": ip})
    try:
        body, status = _fetch(
            url,
            headers={"Accept": "text/html,application/xhtml+xml"},
            allow_http_error=True,
            # Cloudflare challenges a full Chrome UA from curl's TLS client.
            # A minimal UA avoids the UA/TLS mismatch on this public demo.
            user_agent=IP2PROXY_DEMO_UA,
        )
    except Exception as exc:
        raise ValueError(
            "ip2proxy.com demo request failed: " + sanitize_error(exc)
        ) from None

    if status != 200:
        if status == 429:
            hint = "rate limit exceeded - try again later"
        elif status == 403:
            hint = "forbidden - request blocked"
        else:
            hint = "unexpected response"
        raise ValueError(f"ip2proxy.com demo HTTP {status}: {hint}")
    return _parse_ip2proxy_html(body)


def _iplogs_label(data):
    if not data:
        return None
    if data.get("is_tor") is True:
        base = "Tor"
    elif data.get("is_vpn") is True:
        base = "VPN"
    elif data.get("is_proxy") is True:
        base = "Proxy"
    elif data.get("is_relay") is True:
        base = "Relay"
    else:
        verdict = data.get("verdict")
        if verdict == "suspicious":
            base = "Suspicious"
        elif verdict == "clean":
            base = "Clean"
        elif isinstance(verdict, str) and verdict.strip():
            base = verdict.strip().replace("_", " ").title()
        elif data.get("is_hosting") is True:
            base = "Hosting"
        else:
            return None

    details = []
    proxy_type = data.get("proxy_type")
    if isinstance(proxy_type, str) and proxy_type.strip():
        details.append(proxy_type.strip().lower())
    if data.get("score_100") is not None:
        details.append(str(data["score_100"]))
    label = f"{base} ({', '.join(details)})" if details else base
    if data.get("fast"):
        label += " · fast"
    return label


def _parse_iplogs_payload(payload, headers=None):
    if not isinstance(payload, dict):
        raise ValueError("iplogs.com API returned invalid JSON")
    fields = {}

    score = payload.get("score")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        fields["score"] = float(score)
        fields["score_100"] = round(float(score) * 100)

    verdict = payload.get("verdict")
    if isinstance(verdict, str) and verdict.strip():
        fields["verdict"] = verdict.strip()

    for name in (
        "is_vpn", "is_proxy", "is_tor", "is_relay",
        "is_hosting", "is_crawler", "is_satellite",
    ):
        value = _bool_or_none(payload.get(name))
        if value is not None:
            fields[name] = value
    fields["detected"] = _flags_detected(fields, _IPLOGS_FLAGS)

    for name in ("proxy_type", "mode", "reputation"):
        value = payload.get(name)
        if isinstance(value, str) and value.strip():
            fields[name] = value.strip()
    fields["fast"] = (fields.get("mode") or "").lower() == "fast"

    probed = _bool_or_none(payload.get("probed"))
    if probed is not None:
        fields["probed"] = probed
    confidence = payload.get("confidence")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        fields["confidence"] = confidence

    info = payload.get("ip_info")
    if isinstance(info, dict):
        fields["ip_info"] = info
    signals = payload.get("signals")
    if isinstance(signals, list):
        fields["signals"] = signals
        fields["signal_count"] = len(signals)
        if signals:
            top = max(
                (s for s in signals if isinstance(s, dict)),
                key=lambda s: s.get("weight") if isinstance(s.get("weight"), (int, float)) else 0,
                default=None,
            )
            if top:
                parts = [top.get("type"), top.get("detail")]
                summary = ": ".join(str(p) for p in parts if p)
                if summary:
                    fields["top_signal"] = summary[:300]

    request_id = payload.get("request_id")
    if isinstance(request_id, str) and request_id.strip():
        fields["request_id"] = request_id.strip()
    if headers:
        raw = headers.get("x-ratelimit-remaining")
        if raw is not None:
            try:
                fields["rate_limit_remaining"] = int(raw)
            except (TypeError, ValueError):
                pass

    if (
        "verdict" not in fields
        and "score" not in fields
        and fields.get("detected") is None
        and "is_hosting" not in fields
    ):
        raise ValueError("iplogs.com API returned no usable IP data")
    fields["label"] = _iplogs_label(fields)
    return fields


def _lookup_iplogs(ip):
    """Keyless iplogs.com check (POST /v1/check; full checks include probing).

    Free tier: 2,000 full checks/day per calling IP and 60 requests/minute.
    Once the daily cap is reached the service may still answer HTTP 200 with
    mode="fast" / probed=false; that state is reported explicitly so the UI
    never presents it as a live-probed result.
    """
    body = json.dumps({"ip": ip})
    try:
        response, status, headers = _fetch(
            IPLOGS_CHECK_URL,
            method="POST",
            data=body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Origin": "https://iplogs.com",
                "Referer": "https://iplogs.com/",
            },
            allow_http_error=True,
            return_headers=True,
        )
    except Exception as exc:
        raise ValueError("iplogs.com request failed: " + sanitize_error(exc)) from None

    payload = _json_or_none(response)
    message = _api_error_message(payload)
    if status != 200:
        detail = message or "no error detail returned"
        if status == 429:
            hint = "rate limit exceeded - try again later"
        elif status == 400:
            hint = "bad request"
        elif status == 403:
            hint = "forbidden - request rejected"
        else:
            hint = "unexpected response"
        raise ValueError(f"iplogs.com API HTTP {status}: {hint} ({detail})")
    if not isinstance(payload, dict):
        raise ValueError("iplogs.com API returned invalid JSON")
    if message and "verdict" not in payload and "score" not in payload:
        raise ValueError("iplogs.com API error: " + message)
    return _parse_iplogs_payload(payload, headers)


# --- whoer ---

_WHOER_VPN_CELL_RE = re.compile(
    r"<strong>VPN</strong></td>\s*<td[^>]*>(.*?)</td>", re.IGNORECASE | re.DOTALL
)
_WHOER_MTU_RE = re.compile(r"\bMTU\s+(\d{2,5})\b", re.IGNORECASE)
_WHOER_BLACKLIST_RE = re.compile(
    r"<strong>\s*Black\s*listed\s*</strong>.*?</td>\s*<td[^>]*>(.*?)</td>",
    re.IGNORECASE | re.DOTALL,
)


def _whoer_api(path, ip):
    """Call whoer.com's own JSON API and return its `data` object."""
    url = "https://whoer.com/api_v1/" + path + "?" + urllib.parse.urlencode({"ip": ip})
    body = json.loads(_fetch(
        url,
        headers={
            "Accept": "application/json",
            "Referer": "https://whoer.com/",
            "Origin": "https://whoer.com",
        },
    ))
    if not isinstance(body, dict) or body.get("code") != 200:
        raise ValueError(f"whoer.com {path} returned an error")
    data = body.get("data")
    return data if isinstance(data, dict) else {}


def _lookup_whoer_ip(ip):
    """whoer.com per-IP lookup: the "Proxy: Yes/No" verdict the site shows.

    whoer.com renders that verdict client-side from its /ip/riskip endpoint:
    the page shows "Yes" exactly when risk_score > 0. The server-rendered
    __NUXT_DATA__ payload also carries an `is_public_proxy` flag, but it is
    hard-coded false for every IP, so reading it reports "No" everywhere.
    """
    risk = _whoer_api("ip/riskip", ip)
    score = risk.get("risk_score")
    if not isinstance(score, (int, float)) or isinstance(score, bool):
        raise ValueError("no proxy verdict returned by whoer.com")

    # Everything below is cosmetic detail for the details modal; if it fails
    # the primary verdict above still stands.
    info = {}
    try:
        info = _whoer_api("index/index", ip).get("ip") or {}
    except Exception:
        pass
    if not isinstance(info, dict):
        info = {}

    return {
        "proxy": score > 0,
        "risk_score": score,
        "proxy_brands": risk.get("proxy_brands") or [],
        "risk_evidence": risk.get("risk_evidence") or [],
        "anonymous_vpn": _bool_or_none(info.get("is_anonymous_vpn")),
        "blacklisted": _bool_or_none(info.get("is_route_ip_black_list")),
        "isp_score": info.get("isp_score"),
        "isp": info.get("isp"),
    }


def _whoer_live(purl):
    """whoer.to homepage fetched THROUGH the proxy: tunnel verdict, MTU, blacklist.

    whoer.to derives MTU from the TCP handshake of the requesting connection,
    so the value only exists when the request actually travels via the proxy.
    Its "Black listed" row comes from the same page (Spamhaus-backed).
    """
    text, err = _curl_through_proxy(purl, "https://whoer.to/", timeout=WHOER_TIMEOUT)
    if not text:
        raise ValueError(err or "whoer.to unreachable through the proxy")
    m = _WHOER_VPN_CELL_RE.search(text)
    if not m:
        raise ValueError("whoer.to page had no VPN/MTU cell")
    cell = re.sub(r"<[^>]+>", " ", m.group(1))
    cell = re.sub(r"\s+", " ", cell).strip()
    mtu_match = _WHOER_MTU_RE.search(cell)
    low = cell.lower()
    detected = True if low.startswith("yes") else False if low.startswith("no") else None

    blacklisted = None
    blacklist_reasons = []
    blacklist_detail = None
    bm = _WHOER_BLACKLIST_RE.search(text)
    if bm:
        raw_blacklist = bm.group(1)
        blacklist_detail = re.sub(r"<[^>]+>", " ", raw_blacklist)
        blacklist_detail = re.sub(r"\s+", " ", blacklist_detail).strip()
        low_blacklist = blacklist_detail.lower()
        if low_blacklist.startswith("yes"):
            blacklisted = True
        elif low_blacklist.startswith("no"):
            blacklisted = False
        for raw_reason in re.findall(
            r"<abbr[^>]*>(.*?)</abbr>", raw_blacklist,
            re.IGNORECASE | re.DOTALL,
        ):
            reason = re.sub(r"<[^>]+>", " ", raw_reason)
            reason = re.sub(r"\s+", " ", reason).strip()
            if reason and reason.lower() not in ("yes", "no"):
                blacklist_reasons.append(reason)
        if not blacklist_reasons:
            pm = re.search(r"\((.*?)\)", blacklist_detail)
            if pm and pm.group(1).strip():
                blacklist_reasons.append(pm.group(1).strip())

    return {
        "detected": detected,
        "mtu": int(mtu_match.group(1)) if mtu_match else None,
        "detail": cell,
        "blacklisted": blacklisted,
        "blacklist_reasons": blacklist_reasons,
        "blacklist_detail": blacklist_detail,
    }


def _safe(fn, arg):
    try:
        return fn(arg), None
    except Exception as exc:
        return None, sanitize_error(exc)


def _await_lookup(future, deadline):
    try:
        return future.result(timeout=max(0, deadline - time.monotonic()))
    except FuturesTimeoutError:
        return None, f"Provider lookup exceeded {LOOKUP_HARD_CAP}s limit."
    except Exception as exc:
        return None, sanitize_error(exc)


def _usage_fallback(ip2proxy, iplogs, ipinfo, whoer):
    """Return (source, label) for the Usage column from returned provider data.

    Priority: IPLogs (proxy_type / flags / ip_info.type / org), IP2Proxy PX12
    proxy type / ISP, IPinfo privacy+anonymization+as_type, then Whoer VPN/ISP.
    """
    if iplogs:
        proxy_type = iplogs.get("proxy_type")
        if isinstance(proxy_type, str) and proxy_type.strip():
            key = proxy_type.strip().lower()
            return "IPLOGS", _IPLOGS_PROXY_TYPE_LABELS.get(
                key, proxy_type.strip().title()
            )
        for key, label in (
            ("is_tor", "Tor"),
            ("is_vpn", "VPN"),
            ("is_proxy", "Proxy"),
            ("is_relay", "Relay"),
        ):
            if iplogs.get(key) is True:
                return "IPLOGS", label
        if iplogs.get("is_hosting") is True:
            return "IPLOGS", "Data Center"
        info = iplogs.get("ip_info") or {}
        info_type = info.get("type")
        if isinstance(info_type, str) and info_type.strip():
            key = info_type.strip().lower()
            return "IPLOGS", _IPLOGS_TYPE_LABELS.get(key, info_type.strip())
        org = info.get("org") or info.get("isp")
        if isinstance(org, str) and org.strip():
            return "IPLOGS", f"ISP: {org.strip()}"

    if ip2proxy:
        proxy_type = ip2proxy.get("proxy_type")
        if isinstance(proxy_type, str) and proxy_type.strip():
            key = proxy_type.strip().upper()
            return "IP2PROXY", _IP2PROXY_TYPE_LABELS.get(key, key.title())
        isp = ip2proxy.get("isp") or ip2proxy.get("as_name")
        if isinstance(isp, str) and isp.strip():
            return "IP2PROXY", f"ISP: {isp.strip()}"

    privacy = (ipinfo or {}).get("privacy") or {}
    labels = [label for key, label in _IPINFO_PRIVACY_USAGE if privacy.get(key) is True]
    anonymization = (ipinfo or {}).get("anonymization") or {}
    if anonymization.get("residential_proxy") is True:
        labels.append("Residential Proxy")
    if labels:
        return "IPinfo", " / ".join(labels)
    as_type = (ipinfo or {}).get("as_type")
    if isinstance(as_type, str) and as_type.strip():
        key = as_type.strip().lower()
        return "IPinfo", _IPINFO_AS_TYPE_USAGE.get(key, as_type.strip())
    if (whoer or {}).get("anonymous_vpn") is True:
        return "WHOER", "VPN"
    isp = (whoer or {}).get("isp")
    if isinstance(isp, str) and isp.strip():
        return "WHOER", f"ISP: {isp.strip()}"
    return None, None


def _network_verification(ipinfo, scam, ip2proxy, iplogs, whoer=None):
    """Combine provider tags into a conservative network verdict.

    Reports the underlying network class plus the evidence, and checks whether
    providers agree on the country. No single provider proves residential use.
    """
    ipinfo = ipinfo or {}
    scam = scam or {}
    ip2proxy = ip2proxy or {}
    iplogs = iplogs or {}

    country_codes = {}
    for source, value in (
        ("IPinfo", ipinfo.get("country_code")),
        ("IP2PROXY", ip2proxy.get("country_code")),
        ("IPLOGS", (iplogs.get("ip_info") or {}).get("country_code")
         or iplogs.get("country_code")),
        ("SCAMALYTICS", scam.get("country_code")),
    ):
        code = _normalize_country(value)
        if code:
            country_codes[source] = code
    distinct_countries = sorted(set(country_codes.values()))
    country_match = None if not distinct_countries else len(distinct_countries) == 1

    evidence = []

    def add_evidence(source, value):
        if isinstance(value, str) and value.strip():
            evidence.append(f"{source}: {value.strip()}")

    ipinfo_privacy = ipinfo.get("privacy") or {}
    ipinfo_as_type = (ipinfo.get("as_type") or "").lower()
    ipinfo_hits = [
        label for key, label in (
            ("tor", "Tor"), ("vpn", "VPN"), ("proxy", "Proxy"),
            ("relay", "Relay"), ("hosting", "Hosting"),
        ) if ipinfo_privacy.get(key) is True
    ]
    if ipinfo_hits:
        add_evidence("IPinfo privacy", ", ".join(ipinfo_hits))
    if (ipinfo.get("anonymization") or {}).get("residential_proxy") is True:
        add_evidence("IPinfo anonymization", "residential proxy")
    add_evidence("IPinfo AS type", ipinfo_as_type)

    ip2_type = (ip2proxy.get("proxy_type") or "").upper()
    ip2_usage = (ip2proxy.get("usage_type") or "").lower()
    add_evidence("IP2Proxy usage", ip2proxy.get("usage_type"))
    add_evidence("IP2Proxy ISP", ip2proxy.get("isp") or ip2proxy.get("as_name"))
    add_evidence("IP2Proxy proxy type", ip2proxy.get("proxy_type_label"))

    iplogs_info = iplogs.get("ip_info") or {}
    iplogs_info_type = (iplogs_info.get("type") or "").lower()
    iplogs_proxy_type = (iplogs.get("proxy_type") or "").lower()
    add_evidence("IPLogs type", iplogs_info.get("type"))
    add_evidence("IPLogs org", iplogs_info.get("org"))
    add_evidence("IPLogs proxy type", iplogs.get("proxy_type"))

    scam_connection = (scam.get("connection_type") or "").lower()
    scam_proxy_analysis = scam.get("proxy_analysis") or {}
    add_evidence("Scamalytics ISP", scam.get("isp"))
    add_evidence("Scamalytics org", scam.get("organization"))
    add_evidence("Scamalytics connection", scam.get("connection_type"))
    if scam.get("residential_proxy") is True:
        detail = "residential proxy"
        if scam.get("last_proxy_provider"):
            detail += f" via {scam['last_proxy_provider']}"
        if scam.get("residential_score") is not None:
            detail += f" (score {scam['residential_score']})"
        add_evidence("Scamalytics", detail)
    if scam.get("datacenter") is True or scam.get("residential_datacenter") is True:
        add_evidence("Scamalytics", "datacenter tag")

    tor = (
        ip2_type == "TOR"
        or ipinfo_privacy.get("tor") is True
        or iplogs.get("is_tor") is True
        or scam_proxy_analysis.get("Tor Exit Node") is True
    )
    hosting = (
        ipinfo_as_type == "hosting"
        or ipinfo_privacy.get("hosting") is True
        or ip2_type == "DCH"
        or any(key in ip2_usage for key in ("data center", "datacenter", "hosting", "(dch)", "transit"))
        or iplogs.get("is_hosting") is True
        or iplogs_info_type in ("datacenter", "hosting")
        or scam.get("datacenter") is True
        or scam.get("residential_datacenter") is True
        or scam_proxy_analysis.get("Datacenter") is True
        or scam_proxy_analysis.get("Server") is True
    )
    mobile = (
        "mobile" in ip2_usage
        or "(mob)" in ip2_usage
        or iplogs_info_type == "mobile"
        or any(key in scam_connection for key in ("mobile", "cellular", "wireless"))
    )
    isp = (
        ipinfo_as_type == "isp"
        or any(key in ip2_usage for key in (
            "isp", "fixed line", "broadband", "cable", "dsl", "fiber", "fibre",
        ))
        or iplogs_info_type == "isp"
        or any(key in scam_connection for key in (
            "dsl", "fttx", "cable", "fiber", "fibre", "wireless", "mobile",
            "cellular", "satellite", "dialup", "isdn",
        ))
    )
    residential_proxy = (
        (ipinfo.get("anonymization") or {}).get("residential_proxy") is True
        or ip2_type == "RES"
        or iplogs_proxy_type == "residential"
        or scam.get("residential_proxy") is True
    )

    if tor:
        network_class = "Tor"
    elif hosting:
        network_class = "Hosting / Data Center"
    elif mobile:
        network_class = "Mobile"
    elif isp:
        network_class = "ISP / Broadband"
    else:
        network_class = "Unknown"

    return {
        "network_class": network_class,
        "looks_like_isp": network_class in ("ISP / Broadband", "Mobile"),
        "country_codes": country_codes,
        "countries": distinct_countries,
        "country_match": country_match,
        "country_mismatch": country_match is False,
        "evidence": evidence,
        "tor": tor,
        "hosting": hosting,
        "mobile": mobile,
        "isp": isp,
        "residential_proxy": residential_proxy,
        "disguised_datacenter": bool(hosting and residential_proxy and not tor),
    }


def _build_primary_verdict(ipinfo, scam, ip2proxy, whoer, whoer_live=None):
    """Return the core verdict that takes precedence over secondary signals.

    The six core checks are IPinfo (no privacy/anonymization hit), IP2Proxy
    (no detection), Scamalytics (score below 15), Whoer Proxy (no), Whoer.to
    VPN/tunnel (no), and Whoer.to blacklist (no). A core failure always wins;
    secondary providers cannot turn it into a clean result. If no core check
    failed but one is unavailable, the result is incomplete rather than clean.
    """
    ipinfo = ipinfo or {}
    scam = scam or {}
    ip2proxy = ip2proxy or {}
    whoer = whoer or {}
    live = whoer_live or {}

    checks = []

    def add(key, label, passed, detail):
        checks.append({
            "key": key,
            "label": label,
            "passed": passed,
            "detail": detail,
        })

    privacy = ipinfo.get("privacy")
    anonymization = ipinfo.get("anonymization")
    ipinfo_available = isinstance(privacy, dict) or isinstance(anonymization, dict)
    if not ipinfo_available:
        add("ipinfo", "IPinfo", None, "Unavailable")
    else:
        ipinfo_hits = [
            label for key, label in (
                ("vpn", "VPN"), ("proxy", "Proxy"), ("tor", "Tor"),
                ("relay", "Relay"), ("hosting", "Hosting"),
            ) if isinstance(privacy, dict) and privacy.get(key) is True
        ]
        if (
            isinstance(anonymization, dict)
            and anonymization.get("residential_proxy") is True
        ):
            ipinfo_hits.append("Residential proxy")
        add(
            "ipinfo", "IPinfo", not ipinfo_hits,
            "Yes — " + ", ".join(ipinfo_hits) if ipinfo_hits else "No",
        )

    ip2proxy_detected = ip2proxy.get("detected")
    if ip2proxy_detected is True:
        add(
            "ip2proxy", "IP2Proxy", False,
            ip2proxy.get("label") or "Detected",
        )
    elif ip2proxy_detected is False:
        add("ip2proxy", "IP2Proxy", True, "No")
    else:
        add("ip2proxy", "IP2Proxy", None, "Unavailable")

    scam_score = scam.get("score")
    if isinstance(scam_score, (int, float)) and not isinstance(scam_score, bool):
        scam_risk = scam.get("risk")
        detail = str(scam_score)
        if scam_risk:
            detail += f" ({scam_risk})"
        if scam_score < 15:
            add("scamalytics", "Scamalytics <15", True, detail + " — below 15")
        else:
            add("scamalytics", "Scamalytics <15", False, detail + " — cutoff is 15")
    else:
        add("scamalytics", "Scamalytics <15", None, "Unavailable")

    whoer_proxy = whoer.get("proxy")
    whoer_risk = whoer.get("risk_score")
    risk_suffix = f" (risk {whoer_risk})" if whoer_risk is not None else ""
    if whoer_proxy is True:
        add("whoer_proxy", "Whoer Proxy", False, "Yes" + risk_suffix)
    elif whoer_proxy is False:
        add("whoer_proxy", "Whoer Proxy", True, "No" + risk_suffix)
    else:
        add("whoer_proxy", "Whoer Proxy", None, "Unavailable")

    live_detected = live.get("detected")
    if live_detected is True:
        add("whoer_to_vpn", "Whoer.to VPN", False, live.get("detail") or "Yes")
    elif live_detected is False:
        add("whoer_to_vpn", "Whoer.to VPN", True, live.get("detail") or "No")
    else:
        add("whoer_to_vpn", "Whoer.to VPN", None, "Unavailable")

    live_blacklisted = live.get("blacklisted")
    if live_blacklisted is True:
        reasons = live.get("blacklist_reasons") or []
        detail = "Yes"
        if reasons:
            detail += " (" + "; ".join(reasons) + ")"
        add("whoer_to_blacklist", "Whoer.to blacklist", False, detail)
    elif live_blacklisted is False:
        add("whoer_to_blacklist", "Whoer.to blacklist", True, "No")
    else:
        add("whoer_to_blacklist", "Whoer.to blacklist", None, "Unavailable")

    failed = [check["label"] for check in checks if check["passed"] is False]
    unknown = [check["label"] for check in checks if check["passed"] is None]
    if failed:
        status, label = "flagged", "Flagged"
    elif unknown:
        status, label = "incomplete", "Incomplete"
    else:
        status, label = "clean", "Clean"
    return {
        "status": status,
        "label": label,
        "passed": sum(1 for check in checks if check["passed"] is True),
        "failed": len(failed),
        "unknown": len(unknown),
        "failed_checks": failed,
        "unknown_checks": unknown,
        "checks": checks,
    }


def _build_red_flags(ipinfo, scam, ip2proxy, iplogs, whoer, ipqs, network,
                     whoer_live=None):
    """Return grouped, source-labelled red flags for the exit IP.

    Providers often report the same underlying fact (for example IP2Proxy,
    Scamalytics and IPinfo all reporting a residential proxy). Group those
    signals into one flag so the count reflects distinct issues.
    """
    ipinfo = ipinfo or {}
    scam = scam or {}
    ip2proxy = ip2proxy or {}
    iplogs = iplogs or {}
    whoer = whoer or {}
    whoer_live = whoer_live or {}
    ipqs = ipqs or {}
    network = network or {}

    groups = {}
    order = [
        "residential_proxy", "tor", "vpn_proxy", "hosting",
        "recent_abuse", "blacklist", "risk_score", "crawler",
        "country_mismatch", "network_conflict",
    ]
    titles = {
        "residential_proxy": "Residential proxy",
        "tor": "Tor",
        "vpn_proxy": "VPN / proxy",
        "hosting": "Hosting / data center",
        "recent_abuse": "Recent abuse",
        "blacklist": "Blacklisted",
        "risk_score": "Elevated risk score",
        "crawler": "Crawler / bot",
        "country_mismatch": "Country mismatch",
        "network_conflict": "Network conflict",
    }
    default_severity = {
        "residential_proxy": "high",
        "tor": "high",
        "vpn_proxy": "high",
        "hosting": "warn",
        "recent_abuse": "high",
        "blacklist": "high",
        "risk_score": "warn",
        "crawler": "info",
        "country_mismatch": "warn",
        "network_conflict": "warn",
    }
    source_priority = [
        "IP2PROXY", "SCAMALYTICS", "IPinfo", "IPLOGS", "WHOER", "WHOER.TO",
        "IPQS", "NETWORK",
    ]
    severity_rank = {"info": 0, "warn": 1, "high": 2}

    def add(key, source, detail, severity=None):
        if not detail:
            return
        group = groups.setdefault(key, {
            "sources": [],
            "details": [],
            "severity": default_severity.get(key, "warn"),
        })
        if source and source not in group["sources"]:
            group["sources"].append(source)
        if detail not in group["details"]:
            group["details"].append(detail)
        level = severity or default_severity.get(key, "warn")
        if severity_rank.get(level, 1) > severity_rank.get(group["severity"], 1):
            group["severity"] = level

    # IP2Proxy: primary proxy/VPN/residential classification.
    ip2_type = (ip2proxy.get("proxy_type") or "").upper()
    ip2_label = ip2proxy.get("label") or ip2proxy.get("proxy_type_label") or ip2_type
    ip2_usage = (ip2proxy.get("usage_type") or "").lower()
    if ip2_type == "RES":
        add("residential_proxy", "IP2PROXY", f"IP2Proxy: {ip2_label}")
    elif ip2_type == "TOR":
        add("tor", "IP2PROXY", f"IP2Proxy: {ip2_label}")
    elif ip2_type == "DCH" or (
        ip2proxy.get("detected") is True
        and any(key in ip2_usage for key in ("data center", "datacenter", "hosting", "(dch)", "transit"))
    ):
        add("hosting", "IP2PROXY", f"IP2Proxy: {ip2_label}")
    elif ip2_type in ("SES", "AIC"):
        add("crawler", "IP2PROXY", f"IP2Proxy: {ip2_label}")
    elif ip2proxy.get("detected") is True:
        add("vpn_proxy", "IP2PROXY", f"IP2Proxy: {ip2_label}")
    ip2_score = ip2proxy.get("fraud_score")
    if (
        isinstance(ip2_score, (int, float))
        and not isinstance(ip2_score, bool)
        and ip2_score >= 60
        and ip2proxy.get("detected") is not True
    ):
        add(
            "risk_score",
            "IP2PROXY",
            f"IP2Proxy: fraud score {ip2_score}",
            "high" if ip2_score >= 75 else "warn",
        )

    # Scamalytics: residential-proxy, blacklist, proxy tags, and risk score.
    scam_proxy_analysis = scam.get("proxy_analysis") or {}
    if scam.get("residential_proxy") is True:
        detail = scam.get("last_proxy_provider") or "residential proxy"
        if scam.get("residential_score") is not None:
            detail += f" (score {scam['residential_score']})"
        add("residential_proxy", "SCAMALYTICS", f"Scamalytics: {detail}")
    hosting_bits = []
    if scam.get("datacenter") is True or scam.get("residential_datacenter") is True:
        hosting_bits.append("datacenter")
    if scam_proxy_analysis.get("Server") is True:
        hosting_bits.append("Server")
    if hosting_bits:
        add("hosting", "SCAMALYTICS", "Scamalytics: " + ", ".join(hosting_bits))
    scam_proxy_bits = [
        key for key in ("Anonymizing VPN", "Public Proxy", "Web Proxy")
        if scam_proxy_analysis.get(key) is True
    ]
    if scam_proxy_bits:
        add("vpn_proxy", "SCAMALYTICS", "Scamalytics: " + ", ".join(scam_proxy_bits))
    if scam_proxy_analysis.get("Tor Exit Node") is True:
        add("tor", "SCAMALYTICS", "Scamalytics: Tor Exit Node")
    if scam_proxy_analysis.get("Search Engine Robot") is True:
        add("crawler", "SCAMALYTICS", "Scamalytics: Search Engine Robot")
    external_hits = [
        name for name, value in (scam.get("external_blacklists") or {}).items()
        if value is True
    ]
    if external_hits:
        add("blacklist", "SCAMALYTICS", "Scamalytics: " + ", ".join(external_hits))
    elif scam.get("is_blacklisted_external") is True:
        add("blacklist", "SCAMALYTICS", "Scamalytics: external blacklist hit")
    scam_score = scam.get("score")
    if (
        isinstance(scam_score, (int, float))
        and not isinstance(scam_score, bool)
        and scam_score >= 15
    ):
        detail = f"Scamalytics: {scam_score}"
        if scam.get("risk"):
            detail += f" ({scam['risk']})"
        add("risk_score", "SCAMALYTICS", detail, "high" if scam_score >= 60 else "warn")

    # IPinfo: privacy and residential-proxy tags.
    privacy = ipinfo.get("privacy") or {}
    ipinfo_proxy = [
        label for key, label in (
            ("vpn", "VPN"), ("proxy", "Proxy"), ("relay", "Relay"),
        ) if privacy.get(key) is True
    ]
    if ipinfo_proxy:
        add("vpn_proxy", "IPinfo", "IPinfo: " + ", ".join(ipinfo_proxy))
    if privacy.get("tor") is True:
        add("tor", "IPinfo", "IPinfo: Tor")
    if privacy.get("hosting") is True:
        add("hosting", "IPinfo", "IPinfo: hosting")
    if (ipinfo.get("as_type") or "").lower() == "hosting":
        add("hosting", "IPinfo", "IPinfo: AS type hosting")
    if (ipinfo.get("anonymization") or {}).get("residential_proxy") is True:
        add("residential_proxy", "IPinfo", "IPinfo: residential proxy")

    # IPLogs: proxy, Tor, hosting, residential, and crawler tags.
    iplogs_proxy = [
        label for key, label in (
            ("is_vpn", "VPN"), ("is_proxy", "Proxy"), ("is_relay", "Relay"),
        ) if iplogs.get(key) is True
    ]
    if iplogs.get("is_tor") is True:
        add("tor", "IPLOGS", "IPLogs: Tor")
    if iplogs_proxy:
        add("vpn_proxy", "IPLOGS", "IPLogs: " + ", ".join(iplogs_proxy))
    if iplogs.get("is_hosting") is True:
        add("hosting", "IPLOGS", "IPLogs: hosting")
    iplogs_info = iplogs.get("ip_info") or {}
    iplogs_info_type = (iplogs_info.get("type") or "").lower()
    if iplogs_info_type in ("datacenter", "hosting"):
        add("hosting", "IPLOGS", f"IPLogs: {iplogs_info_type}")
    iplogs_proxy_type = (iplogs.get("proxy_type") or "").lower()
    if iplogs_proxy_type == "residential":
        add("residential_proxy", "IPLOGS", "IPLogs: residential proxy")
    if iplogs.get("is_crawler") is True:
        add("crawler", "IPLOGS", "IPLogs: crawler")
    if iplogs.get("is_satellite") is True:
        add("crawler", "IPLOGS", "IPLogs: satellite")
    iplogs_specific = (
        any(iplogs.get(key) is True for key in (
            "is_vpn", "is_proxy", "is_tor", "is_relay", "is_hosting",
            "is_crawler", "is_satellite",
        ))
        or iplogs_proxy_type == "residential"
    )
    if iplogs.get("detected") is True and not iplogs_specific:
        add("vpn_proxy", "IPLOGS", "IPLogs: " + (iplogs.get("label") or "proxy detected"))

    # Whoer: per-IP proxy/VPN verdict and blacklist flag.
    if whoer.get("proxy") is True:
        detail = "Whoer: proxy detected"
        if whoer.get("risk_score") is not None:
            detail += f" (risk {whoer['risk_score']})"
        add("vpn_proxy", "WHOER", detail)
    if whoer.get("anonymous_vpn") is True:
        add("vpn_proxy", "WHOER", "Whoer: anonymous VPN")
    if whoer.get("blacklisted") is True:
        add("blacklist", "WHOER", "Whoer: blacklisted")

    # Whoer.to: tunnel/VPN verdict and Spamhaus-backed blacklist row.
    if whoer_live.get("detected") is True:
        detail = "Whoer.to: VPN/tunnel detected"
        if whoer_live.get("detail"):
            detail += f" ({whoer_live['detail']})"
        add("vpn_proxy", "WHOER.TO", detail)
    if whoer_live.get("blacklisted") is True:
        detail = "Whoer.to: blacklisted"
        reasons = whoer_live.get("blacklist_reasons") or []
        if reasons:
            detail += " (" + "; ".join(reasons) + ")"
        add("blacklist", "WHOER.TO", detail)

    # Optional IPQS: recent abuse is the primary signal; other tags join groups.
    ipqs_score = ipqs.get("fraud_score")
    if ipqs.get("recent_abuse") is True:
        detail = "IPQS: recent_abuse=true"
        if ipqs_score is not None:
            detail += f" (fraud score {ipqs_score})"
        add("recent_abuse", "IPQS", detail)
    elif (
        isinstance(ipqs_score, (int, float))
        and not isinstance(ipqs_score, bool)
        and ipqs_score >= 75
    ):
        add("risk_score", "IPQS", f"IPQS: fraud score {ipqs_score}", "high")
    if ipqs.get("tor") is True:
        add("tor", "IPQS", "IPQS: Tor")
    ipqs_proxy = [
        label for key, label in (("vpn", "VPN"), ("proxy", "Proxy"))
        if ipqs.get(key) is True
    ]
    if ipqs_proxy:
        add("vpn_proxy", "IPQS", "IPQS: " + ", ".join(ipqs_proxy))
    if ipqs.get("hosting") is True:
        add("hosting", "IPQS", "IPQS: hosting")
    if ipqs.get("is_crawler") is True:
        add("crawler", "IPQS", "IPQS: crawler")

    # Cross-provider checks.
    if network.get("country_match") is False:
        parts = [
            f"{source}={code}"
            for source, code in sorted((network.get("country_codes") or {}).items())
        ]
        add("country_mismatch", "NETWORK", ", ".join(parts))
    if network.get("disguised_datacenter") is True:
        add(
            "network_conflict",
            "NETWORK",
            "Hosting indicators conflict with residential-proxy signals",
        )

    # A Tor exit node is often hosted in a data center, and Scamalytics may
    # list "Tor exit nodes" under its residential-proxy section. Generic
    # VPN/proxy tags are also redundant once Tor is confirmed.
    if network.get("tor") is True:
        groups.pop("hosting", None)
        groups.pop("residential_proxy", None)
        groups.pop("vpn_proxy", None)

    flags = []
    for key in order:
        group = groups.get(key)
        if not group:
            continue
        sources = sorted(
            group["sources"],
            key=lambda name: source_priority.index(name)
            if name in source_priority else len(source_priority),
        )
        flags.append({
            "key": key,
            "source": " + ".join(sources),
            "label": f"{titles[key]} — " + "; ".join(group["details"]),
            "severity": group["severity"],
            "details": group["details"],
        })
    return flags


def _provider_entry(status, **fields):
    entry = {"status": status}
    entry.update(fields)
    return entry


def check_proxy(proxy_line, exit_ip=None):
    """Full check of one proxy line. Returns the result dict used by app.py.

    If exit_ip is already known (pre-detection / dedup pass), pass it to skip
    the detection step.
    """
    started = time.perf_counter()
    proxy, parse_error = parse_proxy(proxy_line)
    bare_ip = None
    if not proxy:
        bare_ip = parse_bare_ip(proxy_line)
        if not bare_ip:
            return {"status": "failed", "error": parse_error or "Invalid proxy."}

    if not exit_ip:
        if bare_ip:
            exit_ip = bare_ip
        else:
            exit_ip, detect_error = detect_exit_ip(proxy_url(proxy))
            if not exit_ip:
                detail = detect_error or "no exit IP returned by the proxy"
                return {
                    "status": "failed",
                    "error": f"Detection failed: {detail}.",
                }

    # The whoer.to fetch only makes sense when there is a proxy to travel
    # through; a bare IP line has no route, so it is skipped there.
    pool = ThreadPoolExecutor(max_workers=8)
    deadline = time.monotonic() + LOOKUP_HARD_CAP
    try:
        f_ipinfo = pool.submit(_safe, _lookup_ipinfo, exit_ip)
        f_scam = pool.submit(_safe, _lookup_scamalytics, exit_ip)
        f_ip2proxy = pool.submit(_safe, _lookup_ip2proxy, exit_ip)
        f_iplogs = pool.submit(_safe, _lookup_iplogs, exit_ip)
        f_whoer = pool.submit(_safe, _lookup_whoer_ip, exit_ip)
        f_ipqs = pool.submit(_safe, _lookup_ipqs, exit_ip)
        f_live = pool.submit(_safe, _whoer_live, proxy_url(proxy)) if proxy else None
        ipinfo, ipinfo_err = _await_lookup(f_ipinfo, deadline)
        scam, scam_err = _await_lookup(f_scam, deadline)
        ip2proxy, ip2proxy_err = _await_lookup(f_ip2proxy, deadline)
        iplogs, iplogs_err = _await_lookup(f_iplogs, deadline)
        whoer, whoer_err = _await_lookup(f_whoer, deadline)
        ipqs, ipqs_err = _await_lookup(f_ipqs, deadline)
        live, live_err = _await_lookup(f_live, deadline) if f_live else (None, None)
    finally:
        # The underlying curl processes also have hard timeouts; a late lookup
        # must not hold the results page open while its subprocess exits.
        pool.shutdown(wait=False, cancel_futures=True)

    mtu = live.get("mtu") if live else None

    ip2proxy_detected = ip2proxy.get("detected") if ip2proxy else None
    ip2proxy_label = ip2proxy.get("label") if ip2proxy else None
    iplogs_detected = iplogs.get("detected") if iplogs else None
    iplogs_score = iplogs.get("score_100") if iplogs else None
    iplogs_label = iplogs.get("label") if iplogs else None
    iplogs_info = (iplogs or {}).get("ip_info")
    if not isinstance(iplogs_info, dict):
        iplogs_info = {}
    ip2proxy_info = ip2proxy or {}
    ipqs_info = ipqs or {}
    scam_info = scam or {}
    scam_asn = scam_info.get("asn")
    if (
        isinstance(scam_asn, str)
        and scam_asn.strip()
        and not scam_asn.strip().upper().startswith("AS")
    ):
        scam_asn = "AS" + scam_asn.strip()

    summary = {
        "ip": exit_ip,
        "asn": (ipinfo.get("asn") if ipinfo else None)
        or iplogs_info.get("asn")
        or ip2proxy_info.get("asn")
        or scam_asn,
        "organization": (ipinfo.get("organization") if ipinfo else None)
        or iplogs_info.get("org")
        or ip2proxy_info.get("isp")
        or ip2proxy_info.get("as_name")
        or ((whoer or {}).get("isp"))
        or scam_info.get("isp"),
        "company": (ipinfo.get("company") if ipinfo else None)
        or iplogs_info.get("org")
        or ip2proxy_info.get("isp")
        or ip2proxy_info.get("as_name")
        or scam_info.get("organization"),
        "country": (ipinfo.get("country") if ipinfo else None)
        or ip2proxy_info.get("country")
        or iplogs_info.get("country")
        or scam_info.get("country"),
        "country_code": (ipinfo.get("country_code") if ipinfo else None)
        or ip2proxy_info.get("country_code")
        or iplogs_info.get("country_code")
        or scam_info.get("country_code"),
        "region": (ipinfo.get("region") if ipinfo else None)
        or ip2proxy_info.get("region")
        or scam_info.get("region"),
        "city": (ipinfo.get("city") if ipinfo else None)
        or ip2proxy_info.get("city")
        or iplogs_info.get("city")
        or scam_info.get("city"),
        "postal_code": (ipinfo.get("postal_code") if ipinfo else None)
        or scam_info.get("postal_code"),
        "timezone": ipinfo.get("timezone") if ipinfo else None,
        "hostname": (ipinfo.get("hostname") if ipinfo else None)
        or scam_info.get("hostname"),
        "as_type": ipinfo.get("as_type") if ipinfo else None,
        "as_domain": (ipinfo.get("as_domain") if ipinfo else None)
        or ip2proxy_info.get("domain"),
        "as_route": ipinfo.get("as_route") if ipinfo else None,
        "abuse_email": (ipinfo.get("abuse_email") if ipinfo else None)
        or iplogs_info.get("abuse_contact"),
        "ip_type": None,
    }

    if ipinfo:
        # Privacy / Anonymization / Anycast come from the ipinfo.io page blob.
        summary["privacy"] = ipinfo.get("privacy")
        summary["anonymization"] = ipinfo.get("anonymization")
        summary["anycast"] = ipinfo.get("anycast")

    summary["scores"] = {
        "SCAMALYTICS": scam.get("score") if scam else None,
        "IPLOGS": iplogs_score,
    }
    summary["factors"] = {
        "proxy": {
            "SCAMALYTICS": (scam or {}).get("risk"),
            "IP2PROXY": ip2proxy_detected,
            "IPLOGS": iplogs_detected,
        },
    }
    summary["ip2proxy"] = {
        "proxy_type": ip2proxy_info.get("proxy_type"),
        "proxy_type_label": ip2proxy_info.get("proxy_type_label"),
        "fraud_score": ip2proxy_info.get("fraud_score"),
        "detected": ip2proxy_detected,
        "label": ip2proxy_label,
        "error": ip2proxy_err,
    }
    summary["iplogs"] = {
        "verdict": iplogs.get("verdict") if iplogs else None,
        "score": iplogs.get("score") if iplogs else None,
        "score_100": iplogs_score,
        "label": iplogs_label,
        "detected": iplogs_detected,
        "proxy_type": iplogs.get("proxy_type") if iplogs else None,
        "mode": iplogs.get("mode") if iplogs else None,
        "probed": iplogs.get("probed") if iplogs else None,
        "fast": iplogs.get("fast") if iplogs else None,
        "error": iplogs_err,
    }
    # The UI's usage column reads summary["usage"][<provider>] by priority.
    # IPLogs' proxy_type/flags/hosting/org and IP2Proxy's proxy type/ISP are
    # the primary sources.
    usage_source, usage_label = _usage_fallback(ip2proxy, iplogs, ipinfo, whoer)
    if usage_label:
        summary["ip_type"] = usage_label
    summary["usage"] = {usage_source: usage_label} if usage_source else {}
    summary["scamalytics_risk"] = scam_info.get("risk")
    summary["scamalytics"] = {
        "score": scam_info.get("score"),
        "risk": scam_info.get("risk"),
        "isp": scam_info.get("isp"),
        "organization": scam_info.get("organization"),
        "hostname": scam_info.get("hostname"),
        "asn": scam_info.get("asn"),
        "connection_type": scam_info.get("connection_type"),
        "country": scam_info.get("country"),
        "country_code": scam_info.get("country_code"),
        "region": scam_info.get("region"),
        "city": scam_info.get("city"),
        "datacenter": scam_info.get("datacenter"),
        "external_blacklists": scam_info.get("external_blacklists"),
        "is_blacklisted_external": scam_info.get("is_blacklisted_external"),
        "proxy_analysis": scam_info.get("proxy_analysis"),
        "residential_proxy": scam_info.get("residential_proxy"),
        "residential_datacenter": scam_info.get("residential_datacenter"),
        "last_proxy_provider": scam_info.get("last_proxy_provider"),
        "first_seen": scam_info.get("first_seen"),
        "last_seen": scam_info.get("last_seen"),
        "days_seen": scam_info.get("days_seen"),
        "residential_score": scam_info.get("residential_score"),
        "neighborhood_risk": scam_info.get("neighborhood_risk"),
        "neighborhood_isp": scam_info.get("neighborhood_isp"),
    }
    summary["network"] = _network_verification(
        ipinfo, scam, ip2proxy, iplogs, whoer
    )
    summary["ipqs_configured"] = bool(_ipqs_api_key())
    summary["ipqs"] = {
        "recent_abuse": ipqs_info.get("recent_abuse"),
        "proxy": ipqs_info.get("proxy"),
        "vpn": ipqs_info.get("vpn"),
        "tor": ipqs_info.get("tor"),
        "hosting": ipqs_info.get("hosting"),
        "fraud_score": ipqs_info.get("fraud_score"),
        "label": ipqs_info.get("label"),
        "detected": ipqs_info.get("detected"),
        "error": ipqs_err,
    }
    summary["primary_verdict"] = _build_primary_verdict(
        ipinfo, scam, ip2proxy, whoer, live
    )
    summary["red_flags"] = _build_red_flags(
        ipinfo, scam, ip2proxy, iplogs, whoer, ipqs, summary["network"], live
    )
    coverage_notes = []
    for label, error in (
        ("IPQS", ipqs_err),
        ("Scamalytics", scam_err),
        ("IP2Proxy", ip2proxy_err),
        ("IPLogs", iplogs_err),
        ("Whoer", whoer_err),
        ("Whoer.to", live_err),
        ("IPinfo", ipinfo_err),
    ):
        if not error:
            continue
        if label == "IPQS" and "insufficient credits" in str(error).lower():
            note = "IPQS: credits exhausted (free plan limit)"
            if "web lookup blocked by cloudflare" in str(error).lower():
                note += "; keyless web lookup blocked by Cloudflare"
            elif "web lookup:" in str(error).lower():
                note += "; keyless web lookup unavailable"
            coverage_notes.append(note)
        else:
            coverage_notes.append(f"{label}: {error}")
    if not proxy:
        coverage_notes.append("Whoer.to: not checked (bare IP has no proxy route)")
    summary["coverage_notes"] = coverage_notes
    summary["lite_mode"] = False
    sources = "Scamalytics + IP2Proxy + IPLogs + IPinfo + Whoer"
    if ipqs:
        sources += " + IPQS"
    summary["sources"] = sources + " (direct lookups, no relay)"
    # whoer.com per-IP verdict and whoer.to MTU (proxy routes only).
    summary["whoer"] = {
        "proxy": (whoer or {}).get("proxy"),
        "risk_score": (whoer or {}).get("risk_score"),
        "proxy_brands": (whoer or {}).get("proxy_brands"),
        "anonymous_vpn": (whoer or {}).get("anonymous_vpn"),
        "blacklisted": (whoer or {}).get("blacklisted"),
        "isp_score": (whoer or {}).get("isp_score"),
        "vpn_detected": (live or {}).get("detected"),
        "mtu": mtu,
        "live_detail": (live or {}).get("detail"),
        "whoer_to_blacklisted": (live or {}).get("blacklisted"),
        "whoer_to_blacklist_reasons": (live or {}).get("blacklist_reasons") or [],
        "whoer_to_blacklist_detail": (live or {}).get("blacklist_detail"),
    }
    summary["mtu"] = mtu

    summary["providers"] = {
        "IPinfo": _provider_entry(
            "ok" if ipinfo else "unavailable",
            error=ipinfo_err,
            privacy=(ipinfo or {}).get("privacy"),
            anonymization=(ipinfo or {}).get("anonymization"),
            anycast=(ipinfo or {}).get("anycast"),
            as_type=(ipinfo or {}).get("as_type"),
            company=(ipinfo or {}).get("company"),
            abuse_email=(ipinfo or {}).get("abuse_email"),
        ),
        "SCAMALYTICS": _provider_entry(
            "ok" if scam else "unavailable",
            score=scam_info.get("score"),
            risk=scam_info.get("risk"),
            isp=scam_info.get("isp"),
            organization=scam_info.get("organization"),
            hostname=scam_info.get("hostname"),
            asn=scam_info.get("asn"),
            connection_type=scam_info.get("connection_type"),
            country_code=scam_info.get("country_code"),
            datacenter=scam_info.get("datacenter"),
            external_blacklists=scam_info.get("external_blacklists"),
            is_blacklisted_external=scam_info.get("is_blacklisted_external"),
            proxy_analysis=scam_info.get("proxy_analysis"),
            residential_proxy=scam_info.get("residential_proxy"),
            residential_datacenter=scam_info.get("residential_datacenter"),
            last_proxy_provider=scam_info.get("last_proxy_provider"),
            first_seen=scam_info.get("first_seen"),
            last_seen=scam_info.get("last_seen"),
            days_seen=scam_info.get("days_seen"),
            residential_score=scam_info.get("residential_score"),
            neighborhood_risk=scam_info.get("neighborhood_risk"),
            neighborhood_isp=scam_info.get("neighborhood_isp"),
            error=scam_err,
        ),
        "IP2PROXY": _provider_entry(
            "ok" if ip2proxy else "unavailable",
            error=ip2proxy_err,
            detected=ip2proxy_detected,
            label=ip2proxy_label,
            proxy_type=ip2proxy_info.get("proxy_type"),
            proxy_type_label=ip2proxy_info.get("proxy_type_label"),
            fraud_score=ip2proxy_info.get("fraud_score"),
            ip=ip2proxy_info.get("ip"),
            country=ip2proxy_info.get("country"),
            country_code=ip2proxy_info.get("country_code"),
            region=ip2proxy_info.get("region"),
            city=ip2proxy_info.get("city"),
            isp=ip2proxy_info.get("isp"),
            domain=ip2proxy_info.get("domain"),
            usage_type=ip2proxy_info.get("usage_type"),
            asn=ip2proxy_info.get("asn"),
            as_name=ip2proxy_info.get("as_name"),
            last_seen=ip2proxy_info.get("last_seen"),
            threat=ip2proxy_info.get("threat"),
            provider=ip2proxy_info.get("provider"),
        ),
        "IPLOGS": _provider_entry(
            "ok" if iplogs else "unavailable",
            error=iplogs_err,
            detected=iplogs_detected,
            label=iplogs_label,
            verdict=(iplogs or {}).get("verdict"),
            score=(iplogs or {}).get("score"),
            score_100=iplogs_score,
            is_vpn=(iplogs or {}).get("is_vpn"),
            is_proxy=(iplogs or {}).get("is_proxy"),
            is_tor=(iplogs or {}).get("is_tor"),
            is_relay=(iplogs or {}).get("is_relay"),
            is_hosting=(iplogs or {}).get("is_hosting"),
            is_crawler=(iplogs or {}).get("is_crawler"),
            is_satellite=(iplogs or {}).get("is_satellite"),
            proxy_type=(iplogs or {}).get("proxy_type"),
            mode=(iplogs or {}).get("mode"),
            probed=(iplogs or {}).get("probed"),
            fast=(iplogs or {}).get("fast") if iplogs else None,
            confidence=(iplogs or {}).get("confidence"),
            reputation=(iplogs or {}).get("reputation"),
            ip_info=iplogs_info or None,
            signals=(iplogs or {}).get("signals"),
            signal_count=(iplogs or {}).get("signal_count"),
            top_signal=(iplogs or {}).get("top_signal"),
            request_id=(iplogs or {}).get("request_id"),
            rate_limit_remaining=(iplogs or {}).get("rate_limit_remaining"),
        ),
        "WHOER": _provider_entry(
            "ok" if whoer or live else "unavailable",
            proxy=(whoer or {}).get("proxy"),
            anonymous_vpn=(whoer or {}).get("anonymous_vpn"),
            blacklisted=(whoer or {}).get("blacklisted"),
            isp_score=(whoer or {}).get("isp_score"),
            vpn_detected=(live or {}).get("detected"),
            mtu=mtu,
            live_detail=(live or {}).get("detail"),
            whoer_to_blacklisted=(live or {}).get("blacklisted"),
            whoer_to_blacklist_reasons=(live or {}).get("blacklist_reasons") or [],
            whoer_to_blacklist_detail=(live or {}).get("blacklist_detail"),
            error=whoer_err or live_err,
        ),
        "IPQS": _provider_entry(
            "ok" if ipqs else "unavailable",
            error=ipqs_err,
            configured=bool(_ipqs_api_key()),
            detected=ipqs_info.get("detected"),
            label=ipqs_info.get("label"),
            recent_abuse=ipqs_info.get("recent_abuse"),
            proxy=ipqs_info.get("proxy"),
            vpn=ipqs_info.get("vpn"),
            tor=ipqs_info.get("tor"),
            hosting=ipqs_info.get("hosting"),
            mobile=ipqs_info.get("mobile"),
            is_crawler=ipqs_info.get("is_crawler"),
            active_vpn=ipqs_info.get("active_vpn"),
            active_tor=ipqs_info.get("active_tor"),
            fraud_score=ipqs_info.get("fraud_score"),
            risk_score=ipqs_info.get("risk_score"),
            abuse_velocity=ipqs_info.get("abuse_velocity"),
            isp=ipqs_info.get("isp"),
            organization=ipqs_info.get("organization"),
            country_code=ipqs_info.get("country_code"),
            region=ipqs_info.get("region"),
            city=ipqs_info.get("city"),
            connection_type=ipqs_info.get("connection_type"),
            reputation=ipqs_info.get("reputation"),
        ),
    }

    # Every provider down while the proxy itself works -> still online,
    # but flagged so the UI can explain the empty score columns.
    if (
        not ipinfo and not scam and not ip2proxy and not iplogs
        and not whoer
    ):
        summary["providers_error"] = "All provider lookups failed for this exit IP."

    return {
        "status": "online",
        "summary": summary,
        "elapsed_ms": round((time.perf_counter() - started) * 1000),
    }
