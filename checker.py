"""Direct provider checker: Scamalytics + IP2Location + IPinfo.

Flow per proxy:
  1. Detect the proxy's exit IP by curling through the proxy (curl supports
     http/socks4/socks5 uniformly, which urllib does not).
  2. Run three direct (non-proxied) HTTPS lookups against the exit IP in
     parallel: ipinfo.io, scamalytics.com/ip/<ip>, and the IP2Location.io
     JSON API (keyed when IP2LOCATION_API_KEY is set, keyless otherwise),
     which supplies is_proxy, ASN and geo data (no PX12 fraud score).

This bypasses ipinfo.check.place (the IPQuality relay whose Cloudflare WAF
caused lite-mode partial results) entirely, and cuts per-proxy wall-clock
time from ~55-120s to a few seconds.
"""

import json
import os
import re
import subprocess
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

IP2LOCATION_API_URL = "https://api.ip2location.io/"

_USAGE_TYPE_LABELS = {
    "DCH": "Data Center",
    "ISP": "Residential",
    "RES": "Residential",
    "MOB": "Mobile",
    "EDU": "Education",
    "GOV": "Government",
    "ORG": "Business",
    "LIB": "Library",
    "CDN": "CDN",
}

# Usage-column fallback labels derived only from data other providers return.
_IPINFO_PRIVACY_USAGE = (
    ("vpn", "VPN"),
    ("tor", "Tor"),
    ("proxy", "Proxy"),
    ("relay", "Relay"),
    ("hosting", "Data Center"),
)
_IPINFO_AS_TYPE_USAGE = {
    "hosting": "Data Center",
    "isp": "ISP",
}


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


def _fetch(url, headers=None, allow_http_error=False):
    # curl bounds DNS, connection, TLS and the complete response body. urllib's
    # socket timeout does not bound DNS or a server slowly streaming its body.
    command = [
        "curl", "-sS", "--location", "--compressed",
        "--max-time", str(LOOKUP_TIMEOUT), "--user-agent", UA,
    ]
    if not allow_http_error:
        command.insert(2, "--fail")
    else:
        # Keep 4xx/5xx bodies (JSON APIs explain the failure there) and return
        # the final HTTP status alongside the body.
        command.extend(["--write-out", "\n%{http_code}"])
    for name, value in (headers or {"Accept": "*/*"}).items():
        command.extend(["--header", f"{name}: {value}"])
    completed = subprocess.run(
        command + [url], capture_output=True, timeout=LOOKUP_TIMEOUT + 2,
        check=False,
    )
    if completed.returncode:
        error = completed.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(sanitize_error(error or f"curl exit {completed.returncode}"))
    text = completed.stdout.decode("utf-8", errors="replace")
    if not allow_http_error:
        return text
    body, marker, status_text = text.rpartition("\n")
    if not marker:
        return text, 0
    try:
        status = int(status_text.strip())
    except ValueError:
        return text, 0
    return body, status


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
    html = _fetch(f"https://scamalytics.com/ip/{ip}")
    m = _SCAM_SCORE_RE.search(html)
    score = int(m.group(1)) if m else None
    m = _SCAM_RISK_RE.search(html)
    risk = m.group(1) if m else None
    if score is None and risk is None:
        raise ValueError("no fraud score found on Scamalytics page")
    return {"score": score, "risk": risk}


def _ip2location_api_key():
    return os.environ.get("IP2LOCATION_API_KEY", "").strip()


def _redact_ip2location(text, key):
    """Keep the API key and keyed query string out of error messages."""
    value = str(text or "")
    if key:
        value = value.replace(key, "***")
    return re.sub(r"(?i)(key=)[^&\s'\"\\]+", r"\1***", value)


def _lookup_ip2location(ip):
    """Look up the exit IP through the IP2Location.io JSON API.

    Uses IP2LOCATION_API_KEY when configured and falls back to keyless
    requests otherwise. The free API returns is_proxy/asn/geo but not the
    demo page's PX12 fields (fraud_score, proxy_type, threat); those stay
    None instead of being invented.
    """
    key = _ip2location_api_key()
    params = {"ip": ip}
    if key:
        params["key"] = key
    url = IP2LOCATION_API_URL + "?" + urllib.parse.urlencode(params)
    try:
        body, status = _fetch(
            url, headers={"Accept": "application/json"}, allow_http_error=True
        )
    except Exception as exc:
        raise ValueError(
            "IP2Location API request failed: "
            + _redact_ip2location(exc, key)
        ) from None

    payload = None
    if body:
        try:
            payload = json.loads(body)
        except (TypeError, ValueError):
            payload = None

    api_error = None
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        err = payload["error"]
        code = err.get("error_code")
        message = err.get("error_message") or err.get("message")
        parts = [p for p in (f"[{code}]" if code is not None else None, message) if p]
        api_error = _redact_ip2location(" ".join(str(p) for p in parts), key) or None

    if status != 200:
        detail = api_error or "no error detail returned"
        if status == 401:
            hint = "unauthorized - check IP2LOCATION_API_KEY"
        elif status == 403:
            hint = "forbidden - key/plan does not allow this request"
        elif status == 429:
            hint = "rate limit exceeded - try again later or configure IP2LOCATION_API_KEY"
        else:
            hint = "unexpected response"
        raise ValueError(f"IP2Location API HTTP {status}: {hint} ({detail})")

    if api_error:
        raise ValueError(f"IP2Location API error: {api_error}")
    if not isinstance(payload, dict):
        raise ValueError("IP2Location API returned invalid JSON")

    fields = {}

    is_proxy = payload.get("is_proxy")
    if isinstance(is_proxy, bool):
        fields["is_proxy"] = is_proxy
    elif isinstance(is_proxy, (int, float)) and is_proxy in (0, 1):
        fields["is_proxy"] = bool(is_proxy)

    asn = payload.get("asn")
    if asn not in (None, ""):
        asn_text = str(asn).strip()
        fields["asn"] = int(asn_text) if asn_text.isdigit() else asn_text

    as_name = payload.get("as")
    if isinstance(as_name, str) and as_name.strip():
        fields["isp"] = as_name.strip()
        fields["as_name"] = as_name.strip()

    for source, target in (
        ("country_code", "country_code"),
        ("country_name", "country"),
        ("region_name", "region"),
        ("city_name", "city"),
        ("zip_code", "postal_code"),
        ("time_zone", "timezone"),
    ):
        value = payload.get(source)
        if isinstance(value, str) and value.strip():
            fields[target] = value.strip()

    # PX12 fields are not part of this API response on the free plan. Keep
    # them explicitly None so callers only display what was actually returned.
    fields["fraud_score"] = None
    fields["proxy_type"] = None
    fields["usage_type"] = None
    fields["threat"] = None

    if not fields.get("is_proxy") and fields.get("asn") is None and not fields.get("isp"):
        raise ValueError("IP2Location API returned no usable IP data")
    return fields


# --- whoer ---

_WHOER_VPN_CELL_RE = re.compile(
    r"<strong>VPN</strong></td>\s*<td[^>]*>(.*?)</td>", re.IGNORECASE | re.DOTALL
)
_WHOER_MTU_RE = re.compile(r"\bMTU\s+(\d{2,5})\b", re.IGNORECASE)


def _bool_or_none(value):
    if isinstance(value, bool):
        return value
    if value in (0, 1):
        return bool(value)
    return None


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
    """whoer.to homepage fetched THROUGH the proxy: tunnel verdict + MTU.

    whoer.to derives MTU from the TCP handshake of the requesting connection,
    so the value only exists when the request actually travels via the proxy.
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
    return {
        "detected": detected,
        "mtu": int(mtu_match.group(1)) if mtu_match else None,
        "detail": cell,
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


def _ip_type(ip2):
    if not ip2:
        return None
    if ip2.get("is_proxy"):
        proxy_type = ip2.get("proxy_type")
        if proxy_type not in (None, "-", ""):
            return f"Proxy ({proxy_type})"
        return "Proxy"
    label = _USAGE_TYPE_LABELS.get((ip2.get("usage_type") or "").upper())
    return label or ip2.get("usage_type") or None


def _usage_fallback(ip2, ipinfo, whoer):
    """Return (source, label) for the Usage column from returned provider data."""
    label = _ip_type(ip2)
    if label:
        return "IP2LOCATION", label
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
    pool = ThreadPoolExecutor(max_workers=5)
    deadline = time.monotonic() + LOOKUP_HARD_CAP
    try:
        f_ipinfo = pool.submit(_safe, _lookup_ipinfo, exit_ip)
        f_scam = pool.submit(_safe, _lookup_scamalytics, exit_ip)
        f_ip2 = pool.submit(_safe, _lookup_ip2location, exit_ip)
        f_whoer = pool.submit(_safe, _lookup_whoer_ip, exit_ip)
        f_live = pool.submit(_safe, _whoer_live, proxy_url(proxy)) if proxy else None
        ipinfo, ipinfo_err = _await_lookup(f_ipinfo, deadline)
        scam, scam_err = _await_lookup(f_scam, deadline)
        ip2, ip2_err = _await_lookup(f_ip2, deadline)
        whoer, whoer_err = _await_lookup(f_whoer, deadline)
        live, live_err = _await_lookup(f_live, deadline) if f_live else (None, None)
    finally:
        # The underlying curl processes also have hard timeouts; a late lookup
        # must not hold the results page open while its subprocess exits.
        pool.shutdown(wait=False, cancel_futures=True)

    mtu = live.get("mtu") if live else None

    ip2_score = ip2.get("fraud_score") if ip2 else None
    ip2_proxy = ip2.get("is_proxy") if ip2 else None

    summary = {
        "ip": exit_ip,
        "asn": (ipinfo.get("asn") if ipinfo else None)
        or (f"AS{ip2['asn']}" if ip2 and ip2.get("asn") else None),
        "organization": (ipinfo.get("organization") if ipinfo else None)
        or (ip2.get("isp") if ip2 else None)
        or (ip2.get("as_name") if ip2 else None),
        "company": (ipinfo.get("company") if ipinfo else None)
        or (ip2.get("isp") if ip2 else None),
        "country": (ipinfo.get("country") if ipinfo else None)
        or (ip2.get("country") if ip2 else None),
        "country_code": (ipinfo.get("country_code") if ipinfo else None)
        or (ip2.get("country_code") if ip2 else None),
        "region": (ipinfo.get("region") if ipinfo else None)
        or (ip2.get("region") if ip2 else None),
        "city": (ipinfo.get("city") if ipinfo else None)
        or (ip2.get("city") if ip2 else None),
        "postal_code": (ipinfo.get("postal_code") if ipinfo else None)
        or (ip2.get("postal_code") if ip2 else None),
        "timezone": (ipinfo.get("timezone") if ipinfo else None)
        or (ip2.get("timezone") if ip2 else None),
        "hostname": ipinfo.get("hostname") if ipinfo else None,
        "as_type": ipinfo.get("as_type") if ipinfo else None,
        "as_domain": ipinfo.get("as_domain") if ipinfo else None,
        "as_route": ipinfo.get("as_route") if ipinfo else None,
        "abuse_email": ipinfo.get("abuse_email") if ipinfo else None,
        "ip_type": _ip_type(ip2),
    }

    if ipinfo:
        # Privacy / Anonymization / Anycast come from the ipinfo.io page blob.
        summary["privacy"] = ipinfo.get("privacy")
        summary["anonymization"] = ipinfo.get("anonymization")
        summary["anycast"] = ipinfo.get("anycast")

    summary["scores"] = {
        "SCAMALYTICS": scam.get("score") if scam else None,
        "IP2LOCATION": ip2_score,
    }
    summary["factors"] = {
        "proxy": {
            "SCAMALYTICS": (scam or {}).get("risk"),
            "IP2LOCATION": ip2_proxy,
        },
    }
    summary["ip2location"] = {
        "proxy_type": ip2.get("proxy_type") if ip2 else None,
        "usage_type": ip2.get("usage_type") if ip2 else None,
        "threat": ip2.get("threat") if ip2 else None,
        "domain": ip2.get("domain") if ip2 else None,
    }
    # The UI's usage column reads summary["usage"][<provider>] by priority.
    # IP2Location's API has no usage_type, so fall back to privacy/ASN/ISP
    # data that the other providers actually returned.
    usage_source, usage_label = _usage_fallback(ip2, ipinfo, whoer)
    if not summary["ip_type"] and usage_label:
        summary["ip_type"] = usage_label
    summary["usage"] = {usage_source: usage_label} if usage_source else {}
    summary["scamalytics_risk"] = (scam or {}).get("risk")
    summary["lite_mode"] = False
    summary["sources"] = "Scamalytics + IP2Location + IPinfo + Whoer (direct lookups, no relay)"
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
            score=(scam or {}).get("score"),
            risk=(scam or {}).get("risk"),
            error=scam_err,
        ),
        "IP2LOCATION": _provider_entry(
            "ok" if ip2 else "unavailable",
            score=ip2_score,
            proxy=ip2_proxy,
            proxy_type=ip2.get("proxy_type") if ip2 else None,
            usage_type=ip2.get("usage_type") if ip2 else None,
            error=ip2_err,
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
            error=whoer_err or live_err,
        ),
    }

    # Every provider down while the proxy itself works -> still online,
    # but flagged so the UI can explain the empty score columns.
    if not ipinfo and not scam and not ip2 and not whoer:
        summary["providers_error"] = "All provider lookups failed for this exit IP."

    return {
        "status": "online",
        "summary": summary,
        "elapsed_ms": round((time.perf_counter() - started) * 1000),
    }
