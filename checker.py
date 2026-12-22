"""Direct provider checker: Scamalytics + IP2Proxy + IPLogs + IPinfo.

Flow per proxy:
  1. Detect the proxy's exit IP by curling through the proxy (curl supports
     http/socks4/socks5 uniformly, which urllib does not).
  2. Run direct (non-proxied) HTTPS lookups against the exit IP in
     parallel: ipinfo.io, scamalytics.com/ip/<ip>, ip2proxy.com's keyless
     PX12 demo page, iplogs.com's keyless /v1/check probe API, and whoer.com.

This bypasses ipinfo.check.place (the IPQuality relay whose Cloudflare WAF
caused lite-mode partial results) entirely, and cuts per-proxy wall-clock
time from ~55-120s to a few seconds.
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
    html = _fetch(f"https://scamalytics.com/ip/{ip}")
    m = _SCAM_SCORE_RE.search(html)
    score = int(m.group(1)) if m else None
    m = _SCAM_RISK_RE.search(html)
    risk = m.group(1) if m else None
    if score is None and risk is None:
        raise ValueError("no fraud score found on Scamalytics page")
    return {"score": score, "risk": risk}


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
    pool = ThreadPoolExecutor(max_workers=6)
    deadline = time.monotonic() + LOOKUP_HARD_CAP
    try:
        f_ipinfo = pool.submit(_safe, _lookup_ipinfo, exit_ip)
        f_scam = pool.submit(_safe, _lookup_scamalytics, exit_ip)
        f_ip2proxy = pool.submit(_safe, _lookup_ip2proxy, exit_ip)
        f_iplogs = pool.submit(_safe, _lookup_iplogs, exit_ip)
        f_whoer = pool.submit(_safe, _lookup_whoer_ip, exit_ip)
        f_live = pool.submit(_safe, _whoer_live, proxy_url(proxy)) if proxy else None
        ipinfo, ipinfo_err = _await_lookup(f_ipinfo, deadline)
        scam, scam_err = _await_lookup(f_scam, deadline)
        ip2proxy, ip2proxy_err = _await_lookup(f_ip2proxy, deadline)
        iplogs, iplogs_err = _await_lookup(f_iplogs, deadline)
        whoer, whoer_err = _await_lookup(f_whoer, deadline)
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

    summary = {
        "ip": exit_ip,
        "asn": (ipinfo.get("asn") if ipinfo else None)
        or iplogs_info.get("asn")
        or ip2proxy_info.get("asn"),
        "organization": (ipinfo.get("organization") if ipinfo else None)
        or iplogs_info.get("org")
        or ip2proxy_info.get("isp")
        or ip2proxy_info.get("as_name")
        or ((whoer or {}).get("isp")),
        "company": (ipinfo.get("company") if ipinfo else None)
        or iplogs_info.get("org")
        or ip2proxy_info.get("isp")
        or ip2proxy_info.get("as_name"),
        "country": (ipinfo.get("country") if ipinfo else None)
        or ip2proxy_info.get("country")
        or iplogs_info.get("country"),
        "country_code": (ipinfo.get("country_code") if ipinfo else None)
        or ip2proxy_info.get("country_code")
        or iplogs_info.get("country_code"),
        "region": (ipinfo.get("region") if ipinfo else None)
        or ip2proxy_info.get("region"),
        "city": (ipinfo.get("city") if ipinfo else None)
        or ip2proxy_info.get("city")
        or iplogs_info.get("city"),
        "postal_code": ipinfo.get("postal_code") if ipinfo else None,
        "timezone": ipinfo.get("timezone") if ipinfo else None,
        "hostname": ipinfo.get("hostname") if ipinfo else None,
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
    summary["scamalytics_risk"] = (scam or {}).get("risk")
    summary["lite_mode"] = False
    summary["sources"] = "Scamalytics + IP2Proxy + IPLogs + IPinfo + Whoer (direct lookups, no relay)"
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
            error=whoer_err or live_err,
        ),
    }

    # Every provider down while the proxy itself works -> still online,
    # but flagged so the UI can explain the empty score columns.
    if not ipinfo and not scam and not ip2proxy and not iplogs and not whoer:
        summary["providers_error"] = "All provider lookups failed for this exit IP."

    return {
        "status": "online",
        "summary": summary,
        "elapsed_ms": round((time.perf_counter() - started) * 1000),
    }
