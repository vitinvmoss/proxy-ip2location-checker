import json
import pathlib
import unittest
from unittest.mock import patch

import checker


def _ip2proxy_page(rows):
    cells = "".join(
        f"<tr><td><strong>{label}</strong></td><td>{value}</td></tr>"
        for label, value in rows.items()
    )
    return (
        "<html><body><h2>IP2Proxy Proxy Detection Result</h2>"
        '<table class="table"><tbody>' + cells + "</tbody></table></body></html>"
    )


def _ip2proxy_rows(**overrides):
    rows = {
        "IP Address": "174.91.207.217",
        "Proxy Type": (
            'RES <small><a href="#proxytype">[click here for details]</a></small>'
        ),
        "Country Code": "CA",
        "Country Name": "Canada",
        "Region Name": "Quebec",
        "City Name": "Montreal",
        "ISP": "Bell Canada",
        "Domain": "bell.ca",
        "Usage Type": "(ISP) Fixed Line ISP",
        "ASN": "AS577",
        "AS": "Bell Canada",
        "Last Seen": "21 days ago",
        "Threat": "-",
        "Provider": "-",
        "Fraud Score": "40",
    }
    rows.update(overrides)
    return rows


IPLOGS_TOR_PAYLOAD = {
    "score": 0.95,
    "verdict": "vpn_detected",
    "is_vpn": True,
    "is_proxy": True,
    "is_tor": True,
    "is_relay": False,
    "is_hosting": False,
    "is_crawler": False,
    "is_satellite": False,
    "reputation": "greylist",
    "confidence": 0.55,
    "proxy_type": None,
    "mode": None,
    "probed": True,
    "request_id": "req_test",
    "signals": [
        {"type": "tor_exit", "weight": 0.95, "matched": True,
         "detail": "Published Tor exit relay"},
        {"type": "other", "weight": 0.1, "matched": True, "detail": "Minor"},
    ],
    "ip_info": {
        "ip": "171.25.193.25",
        "asn": "AS198093",
        "org": "Foreningen for digitala fri- och rattigheter",
        "country": "Sweden",
        "country_code": "SE",
        "city": "Stockholm",
        "type": "",
    },
}


class IP2ProxyTests(unittest.TestCase):
    def test_demo_table_maps_residential_proxy_fields(self):
        fields = checker._parse_ip2proxy_html(_ip2proxy_page(_ip2proxy_rows()))
        self.assertIs(fields["detected"], True)
        self.assertEqual(fields["label"], "Residential Proxy (40)")
        self.assertEqual(fields["proxy_type"], "RES")
        self.assertEqual(fields["proxy_type_label"], "Residential Proxy")
        self.assertEqual(fields["fraud_score"], 40)
        self.assertEqual(fields["ip"], "174.91.207.217")
        self.assertEqual(fields["asn"], "AS577")
        self.assertEqual(fields["as_name"], "Bell Canada")
        self.assertEqual(fields["isp"], "Bell Canada")
        self.assertEqual(fields["domain"], "bell.ca")
        self.assertEqual(fields["usage_type"], "(ISP) Fixed Line ISP")
        self.assertEqual(fields["country_code"], "CA")
        self.assertEqual(fields["country"], "Canada")
        self.assertEqual(fields["region"], "Quebec")
        self.assertEqual(fields["city"], "Montreal")
        self.assertEqual(fields["last_seen"], "21 days ago")
        self.assertNotIn("threat", fields)
        self.assertNotIn("provider", fields)

    def test_proxy_types_and_no_proxy_state(self):
        for code, score, label in (
            ("VPN", "90", "VPN (90)"),
            ("TOR", "100", "Tor (100)"),
            ("DCH", "0", "Data Center (0)"),
            ("PUB", "35", "Public Proxy (35)"),
        ):
            page = _ip2proxy_page(_ip2proxy_rows(**{
                "Proxy Type": code, "Fraud Score": score,
            }))
            fields = checker._parse_ip2proxy_html(page)
            self.assertIs(fields["detected"], True)
            self.assertEqual(fields["label"], label)
            self.assertEqual(fields["proxy_type"], code)

        clean = checker._parse_ip2proxy_html(_ip2proxy_page(_ip2proxy_rows(**{
            "Proxy Type": "No VPN or Proxy Detected",
            "Fraud Score": "0",
            "Last Seen": "-",
        })))
        self.assertIs(clean["detected"], False)
        self.assertEqual(clean["label"], "No")
        self.assertNotIn("proxy_type", clean)
        self.assertEqual(clean["fraud_score"], 0)
        self.assertNotIn("last_seen", clean)

    def test_unexpected_page_or_missing_result_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "unexpected page"):
            checker._parse_ip2proxy_html("<html><body>no table</body></html>")
        rows = _ip2proxy_rows()
        del rows["Proxy Type"]
        with self.assertRaisesRegex(ValueError, "no proxy result"):
            checker._parse_ip2proxy_html(_ip2proxy_page(rows))

    def test_lookup_uses_keyless_demo_url(self):
        captured = {}

        def fake_fetch(url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return _ip2proxy_page(_ip2proxy_rows()), 200

        with patch.object(checker, "_fetch", side_effect=fake_fetch):
            fields = checker._lookup_ip2proxy("174.91.207.217")
        self.assertEqual(
            captured["url"],
            "https://www.ip2proxy.com/demo?ip=174.91.207.217",
        )
        self.assertIn("text/html", captured["headers"]["Accept"])
        self.assertIs(captured["allow_http_error"], True)
        self.assertEqual(captured["user_agent"], checker.IP2PROXY_DEMO_UA)
        self.assertEqual(fields["label"], "Residential Proxy (40)")

        ipv6_page = _ip2proxy_page(_ip2proxy_rows(**{
            "IP Address": "2001:4860:4860::8888",
            "Proxy Type": "DCH",
            "Fraud Score": "3",
        }))
        with patch.object(checker, "_fetch", return_value=(ipv6_page, 200)) as fetch:
            checker._lookup_ip2proxy("2001:4860:4860::8888")
        self.assertIn(
            "ip=2001%3A4860%3A4860%3A%3A8888",
            fetch.call_args.args[0],
        )

    def test_http_errors_report_unavailable(self):
        for status, hint in (
            (429, "rate limit exceeded"),
            (403, "forbidden"),
            (500, "unexpected response"),
        ):
            with patch.object(checker, "_fetch", return_value=("error", status)):
                with self.assertRaises(ValueError) as ctx:
                    checker._lookup_ip2proxy("8.8.8.8")
            message = str(ctx.exception)
            self.assertIn(f"HTTP {status}", message)
            self.assertIn(hint, message)

    def test_request_error_is_wrapped(self):
        with patch.object(checker, "_fetch", side_effect=ValueError("timed out")):
            with self.assertRaisesRegex(
                ValueError, "ip2proxy.com demo request failed: timed out"
            ):
                checker._lookup_ip2proxy("8.8.8.8")


class IPLogsTests(unittest.TestCase):
    def test_tor_payload_maps_flags_score_signals_and_rate_limit(self):
        fields = checker._parse_iplogs_payload(
            IPLOGS_TOR_PAYLOAD, {"x-ratelimit-remaining": "1994"}
        )
        self.assertTrue(fields["detected"])
        self.assertEqual(fields["label"], "Tor (95)")
        self.assertEqual(fields["score"], 0.95)
        self.assertEqual(fields["score_100"], 95)
        self.assertIs(fields["is_tor"], True)
        self.assertIs(fields["fast"], False)
        self.assertEqual(fields["signal_count"], 2)
        self.assertIn("Published Tor exit relay", fields["top_signal"])
        self.assertEqual(fields["rate_limit_remaining"], 1994)
        self.assertEqual(fields["ip_info"]["country_code"], "SE")

    def test_fast_mode_is_marked_and_clean_baseline(self):
        fast = {
            "score": 0.0,
            "verdict": "clean",
            "is_vpn": False,
            "is_proxy": False,
            "is_tor": False,
            "is_relay": False,
            "is_hosting": True,
            "mode": "fast",
            "probed": False,
        }
        fields = checker._parse_iplogs_payload(fast)
        self.assertIs(fields["fast"], True)
        self.assertIs(fields["probed"], False)
        self.assertEqual(fields["label"], "Clean (0) · fast")
        self.assertIs(fields["detected"], False)
        self.assertEqual(fields["score_100"], 0)

    def test_relay_is_distinct_from_proxy_and_proxy_type_is_shown(self):
        relay = checker._parse_iplogs_payload({
            "verdict": "suspicious", "score": 0.4,
            "is_vpn": False, "is_proxy": False, "is_tor": False,
            "is_relay": True, "mode": "fast", "probed": False,
        })
        self.assertEqual(relay["label"], "Relay (40) · fast")
        proxy = checker._parse_iplogs_payload({
            "verdict": "vpn_detected", "score": 0.8,
            "is_vpn": False, "is_proxy": True, "is_tor": False,
            "is_relay": False, "proxy_type": "residential",
        })
        self.assertEqual(proxy["label"], "Proxy (residential, 80)")

    def test_iplogs_429_reports_unavailable(self):
        def fake_fetch(url, **kwargs):
            self.assertEqual(url, checker.IPLOGS_CHECK_URL)
            self.assertEqual(kwargs["method"], "POST")
            return json.dumps({"message": "Too Many Requests"}), 429, {
                "x-ratelimit-remaining": "0"}

        with patch.object(checker, "_fetch", side_effect=fake_fetch):
            with self.assertRaises(ValueError) as ctx:
                checker._lookup_iplogs("8.8.8.8")
        self.assertIn("iplogs.com API HTTP 429", str(ctx.exception))
        self.assertIn("Too Many Requests", str(ctx.exception))

    def test_invalid_json_reports_unavailable(self):
        with patch.object(checker, "_fetch", return_value=("<html>oops</html>", 200, {})):
            with self.assertRaisesRegex(ValueError, "invalid JSON"):
                checker._lookup_iplogs("8.8.8.8")


SCAMALYTICS_HTML = """
<html><body>
<div class="panel_title">Low Risk</div>
<div class="score">Fraud Score: 5</div>
<pre>"is_blacklisted_external": false</pre>
<table>
<tr><th class="title first" colspan="2">Operator</th></tr>
<tr><th>Hostname</th><td>bras-base-mtrlpq4381w-grc-27-174-91-207-217.dsl.bell.ca</td></tr>
<tr><th>ASN</th><td>577</td></tr>
<tr><th>ISP Name</th><td><a href="/ip/isp/bell-canada">Bell Canada</a></td></tr>
<tr><th>Organization Name</th><td>Sympatico HSE</td></tr>
<tr><th>Connection type</th><td>fttx</td></tr>
<tr><th class="title" colspan="2">Location</th></tr>
<tr><th>Country Name</th><td>Canada</td></tr>
<tr><th>Country Code</th><td>CA</td></tr>
<tr><th>State / Province</th><td>Quebec</td></tr>
<tr><th>City</th><td>Montreal</td></tr>
<tr><th class="title" colspan="2">Datacenter</th></tr>
<tr><td colspan="2" class="subtitle">Does the connecting device reside in a datacenter?</td></tr>
<tr><th>Datacenter</th><td>Unknown</td></tr>
<tr><th class="title" colspan="2">External Blacklists</th></tr>
<tr><td colspan="2" class="subtitle">Is this IP address blacklisted?</td></tr>
<tr><th>Firehol</th><td><div class="risk no">No</div></td></tr>
<tr><th>IP2ProxyLite</th><td><div class="risk no">No</div></td></tr>
<tr><th>IPsum</th><td><div class="risk no">No</div></td></tr>
<tr><th>Spamhaus</th><td><div class="risk no">No</div></td></tr>
<tr><th>X4Bnet Spambot</th><td><div class="risk no">No</div></td></tr>
<tr><th class="title" colspan="2">Proxies</th></tr>
<tr><th>Anonymizing VPN</th><td><div class="risk no">No</div></td></tr>
<tr><th>Tor Exit Node</th><td><div class="risk no">No</div></td></tr>
<tr><th>Server</th><td><div class="risk no">No</div></td></tr>
<tr><th>Public Proxy</th><td><div class="risk no">No</div></td></tr>
<tr><th>Web Proxy</th><td><div class="risk no">No</div></td></tr>
<tr><th>Search Engine Robot</th><td><div class="risk no">No</div></td></tr>
<tr><th class="title" colspan="2">Residential Proxy</th></tr>
<tr><td colspan="2" class="subtitle">Is this IP part of a residential proxy network?</td></tr>
<tr><th>Residential Proxy</th><td><div class="risk yes">Yes</div></td></tr>
<tr><th>Datacenter</th><td><div class="risk no">No</div></td></tr>
<tr><th>Last Proxy Provider</th><td>Databay residential</td></tr>
<tr><th>First Seen</th><td>2026-10-28T21:00:00Z</td></tr>
<tr><th>Last Seen</th><td>2026-12-21T07:00:00Z</td></tr>
<tr><th>Days Seen</th><td>50</td></tr>
<tr><th>Score</th><td>81</td></tr>
</table>
</body></html>
"""


def _rdap_payload(name, registrant, *, country=None, payload_type="ASSIGNMENT",
                  abuse_email="abuse@example.net", nested_registrant=None):
    entities = [
        {
            "handle": "REG-1",
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["fn", {}, "text", registrant]]],
            "entities": [
                {
                    "handle": "ABUSE-1",
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [
                        ["fn", {}, "text", "Abuse"],
                        ["email", {}, "text", abuse_email],
                    ]],
                }
            ],
        }
    ]
    if nested_registrant:
        entities[0]["entities"].append({
            "handle": "REG-2",
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["fn", {}, "text", nested_registrant]]],
        })
    return {
        "name": name,
        "handle": "NET-TEST",
        "type": payload_type,
        "country": country,
        "startAddress": "174.91.207.0",
        "endAddress": "174.91.207.255",
        "cidr0_cidrs": [{"v4prefix": "174.91.207.0", "length": 24}],
        "events": [
            {"eventAction": "registration", "eventDate": "2020-10-22T15:03:25-04:00"},
            {"eventAction": "last changed", "eventDate": "2025-12-02T16:07:40-05:00"},
        ],
        "entities": entities,
    }


class ScamalyticsTests(unittest.TestCase):
    def test_parses_residential_proxy_blacklists_and_neighborhood_context(self):
        fields = checker._parse_scamalytics_html(SCAMALYTICS_HTML)
        self.assertEqual(fields["score"], 5)
        self.assertEqual(fields["risk"], "Low")
        self.assertEqual(fields["isp"], "Bell Canada")
        self.assertEqual(fields["organization"], "Sympatico HSE")
        self.assertEqual(fields["connection_type"], "fttx")
        self.assertEqual(fields["country_code"], "CA")
        self.assertIs(fields["external_blacklists"]["Spamhaus"], False)
        self.assertIs(fields["is_blacklisted_external"], False)
        self.assertIs(fields["residential_proxy"], True)
        self.assertIs(fields["residential_datacenter"], False)
        self.assertEqual(fields["last_proxy_provider"], "Databay residential")
        self.assertEqual(fields["residential_score"], 81)
        self.assertEqual(fields["neighborhood_risk"], 5)
        self.assertEqual(fields["neighborhood_isp"], "Bell Canada")
        self.assertIs(fields["proxy_analysis"]["Tor Exit Node"], False)

    def test_blacklist_hit_and_invalid_page(self):
        page = SCAMALYTICS_HTML.replace(
            '<tr><th>Spamhaus</th><td><div class="risk no">No</div></td></tr>',
            '<tr><th>Spamhaus</th><td><div class="risk yes">Yes</div></td></tr>',
        )
        fields = checker._parse_scamalytics_html(page)
        self.assertIs(fields["external_blacklists"]["Spamhaus"], True)
        self.assertIs(fields["is_blacklisted_external"], True)
        with self.assertRaisesRegex(ValueError, "no fraud score"):
            checker._parse_scamalytics_html("<html>blocked</html>")


class WhoisTests(unittest.TestCase):
    def test_rdap_parses_assignments_and_prefers_full_registrant(self):
        fields = checker._parse_rdap(_rdap_payload(
            "HSE-DYNAMIC-1603393420-CA", "Sympatico HSE",
            nested_registrant="Bell Canada",
        ))
        self.assertEqual(fields["registrant"], "Sympatico HSE")
        self.assertIn("Bell Canada", fields["registrants"])
        self.assertEqual(fields["cidr"], "174.91.207.0/24")
        self.assertEqual(fields["range"], "174.91.207.0 - 174.91.207.255")
        self.assertEqual(fields["network_type"], "ISP / Broadband")
        self.assertEqual(fields["abuse_email"], "abuse@example.net")
        self.assertEqual(fields["registered"], "2020-10-22T15:03:25-04:00")
        self.assertEqual(fields["last_changed"], "2025-12-02T16:07:40-05:00")

    def test_rdap_tor_network_and_country(self):
        fields = checker._parse_rdap(_rdap_payload(
            "SE-TORNET", "DFRI-MNT", country="SE", payload_type="ASSIGNED PI",
            nested_registrant="Foreningen for digitala fri- och rattigheter",
        ))
        self.assertEqual(fields["registrant"], "Foreningen for digitala fri- och rattigheter")
        self.assertEqual(fields["country_code"], "SE")
        self.assertEqual(fields["network_type"], "Tor")

    def test_lookup_uses_rdap_and_reports_http_errors(self):
        captured = {}

        def fake_fetch(url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return json.dumps(_rdap_payload("HSE-DYNAMIC", "Sympatico HSE")), 200

        with patch.object(checker, "_fetch", side_effect=fake_fetch):
            fields = checker._lookup_whois("174.91.207.217")
        self.assertEqual(captured["url"], "https://rdap.org/ip/174.91.207.217")
        self.assertIn("application/rdap+json", captured["headers"]["Accept"])
        self.assertIs(captured["allow_http_error"], True)
        self.assertEqual(fields["registrant"], "Sympatico HSE")

        with patch.object(checker, "_fetch", return_value=("rate limited", 429)):
            with self.assertRaisesRegex(ValueError, "rdap.org HTTP 429: rate limit"):
                checker._lookup_whois("8.8.8.8")
        with patch.object(checker, "_fetch", return_value=("not json", 200)):
            with self.assertRaisesRegex(ValueError, "invalid JSON"):
                checker._lookup_whois("8.8.8.8")


class IPQSTests(unittest.TestCase):
    def test_payload_maps_recent_abuse_and_proxy_tags(self):
        fields = checker._parse_ipqs_payload({
            "success": True,
            "recent_abuse": True,
            "proxy": True,
            "vpn": False,
            "tor": False,
            "hosting": False,
            "fraud_score": 91,
            "ISP": "Example ISP",
            "country_code": "US",
        })
        self.assertIs(fields["recent_abuse"], True)
        self.assertIs(fields["proxy"], True)
        self.assertIs(fields["detected"], True)
        self.assertEqual(fields["fraud_score"], 91)
        self.assertEqual(fields["isp"], "Example ISP")
        self.assertEqual(fields["label"], "Recent abuse (91)")

    def test_payload_error_is_reported(self):
        with self.assertRaisesRegex(ValueError, "Invalid key"):
            checker._parse_ipqs_payload({"success": False, "message": "Invalid key"})

    def test_key_required_and_redacted(self):
        with patch.dict("os.environ", {"IPQS_API_KEY": ""}, clear=False):
            with self.assertRaisesRegex(ValueError, "IPQS_API_KEY not configured"):
                checker._lookup_ipqs("8.8.8.8")

        key = "very-secret-key"
        with patch.dict("os.environ", {"IPQS_API_KEY": key}, clear=False):
            with patch.object(
                checker, "_fetch",
                side_effect=ValueError(f"curl failed for https://ipqualityscore.com/api/json/ip/{key}/8.8.8.8"),
            ):
                with self.assertRaises(ValueError) as ctx:
                    checker._lookup_ipqs("8.8.8.8")
        self.assertNotIn(key, str(ctx.exception))

    def test_lookup_uses_key_path_and_parses_json(self):
        key = "test-key"
        captured = {}

        def fake_fetch(url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return json.dumps({
                "success": True,
                "recent_abuse": False,
                "proxy": False,
                "vpn": False,
                "tor": False,
                "hosting": False,
                "fraud_score": 10,
            }), 200

        with patch.dict("os.environ", {"IPQS_API_KEY": key}, clear=False), \
                patch.object(checker, "_fetch", side_effect=fake_fetch):
            fields = checker._lookup_ipqs("8.8.8.8")
        self.assertIn(f"/{key}/8.8.8.8", captured["url"])
        self.assertIn("strictness=1", captured["url"])
        self.assertIs(captured["allow_http_error"], True)
        self.assertIs(fields["recent_abuse"], False)


class NetworkAndRedFlagTests(unittest.TestCase):
    def _bell_data(self):
        ipinfo = {
            "country_code": "CA",
            "as_type": "isp",
            "privacy": {"vpn": False, "proxy": False, "tor": False,
                        "relay": False, "hosting": False},
            "anonymization": {"residential_proxy": False},
        }
        ip2proxy = {
            "country_code": "CA", "proxy_type": "RES",
            "proxy_type_label": "Residential Proxy", "fraud_score": 40,
            "detected": True, "label": "Residential Proxy (40)",
            "usage_type": "(ISP) Fixed Line ISP", "isp": "Bell Canada",
        }
        scam = {
            "score": 5, "risk": "Low", "country_code": "CA", "isp": "Bell Canada",
            "connection_type": "fttx", "residential_proxy": True,
            "last_proxy_provider": "Databay residential", "residential_score": 81,
            "datacenter": False, "residential_datacenter": False,
            "external_blacklists": {"Spamhaus": False, "Firehol": False},
            "proxy_analysis": {"Server": False, "Tor Exit Node": False},
        }
        iplogs = {
            "detected": False, "is_hosting": False,
            "ip_info": {"country_code": "CA", "type": "ISP", "org": "Bell Canada"},
        }
        whois = {
            "registrant": "Sympatico HSE", "name": "HSE-DYNAMIC",
            "country_code": None, "network_type": "ISP / Broadband",
        }
        return ipinfo, scam, ip2proxy, iplogs, whois

    def test_isp_network_with_residential_proxy_flag(self):
        ipinfo, scam, ip2proxy, iplogs, whois = self._bell_data()
        network = checker._network_verification(
            whois, ipinfo, scam, ip2proxy, iplogs, {}
        )
        self.assertEqual(network["network_class"], "ISP / Broadband")
        self.assertIs(network["looks_like_isp"], True)
        self.assertIs(network["country_match"], True)
        self.assertIs(network["residential_proxy"], True)
        self.assertIs(network["disguised_datacenter"], False)
        flags = checker._build_red_flags(
            ipinfo, scam, ip2proxy, iplogs, {}, {}, whois, network
        )
        labels = [flag["label"] for flag in flags]
        self.assertIn("Residential Proxy (40)", labels)
        self.assertIn("Residential proxy (Databay residential, score 81)", labels)
        self.assertNotIn("Country mismatch", " ".join(labels))

    def test_hosting_network_and_country_mismatch(self):
        ipinfo = {
            "country_code": "US", "as_type": "hosting",
            "privacy": {"hosting": True},
            "anonymization": {"residential_proxy": False},
        }
        ip2proxy = {
            "country_code": "US", "proxy_type": "DCH",
            "proxy_type_label": "Data Center", "fraud_score": 0,
            "detected": True, "label": "Data Center (0)",
            "usage_type": "(DCH) Data Center/Web Hosting/Transit",
        }
        scam = {
            "score": 0, "risk": "Low", "country_code": "US",
            "datacenter": True, "residential_datacenter": False,
            "external_blacklists": {}, "proxy_analysis": {},
        }
        iplogs = {
            "detected": False, "is_hosting": True,
            "ip_info": {"country_code": "US", "type": "datacenter"},
        }
        whois = {
            "registrant": "Some Hosting LLC", "name": "HOST-NET",
            "country_code": "SE", "network_type": "Hosting / Data Center",
        }
        network = checker._network_verification(
            whois, ipinfo, scam, ip2proxy, iplogs, {}
        )
        self.assertEqual(network["network_class"], "Hosting / Data Center")
        self.assertIs(network["looks_like_isp"], False)
        self.assertIs(network["country_match"], False)
        flags = checker._build_red_flags(
            ipinfo, scam, ip2proxy, iplogs, {}, {}, whois, network
        )
        keys = [flag["key"] for flag in flags]
        self.assertIn("whois_hosting", keys)
        self.assertIn("country_mismatch", keys)

    def test_hosting_and_residential_conflict_is_flagged(self):
        ipinfo = {
            "country_code": "US", "as_type": "hosting",
            "privacy": {"hosting": True},
            "anonymization": {"residential_proxy": False},
        }
        scam = {
            "score": 0, "risk": "Low", "country_code": "US",
            "residential_proxy": True, "residential_score": 90,
            "external_blacklists": {}, "proxy_analysis": {},
        }
        ip2proxy = {"country_code": "US"}
        iplogs = {"ip_info": {"country_code": "US"}}
        whois = {
            "registrant": "Cloud Hosting Inc", "name": "CLOUD-NET",
            "country_code": "US", "network_type": "Hosting / Data Center",
        }
        network = checker._network_verification(
            whois, ipinfo, scam, ip2proxy, iplogs, {}
        )
        self.assertIs(network["disguised_datacenter"], True)
        flags = checker._build_red_flags(
            ipinfo, scam, ip2proxy, iplogs, {}, {}, whois, network
        )
        self.assertIn("network_conflict", [flag["key"] for flag in flags])

    def test_ipqs_recent_abuse_becomes_a_red_flag(self):
        network = {"country_match": None, "country_codes": {}, "disguised_datacenter": False}
        flags = checker._build_red_flags(
            {}, {}, {}, {}, {}, {
                "recent_abuse": True, "fraud_score": 91,
            }, {}, network,
        )
        keys = [flag["key"] for flag in flags]
        self.assertIn("ipqs_recent_abuse", keys)
        self.assertIn("ipqs_fraud", keys)


class UsageAndSummaryTests(unittest.TestCase):
    def test_usage_fallback_priority(self):
        iplogs = {"proxy_type": "residential", "is_vpn": True}
        ip2proxy = {"proxy_type": "RES", "isp": "Bell Canada"}
        ipinfo = {"privacy": {"hosting": True}}
        self.assertEqual(
            checker._usage_fallback(ip2proxy, iplogs, ipinfo, {}),
            ("IPLOGS", "Residential Proxy"),
        )
        self.assertEqual(
            checker._usage_fallback({"proxy_type": "TOR"}, None, ipinfo, {}),
            ("IP2PROXY", "Tor"),
        )
        self.assertEqual(
            checker._usage_fallback({"isp": "Bell Canada"}, None, ipinfo, {}),
            ("IP2PROXY", "ISP: Bell Canada"),
        )
        self.assertEqual(
            checker._usage_fallback(None, None, ipinfo, {}),
            ("IPinfo", "Data Center"),
        )
        self.assertEqual(
            checker._usage_fallback(None, None, None, None),
            (None, None),
        )

    def test_summary_replaces_ip2location_with_ip2proxy_and_iplogs(self):
        ipinfo = {
            "asn": "AS15169",
            "organization": "Google LLC",
            "company": "Google LLC",
            "country": "United States",
            "country_code": "US",
            "region": "California",
            "city": "Mountain View",
            "postal_code": "94043",
            "timezone": "America/Los_Angeles",
            "privacy": {"vpn": False},
            "anonymization": {"residential_proxy": False},
            "anycast": False,
        }
        ip2proxy = {
            "proxy_type": "RES",
            "proxy_type_label": "Residential Proxy",
            "fraud_score": 40,
            "detected": True,
            "label": "Residential Proxy (40)",
            "asn": "AS15169",
            "isp": "Google LLC",
            "as_name": "Google LLC",
            "domain": "google.com",
            "country": "United States",
            "country_code": "US",
            "region": "California",
            "city": "Mountain View",
        }
        iplogs = {
            "verdict": "vpn_detected", "score": 0.8, "score_100": 80,
            "detected": True, "label": "VPN (residential, 80)",
            "proxy_type": "residential", "is_vpn": True,
            "fast": False, "mode": None, "probed": True,
            "ip_info": {"asn": "AS15169", "org": "Google LLC",
                        "country": "United States", "country_code": "US",
                        "city": "Mountain View"},
        }
        whois = {
            "name": "TEST-NET", "handle": "NET-TEST", "type": "ASSIGNMENT",
            "registrant": "Test ISP", "organization": "Test ISP",
            "registrants": ["Test ISP"], "country_code": "US",
            "range": "8.8.8.0 - 8.8.8.255", "cidr": "8.8.8.0/24",
            "registered": "2020-10-22T15:03:25-04:00",
            "last_changed": "2025-12-02T16:07:40-05:00",
            "network_type": "ISP / Broadband",
            "abuse_email": "abuse@example.net",
            "abuse_emails": ["abuse@example.net"],
        }
        with patch.object(checker, "_lookup_ipinfo", return_value=ipinfo), \
                patch.object(checker, "_lookup_scamalytics", return_value={"score": 12, "risk": "Low"}), \
                patch.object(checker, "_lookup_ip2proxy", return_value=ip2proxy), \
                patch.object(checker, "_lookup_iplogs", return_value=iplogs), \
                patch.object(checker, "_lookup_whoer_ip", return_value={"proxy": False}), \
                patch.object(checker, "_lookup_whois", return_value=whois), \
                patch.object(checker, "_lookup_ipqs", side_effect=ValueError("IPQS_API_KEY not configured")):
            result = checker.check_proxy("8.8.8.8")
        summary = result["summary"]
        providers = summary["providers"]
        self.assertNotIn("IP2LOCATION", providers)
        self.assertNotIn("VPNAPI", providers)
        self.assertEqual(providers["IP2PROXY"]["status"], "ok")
        self.assertEqual(providers["IP2PROXY"]["label"], "Residential Proxy (40)")
        self.assertEqual(providers["IP2PROXY"]["fraud_score"], 40)
        self.assertEqual(providers["IPLOGS"]["status"], "ok")
        self.assertEqual(providers["IPLOGS"]["label"], "VPN (residential, 80)")
        self.assertEqual(summary["scores"]["IPLOGS"], 80)
        self.assertNotIn("IP2LOCATION", summary["scores"])
        self.assertEqual(summary["usage"], {"IPLOGS": "Residential Proxy"})
        self.assertEqual(summary["ip_type"], "Residential Proxy")
        self.assertIn("IP2PROXY", summary["factors"]["proxy"])
        self.assertNotIn("VPNAPI", summary["factors"]["proxy"])
        self.assertIn("IPLOGS", summary["factors"]["proxy"])
        self.assertIs(summary["ip2proxy"]["detected"], True)
        self.assertEqual(summary["ip2proxy"]["label"], "Residential Proxy (40)")
        self.assertEqual(providers["WHOIS"]["status"], "ok")
        self.assertEqual(providers["WHOIS"]["registrant"], "Test ISP")
        self.assertEqual(summary["whois"]["registrant"], "Test ISP")
        self.assertEqual(summary["network"]["network_class"], "ISP / Broadband")
        self.assertIs(summary["network"]["country_match"], True)
        self.assertEqual(providers["IPQS"]["status"], "unavailable")
        self.assertIn("IPQS_API_KEY not configured", providers["IPQS"]["error"])
        self.assertIn("IPQS_API_KEY not configured", summary["red_flags_note"])
        self.assertIn(
            "ip2proxy_detected",
            [flag["key"] for flag in summary["red_flags"]],
        )
        self.assertIn("IP2Proxy", summary["sources"])
        self.assertIn("RDAP/WHOIS", summary["sources"])
        self.assertNotIn("VPNAPI", summary["sources"])
        self.assertNotIn("ip2location", summary)
        self.assertNotIn("vpnapi", summary)


class TemplateTests(unittest.TestCase):
    def test_template_has_ip2proxy_and_iplogs_and_no_vpnapi_or_ip2location(self):
        html = (pathlib.Path(__file__).resolve().parents[1]
                / "templates" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<th title="IP2Proxy', html)
        self.assertIn("ip2proxy.com", html)
        self.assertIn("IP2PROXY", html)
        self.assertIn("IP2Proxy", html)
        self.assertIn("<th title=\"iplogs.com", html)
        self.assertIn("IPLogs", html)
        self.assertIn("WHOIS", html)
        self.assertIn("Red Flags", html)
        self.assertIn("rdap.org", html)
        self.assertIn("IPQS", html)
        self.assertNotIn("VPNAPI", html)
        self.assertNotIn("vpnapi", html)
        self.assertNotIn("IP2Location", html)
        self.assertNotIn("IP2LOCATION", html)


if __name__ == "__main__":
    unittest.main()
