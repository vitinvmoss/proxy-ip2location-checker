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


WHOER_TO_HTML = """
<table>
<tr><td><strong>VPN</strong></td><td>No - PPPoE (MTU 1492)</td></tr>
<tr><td><abbr title="Blackhole list entry at spamhaus.org"><strong>Black listed</strong></abbr></td><td><span class='alarm'><a ref="nofollow" id="blacklist" target="_blank" href="https://www.spamhaus.org/query/ip/102.88.168.188">Yes</a></span> (<abbr>unauthenticated SMTP / Illegal exploits</abbr>)</td></tr>
</table>
"""

WHOER_TO_CLEAN_HTML = """
<table>
<tr><td><strong>VPN</strong></td><td>No - PPPoE (MTU 1492)</td></tr>
<tr><td><abbr title="Blackhole list entry at spamhaus.org"><strong>Blacklisted</strong></abbr></td><td>No</td></tr>
</table>
"""


class WhoerToTests(unittest.TestCase):
    def test_parses_blacklist_yes_and_reasons(self):
        captured = {}

        def fake_curl(*args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            return WHOER_TO_HTML, None

        with patch.object(checker, "_curl_through_proxy", side_effect=fake_curl):
            live = checker._whoer_live("http://proxy.example:8080")
        self.assertIs(live["detected"], False)
        self.assertEqual(live["mtu"], 1492)
        self.assertEqual(live["detail"], "No - PPPoE (MTU 1492)")
        self.assertIs(live["blacklisted"], True)
        self.assertEqual(
            live["blacklist_reasons"],
            ["unauthenticated SMTP / Illegal exploits"],
        )
        self.assertIn("unauthenticated SMTP", live["blacklist_detail"])
        self.assertIn("https://whoer.to/", captured["args"])

    def test_parses_clean_blacklist(self):
        with patch.object(
            checker, "_curl_through_proxy", return_value=(WHOER_TO_CLEAN_HTML, None)
        ):
            live = checker._whoer_live("http://proxy.example:8080")
        self.assertIs(live["blacklisted"], False)
        self.assertEqual(live["blacklist_reasons"], [])
        self.assertEqual(live["blacklist_detail"], "No")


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

    def test_key_missing_falls_back_to_web_lookup(self):
        with patch.dict("os.environ", {"IPQS_API_KEY": ""}, clear=False), \
                patch.object(checker, "_lookup_ipqs_web",
                             side_effect=ValueError("blocked by Cloudflare")):
            with self.assertRaisesRegex(
                ValueError,
                "IPQS_API_KEY not configured.*web lookup.*blocked by Cloudflare",
            ):
                checker._lookup_ipqs("8.8.8.8")

    def test_api_error_falls_back_to_web_lookup(self):
        key = "test-key"

        def fake_fetch(url, **kwargs):
            if "/free/json/ip/" in url:
                return json.dumps({
                    "success": True,
                    "proxy": {
                        "recent_abuse": True,
                        "proxy": False,
                        "vpn": True,
                        "tor": False,
                        "fraud_score": 88,
                        "ISP": "Example ISP",
                    },
                }), 200
            return json.dumps({
                "success": False,
                "message": "You have insufficient credits to make this query.",
            }), 200

        with patch.dict("os.environ", {"IPQS_API_KEY": key}, clear=False), \
                patch.object(checker, "_fetch", side_effect=fake_fetch):
            fields = checker._lookup_ipqs("8.8.8.8")
        self.assertIs(fields["recent_abuse"], True)
        self.assertIs(fields["vpn"], True)
        self.assertEqual(fields["isp"], "Example ISP")

    def test_api_key_is_redacted_from_combined_failure(self):
        key = "very-secret-key"
        with patch.dict("os.environ", {"IPQS_API_KEY": key}, clear=False), \
                patch.object(
                    checker, "_fetch",
                    side_effect=ValueError(
                        f"curl failed for https://ipqualityscore.com/api/json/ip/{key}/8.8.8.8"
                    ),
                ):
            with self.assertRaises(ValueError) as ctx:
                checker._lookup_ipqs("8.8.8.8")
        self.assertNotIn(key, str(ctx.exception))

    def test_web_payload_maps_nested_proxy_fields(self):
        captured = {}
        web_payload = {
            "success": True,
            "proxy": {
                "recent_abuse": True,
                "proxy": False,
                "vpn": True,
                "tor": False,
                "fraud_score": 80,
                "isp": "Example ISP",
                "country_code": "US",
                "is_crawler": False,
            },
        }

        def fake_fetch(url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return json.dumps(web_payload), 200

        with patch.object(checker, "_fetch", side_effect=fake_fetch):
            fields = checker._lookup_ipqs_web("8.8.8.8")
        self.assertIn("/free/json/ip/8.8.8.8", captured["url"])
        self.assertEqual(captured["method"], "POST")
        self.assertIs(fields["recent_abuse"], True)
        self.assertIs(fields["vpn"], True)
        self.assertEqual(fields["isp"], "Example ISP")
        self.assertEqual(fields["label"], "Recent abuse (80)")

    def test_web_lookup_reports_cloudflare_block(self):
        with patch.object(
            checker, "_fetch",
            return_value=("<title>Just a moment...</title>", 403),
        ):
            with self.assertRaisesRegex(ValueError, "blocked by Cloudflare"):
                checker._lookup_ipqs_web("8.8.8.8")

    def test_web_lookup_prefers_json_error_over_marketing_message(self):
        payload = {
            "message": "Free lookups provided by IPQS.com - Get a free account",
            "success": False,
            "error": "Please reload the page and try again.",
        }
        with patch.object(
            checker, "_fetch",
            return_value=(json.dumps(payload), 403),
        ):
            with self.assertRaisesRegex(
                ValueError, "HTTP 403: Please reload the page and try again."
            ):
                checker._lookup_ipqs_web("8.8.8.8")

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
        return ipinfo, scam, ip2proxy, iplogs

    def test_isp_network_with_grouped_residential_proxy_flag(self):
        ipinfo, scam, ip2proxy, iplogs = self._bell_data()
        network = checker._network_verification(ipinfo, scam, ip2proxy, iplogs, {})
        self.assertEqual(network["network_class"], "ISP / Broadband")
        self.assertIs(network["looks_like_isp"], True)
        self.assertIs(network["country_match"], True)
        self.assertIs(network["residential_proxy"], True)
        self.assertIs(network["disguised_datacenter"], False)
        flags = checker._build_red_flags(
            ipinfo, scam, ip2proxy, iplogs, {}, {}, network
        )
        self.assertEqual([flag["key"] for flag in flags], ["residential_proxy"])
        flag = flags[0]
        self.assertEqual(flag["source"], "IP2PROXY + SCAMALYTICS")
        self.assertIn("IP2Proxy: Residential Proxy (40)", flag["label"])
        self.assertIn("Scamalytics: Databay residential (score 81)", flag["label"])
        self.assertNotIn("Country mismatch", flag["label"])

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
            "ip_info": {"country_code": "SE", "type": "datacenter"},
        }
        network = checker._network_verification(ipinfo, scam, ip2proxy, iplogs, {})
        self.assertEqual(network["network_class"], "Hosting / Data Center")
        self.assertIs(network["looks_like_isp"], False)
        self.assertIs(network["country_match"], False)
        flags = checker._build_red_flags(
            ipinfo, scam, ip2proxy, iplogs, {}, {}, network
        )
        keys = [flag["key"] for flag in flags]
        self.assertEqual(keys, ["hosting", "country_mismatch"])
        self.assertEqual(flags[0]["source"], "IP2PROXY + SCAMALYTICS + IPinfo + IPLOGS")
        self.assertIn("Scamalytics: datacenter", flags[0]["label"])
        self.assertIn("IPinfo=US", flags[1]["label"])
        self.assertIn("IPLOGS=SE", flags[1]["label"])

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
        network = checker._network_verification(ipinfo, scam, ip2proxy, iplogs, {})
        self.assertIs(network["disguised_datacenter"], True)
        flags = checker._build_red_flags(
            ipinfo, scam, ip2proxy, iplogs, {}, {}, network
        )
        self.assertEqual(
            [flag["key"] for flag in flags],
            ["residential_proxy", "hosting", "network_conflict"],
        )

    def test_ipqs_recent_abuse_becomes_one_grouped_red_flag(self):
        network = {"country_match": None, "country_codes": {}, "disguised_datacenter": False}
        flags = checker._build_red_flags(
            {}, {}, {}, {}, {}, {"recent_abuse": True, "fraud_score": 91}, network
        )
        self.assertEqual([flag["key"] for flag in flags], ["recent_abuse"])
        self.assertIn("recent_abuse=true", flags[0]["label"])
        self.assertIn("fraud score 91", flags[0]["label"])

    def test_tor_suppresses_duplicate_hosting_flag(self):
        ipinfo = {
            "country_code": "SE", "as_type": "hosting",
            "privacy": {"tor": True, "hosting": True},
            "anonymization": {"residential_proxy": False},
        }
        scam = {
            "score": 33, "risk": "Medium", "country_code": "SE",
            "datacenter": True, "external_blacklists": {"Firehol": True},
            "residential_proxy": True, "last_proxy_provider": "Tor exit nodes",
            "residential_score": 100,
            "proxy_analysis": {"Tor Exit Node": True},
        }
        ip2proxy = {
            "country_code": "SE", "proxy_type": "TOR",
            "proxy_type_label": "Tor", "fraud_score": 100,
            "detected": True, "label": "Tor (100)",
        }
        iplogs = {
            "ip_info": {"country_code": "SE"}, "is_tor": True,
            "is_vpn": True, "is_proxy": True,
        }
        network = checker._network_verification(ipinfo, scam, ip2proxy, iplogs, {})
        flags = checker._build_red_flags(
            ipinfo, scam, ip2proxy, iplogs, {"proxy": True}, {}, network
        )
        self.assertEqual(
            [flag["key"] for flag in flags],
            ["tor", "blacklist", "risk_score"],
        )
        self.assertNotIn("hosting", [flag["key"] for flag in flags])
        self.assertNotIn("residential_proxy", [flag["key"] for flag in flags])
        self.assertNotIn("vpn_proxy", [flag["key"] for flag in flags])


class PrimaryVerdictTests(unittest.TestCase):
    def _clean_inputs(self):
        return {
            "ipinfo": {
                "privacy": {
                    "vpn": False, "proxy": False, "tor": False,
                    "relay": False, "hosting": False,
                },
                "anonymization": {"residential_proxy": False},
            },
            "scam": {"score": 14, "risk": "Low"},
            "ip2proxy": {"detected": False, "label": "No"},
            "whoer": {"proxy": False, "risk_score": 0},
            "live": {
                "detected": False,
                "detail": "No - PPPoE (MTU 1492)",
                "blacklisted": False,
                "blacklist_reasons": [],
            },
        }

    def _verdict(self, data):
        return checker._build_primary_verdict(
            data["ipinfo"], data["scam"], data["ip2proxy"],
            data["whoer"], data["live"],
        )

    def test_clean_requires_all_six_core_checks(self):
        verdict = self._verdict(self._clean_inputs())
        self.assertEqual(verdict["status"], "clean")
        self.assertEqual(verdict["label"], "Clean")
        self.assertEqual(verdict["passed"], 6)
        self.assertEqual(verdict["failed"], 0)
        self.assertEqual(verdict["unknown"], 0)
        self.assertEqual(
            [check["key"] for check in verdict["checks"]],
            [
                "ipinfo", "ip2proxy", "scamalytics", "whoer_proxy",
                "whoer_to_vpn", "whoer_to_blacklist",
            ],
        )

    def test_scamalytics_cutoff_is_below_15(self):
        data = self._clean_inputs()
        data["scam"] = {"score": 14, "risk": "Low"}
        self.assertEqual(self._verdict(data)["status"], "clean")
        data["scam"] = {"score": 15, "risk": "Low"}
        verdict = self._verdict(data)
        self.assertEqual(verdict["status"], "flagged")
        self.assertEqual(verdict["failed_checks"], ["Scamalytics <15"])
        check = next(c for c in verdict["checks"] if c["key"] == "scamalytics")
        self.assertIn("cutoff is 15", check["detail"])

    def test_each_core_failure_flags_the_verdict(self):
        cases = [
            (
                "ipinfo",
                {
                    "privacy": {"vpn": True, "proxy": False, "tor": False,
                                "relay": False, "hosting": False},
                    "anonymization": {"residential_proxy": True},
                },
                "IPinfo",
                "Residential proxy",
            ),
            (
                "ip2proxy",
                {"detected": True, "label": "Residential Proxy (40)"},
                "IP2Proxy",
                "Residential Proxy (40)",
            ),
            (
                "scam",
                {"score": 15, "risk": "Low"},
                "Scamalytics <15",
                "cutoff is 15",
            ),
            (
                "whoer",
                {"proxy": True, "risk_score": 96},
                "Whoer Proxy",
                "risk 96",
            ),
            (
                "live",
                {
                    "detected": True,
                    "detail": "Yes - OpenVPN (MTU 1400)",
                    "blacklisted": False,
                    "blacklist_reasons": [],
                },
                "Whoer.to VPN",
                "OpenVPN",
            ),
            (
                "live",
                {
                    "detected": False,
                    "detail": "No - PPPoE (MTU 1492)",
                    "blacklisted": True,
                    "blacklist_reasons": ["unauthenticated SMTP / Illegal exploits"],
                },
                "Whoer.to blacklist",
                "unauthenticated SMTP",
            ),
        ]
        for key, value, failed_label, expected in cases:
            with self.subTest(failed_label):
                data = self._clean_inputs()
                data[key] = value
                verdict = self._verdict(data)
                self.assertEqual(verdict["status"], "flagged")
                self.assertEqual(verdict["failed_checks"], [failed_label])
                check = next(
                    c for c in verdict["checks"] if c["label"] == failed_label
                )
                self.assertIn(expected, check["detail"])

    def test_missing_core_check_makes_verdict_incomplete(self):
        data = self._clean_inputs()
        data["live"] = None
        verdict = self._verdict(data)
        self.assertEqual(verdict["status"], "incomplete")
        self.assertEqual(verdict["label"], "Incomplete")
        self.assertEqual(verdict["failed"], 0)
        self.assertEqual(verdict["passed"], 4)
        self.assertEqual(
            verdict["unknown_checks"],
            ["Whoer.to VPN", "Whoer.to blacklist"],
        )

    def test_primary_clean_ignores_secondary_red_flags(self):
        data = self._clean_inputs()
        verdict = self._verdict(data)
        network = {
            "country_match": None, "country_codes": {},
            "disguised_datacenter": False,
        }
        iplogs = {
            "detected": True, "is_proxy": True, "is_hosting": True,
            "ip_info": {"country_code": "US", "type": "datacenter"},
        }
        flags = checker._build_red_flags(
            data["ipinfo"], data["scam"], data["ip2proxy"], iplogs,
            data["whoer"], {}, network, data["live"],
        )
        self.assertEqual(verdict["status"], "clean")
        self.assertEqual(
            [flag["key"] for flag in flags], ["vpn_proxy", "hosting"]
        )

    def test_whoer_to_blacklist_joins_blacklist_red_flag(self):
        data = self._clean_inputs()
        data["scam"] = {
            "score": 5, "risk": "Low",
            "external_blacklists": {"Spamhaus": True},
            "is_blacklisted_external": True,
        }
        data["live"] = {
            "detected": False,
            "detail": "No - PPPoE (MTU 1492)",
            "blacklisted": True,
            "blacklist_reasons": ["unauthenticated SMTP / Illegal exploits"],
        }
        network = {
            "country_match": None, "country_codes": {},
            "disguised_datacenter": False,
        }
        flags = checker._build_red_flags(
            data["ipinfo"], data["scam"], data["ip2proxy"], {},
            data["whoer"], {}, network, data["live"],
        )
        self.assertEqual([flag["key"] for flag in flags], ["blacklist"])
        self.assertEqual(flags[0]["source"], "SCAMALYTICS + WHOER.TO")
        self.assertIn("Scamalytics: Spamhaus", flags[0]["label"])
        self.assertIn(
            "Whoer.to: blacklisted (unauthenticated SMTP / Illegal exploits)",
            flags[0]["label"],
        )

    def test_whoer_to_vpn_joins_vpn_proxy_red_flag(self):
        data = self._clean_inputs()
        data["live"] = {
            "detected": True,
            "detail": "Yes - OpenVPN (MTU 1400)",
            "blacklisted": False,
            "blacklist_reasons": [],
        }
        network = {
            "country_match": None, "country_codes": {},
            "disguised_datacenter": False,
        }
        flags = checker._build_red_flags(
            data["ipinfo"], data["scam"], data["ip2proxy"], {},
            data["whoer"], {}, network, data["live"],
        )
        self.assertEqual([flag["key"] for flag in flags], ["vpn_proxy"])
        self.assertEqual(flags[0]["source"], "WHOER.TO")
        self.assertIn(
            "Whoer.to: VPN/tunnel detected (Yes - OpenVPN (MTU 1400))",
            flags[0]["label"],
        )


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
            "as_type": "isp",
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
        with patch.object(checker, "_lookup_ipinfo", return_value=ipinfo), \
                patch.object(checker, "_lookup_scamalytics", return_value={"score": 12, "risk": "Low"}), \
                patch.object(checker, "_lookup_ip2proxy", return_value=ip2proxy), \
                patch.object(checker, "_lookup_iplogs", return_value=iplogs), \
                patch.object(checker, "_lookup_whoer_ip", return_value={"proxy": False}), \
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
        self.assertNotIn("WHOIS", providers)
        self.assertNotIn("whois", summary)
        self.assertEqual(summary["network"]["network_class"], "ISP / Broadband")
        self.assertIs(summary["network"]["country_match"], True)
        self.assertEqual(providers["IPQS"]["status"], "unavailable")
        self.assertIn("IPQS_API_KEY not configured", providers["IPQS"]["error"])
        self.assertIn(
            "IPQS: IPQS_API_KEY not configured",
            summary["coverage_notes"],
        )
        self.assertIn(
            "Whoer.to: not checked (bare IP has no proxy route)",
            summary["coverage_notes"],
        )
        self.assertNotIn("red_flags_note", summary)
        red_flag_keys = [flag["key"] for flag in summary["red_flags"]]
        self.assertIn("residential_proxy", red_flag_keys)
        self.assertIn("vpn_proxy", red_flag_keys)
        self.assertIn("IP2Proxy", summary["sources"])
        self.assertNotIn("WHOIS", summary["sources"])
        self.assertNotIn("RDAP", summary["sources"])
        self.assertNotIn("VPNAPI", summary["sources"])
        self.assertNotIn("ip2location", summary)
        self.assertNotIn("vpnapi", summary)

    def _clean_provider_patches(self):
        ipinfo = {
            "country_code": "US",
            "privacy": {"vpn": False, "proxy": False, "tor": False,
                        "relay": False, "hosting": False},
            "anonymization": {"residential_proxy": False},
        }
        scam = {
            "score": 5, "risk": "Low", "country_code": "US",
            "external_blacklists": {"Spamhaus": False},
            "proxy_analysis": {},
        }
        ip2proxy = {
            "country_code": "US", "detected": False, "label": "No",
            "proxy_type": "NO", "fraud_score": 0,
        }
        return ipinfo, scam, ip2proxy

    def test_ipqs_credit_error_note_mentions_failed_web_fallback(self):
        ipinfo, scam, ip2proxy = self._clean_provider_patches()
        error = (
            "ipqualityscore.com API error: You have insufficient credits to "
            "make this query.; web lookup: ipqualityscore.com web lookup HTTP "
            "403: Please reload the page and try again."
        )
        with patch.object(checker, "_lookup_ipinfo", return_value=ipinfo), \
                patch.object(checker, "_lookup_scamalytics", return_value=scam), \
                patch.object(checker, "_lookup_ip2proxy", return_value=ip2proxy), \
                patch.object(checker, "_lookup_iplogs", return_value=None), \
                patch.object(checker, "_lookup_whoer_ip",
                             return_value={"proxy": False, "risk_score": 0}), \
                patch.object(checker, "_lookup_ipqs",
                             side_effect=ValueError(error)):
            result = checker.check_proxy("8.8.8.8")
        summary = result["summary"]
        self.assertIn(
            "IPQS: credits exhausted (free plan limit); keyless web lookup unavailable",
            summary["coverage_notes"],
        )
        self.assertEqual(summary["red_flags"], [])

    def test_summary_primary_verdict_and_whoer_to_blacklist(self):
        ipinfo, scam, ip2proxy = self._clean_provider_patches()
        iplogs = {
            "detected": False,
            "ip_info": {"country_code": "US", "type": "ISP"},
        }
        live = {
            "detected": False,
            "mtu": 1492,
            "detail": "No - PPPoE (MTU 1492)",
            "blacklisted": True,
            "blacklist_reasons": ["unauthenticated SMTP / Illegal exploits"],
            "blacklist_detail": "Yes (unauthenticated SMTP / Illegal exploits)",
        }
        with patch.object(checker, "_lookup_ipinfo", return_value=ipinfo), \
                patch.object(checker, "_lookup_scamalytics", return_value=scam), \
                patch.object(checker, "_lookup_ip2proxy", return_value=ip2proxy), \
                patch.object(checker, "_lookup_iplogs", return_value=iplogs), \
                patch.object(checker, "_lookup_whoer_ip",
                             return_value={"proxy": False, "risk_score": 0}), \
                patch.object(checker, "_lookup_ipqs",
                             side_effect=ValueError("IPQS_API_KEY not configured")), \
                patch.object(checker, "_whoer_live", return_value=live):
            result = checker.check_proxy(
                "127.0.0.1:8080:user:pass", exit_ip="8.8.8.8"
            )
        summary = result["summary"]
        verdict = summary["primary_verdict"]
        self.assertEqual(verdict["status"], "flagged")
        self.assertEqual(verdict["failed_checks"], ["Whoer.to blacklist"])
        self.assertEqual(summary["whoer"]["whoer_to_blacklisted"], True)
        self.assertEqual(
            summary["whoer"]["whoer_to_blacklist_reasons"],
            ["unauthenticated SMTP / Illegal exploits"],
        )
        self.assertEqual(
            summary["providers"]["WHOER"]["whoer_to_blacklisted"], True
        )
        blacklist_flags = [
            flag for flag in summary["red_flags"] if flag["key"] == "blacklist"
        ]
        self.assertEqual(len(blacklist_flags), 1)
        self.assertIn("WHOER.TO", blacklist_flags[0]["source"])
        self.assertIn(
            "Whoer.to: blacklisted (unauthenticated SMTP / Illegal exploits)",
            blacklist_flags[0]["label"],
        )

    def test_summary_clean_primary_takes_precedence_over_secondary_flags(self):
        ipinfo, scam, ip2proxy = self._clean_provider_patches()
        iplogs = {
            "detected": True, "is_proxy": True, "is_hosting": False,
            "label": "Proxy (80)",
            "ip_info": {"country_code": "US", "type": "ISP"},
        }
        live = {
            "detected": False,
            "mtu": 1492,
            "detail": "No - PPPoE (MTU 1492)",
            "blacklisted": False,
            "blacklist_reasons": [],
        }
        with patch.object(checker, "_lookup_ipinfo", return_value=ipinfo), \
                patch.object(checker, "_lookup_scamalytics", return_value=scam), \
                patch.object(checker, "_lookup_ip2proxy", return_value=ip2proxy), \
                patch.object(checker, "_lookup_iplogs", return_value=iplogs), \
                patch.object(checker, "_lookup_whoer_ip",
                             return_value={"proxy": False, "risk_score": 0}), \
                patch.object(checker, "_lookup_ipqs",
                             side_effect=ValueError("IPQS_API_KEY not configured")), \
                patch.object(checker, "_whoer_live", return_value=live):
            result = checker.check_proxy(
                "127.0.0.1:8080:user:pass", exit_ip="8.8.8.8"
            )
        summary = result["summary"]
        self.assertEqual(summary["primary_verdict"]["status"], "clean")
        self.assertEqual(summary["primary_verdict"]["label"], "Clean")
        self.assertEqual(
            [flag["key"] for flag in summary["red_flags"]], ["vpn_proxy"]
        )
        self.assertEqual(summary["red_flags"][0]["source"], "IPLOGS")

    def test_whoer_to_error_is_a_coverage_note_not_a_red_flag(self):
        ipinfo, scam, ip2proxy = self._clean_provider_patches()
        iplogs = {
            "detected": False,
            "ip_info": {"country_code": "US", "type": "ISP"},
        }
        with patch.object(checker, "_lookup_ipinfo", return_value=ipinfo), \
                patch.object(checker, "_lookup_scamalytics", return_value=scam), \
                patch.object(checker, "_lookup_ip2proxy", return_value=ip2proxy), \
                patch.object(checker, "_lookup_iplogs", return_value=iplogs), \
                patch.object(checker, "_lookup_whoer_ip",
                             return_value={"proxy": False, "risk_score": 0}), \
                patch.object(checker, "_lookup_ipqs",
                             side_effect=ValueError("IPQS_API_KEY not configured")), \
                patch.object(checker, "_whoer_live",
                             side_effect=ValueError("whoer.to page had no VPN/MTU cell")):
            result = checker.check_proxy(
                "127.0.0.1:8080:user:pass", exit_ip="8.8.8.8"
            )
        summary = result["summary"]
        self.assertEqual(summary["primary_verdict"]["status"], "incomplete")
        self.assertEqual(
            summary["primary_verdict"]["unknown_checks"],
            ["Whoer.to VPN", "Whoer.to blacklist"],
        )
        self.assertIn(
            "Whoer.to: whoer.to page had no VPN/MTU cell",
            summary["coverage_notes"],
        )
        self.assertEqual(summary["red_flags"], [])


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
        self.assertNotIn("RDAP/WHOIS", html)
        self.assertNotIn("rdap.org", html)
        self.assertNotIn("<th>ASN</th>", html)
        self.assertNotIn("<th>Organization</th>", html)
        self.assertNotIn("<th title=\"RDAP", html)
        self.assertIn(">Verdict</th>", html)
        self.assertIn("Primary checks (take precedence)", html)
        self.assertIn("Whoer.to blacklist", html)
        self.assertIn("whoer_to_blacklisted", html)
        self.assertIn("Red Flags", html)
        self.assertIn("IPQS", html)
        self.assertNotIn("VPNAPI", html)
        self.assertNotIn("vpnapi", html)
        self.assertNotIn("IP2Location", html)
        self.assertNotIn("IP2LOCATION", html)


if __name__ == "__main__":
    unittest.main()
