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
        with patch.object(checker, "_lookup_ipinfo", return_value=ipinfo), \
                patch.object(checker, "_lookup_scamalytics", return_value={"score": 12, "risk": "Low"}), \
                patch.object(checker, "_lookup_ip2proxy", return_value=ip2proxy), \
                patch.object(checker, "_lookup_iplogs", return_value=iplogs), \
                patch.object(checker, "_lookup_whoer_ip", return_value={"proxy": False}):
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
        self.assertIn("IP2Proxy", summary["sources"])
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
        self.assertNotIn("VPNAPI", html)
        self.assertNotIn("vpnapi", html)
        self.assertNotIn("IP2Location", html)
        self.assertNotIn("IP2LOCATION", html)


if __name__ == "__main__":
    unittest.main()
