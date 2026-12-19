import json
import os
import pathlib
import unittest
from unittest.mock import patch

import checker


VPN_PAYLOAD = {
    "ip": "8.8.8.8",
    "security": {"vpn": True, "proxy": True, "tor": False, "relay": False},
    "location": {
        "city": "Mountain View",
        "region": "California",
        "country": "United States",
        "country_code": "US",
        "time_zone": "America/Los_Angeles",
    },
    "network": {
        "network": "8.8.8.0/24",
        "autonomous_system_number": "AS15169",
        "autonomous_system_organization": "GOOGLE",
    },
}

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


class VpnApiTests(unittest.TestCase):
    def test_official_payload_maps_flags_and_label(self):
        fields = checker._parse_vpnapi_payload(VPN_PAYLOAD)
        self.assertTrue(fields["detected"])
        self.assertEqual(fields["label"], "Yes (VPN / Proxy)")
        self.assertEqual(fields["asn"], "AS15169")
        self.assertEqual(fields["as_org"], "GOOGLE")
        self.assertEqual(fields["country_code"], "US")
        self.assertEqual(fields["timezone"], "America/Los_Angeles")

    def test_all_false_flags_is_no_but_missing_flags_are_not_no(self):
        payload = {"ip": "8.8.8.8", "security": {
            "vpn": False, "proxy": False, "tor": False, "relay": False}}
        fields = checker._parse_vpnapi_payload(payload)
        self.assertIs(fields["detected"], False)
        self.assertEqual(fields["label"], "No")
        partial = {"ip": "8.8.8.8", "security": {"vpn": False}}
        fields = checker._parse_vpnapi_payload(partial)
        self.assertIsNone(fields["detected"])
        self.assertIsNone(fields["label"])

    def test_missing_security_object_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "Invalid API key"):
            checker._parse_vpnapi_payload({"message": "Invalid API key."})
        with self.assertRaisesRegex(ValueError, "no security object"):
            checker._parse_vpnapi_payload({"ip": "8.8.8.8"})

    def test_missing_key_is_unavailable_without_fetching(self):
        with patch.dict(os.environ, {"VPNAPI_API_KEY": ""}, clear=False), \
                patch.object(checker, "_fetch") as fetch:
            with self.assertRaisesRegex(ValueError, "^VPNAPI_API_KEY is not set$"):
                checker._lookup_vpnapi("8.8.8.8")
        fetch.assert_not_called()

    def test_official_api_401_redacts_key(self):
        secret = "super-secret-vpnapi-key"
        captured = {}

        def fake_fetch(url, **kwargs):
            captured["url"] = url
            return json.dumps({"message": "Invalid API key."}), 401

        with patch.dict(os.environ, {"VPNAPI_API_KEY": secret}, clear=False), \
                patch.object(checker, "_fetch", side_effect=fake_fetch):
            with self.assertRaises(ValueError) as ctx:
                checker._lookup_vpnapi("8.8.8.8")
        message = str(ctx.exception)
        self.assertIn("HTTP 401", message)
        self.assertIn("VPNAPI_API_KEY", message)
        self.assertNotIn(secret, message)
        self.assertIn("key=", captured["url"])

    def test_official_api_request_error_redacts_key(self):
        secret = "super-secret-vpnapi-key"
        with patch.dict(os.environ, {"VPNAPI_API_KEY": secret}, clear=False), \
                patch.object(checker, "_fetch", side_effect=ValueError(
                    f"curl failed for https://vpnapi.io/api/8.8.8.8?key={secret}")):
            with self.assertRaises(ValueError) as ctx:
                checker._lookup_vpnapi("8.8.8.8")
        message = str(ctx.exception)
        self.assertNotIn(secret, message)
        self.assertIn("key=***", message)

    def test_official_api_success_and_invalid_json(self):
        with patch.dict(os.environ, {"VPNAPI_API_KEY": "test-key"}, clear=False), \
                patch.object(checker, "_fetch", return_value=(json.dumps(VPN_PAYLOAD), 200)):
            result = checker._lookup_vpnapi("8.8.8.8")
        self.assertEqual(result["mode"], "official-api")
        self.assertEqual(result["label"], "Yes (VPN / Proxy)")
        with patch.dict(os.environ, {"VPNAPI_API_KEY": "test-key"}, clear=False), \
                patch.object(checker, "_fetch", return_value=("not json", 200)):
            with self.assertRaisesRegex(ValueError, "invalid JSON"):
                checker._lookup_vpnapi("8.8.8.8")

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
        vpnapi = {"vpn": True}
        ipinfo = {"privacy": {"hosting": True}}
        self.assertEqual(
            checker._usage_fallback(vpnapi, iplogs, ipinfo, {}),
            ("IPLOGS", "Residential Proxy"),
        )
        self.assertEqual(
            checker._usage_fallback({"tor": True}, None, ipinfo, {}),
            ("VPNAPI", "Tor"),
        )
        self.assertEqual(
            checker._usage_fallback(None, None, ipinfo, {}),
            ("IPinfo", "Data Center"),
        )
        self.assertEqual(
            checker._usage_fallback(None, None, None, None),
            (None, None),
        )

    def test_summary_replaces_ip2location_with_vpnapi_and_iplogs(self):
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
        vpnapi = {
            "vpn": True, "proxy": False, "tor": False, "relay": False,
            "detected": True, "label": "Yes (VPN)", "mode": "official-api",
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
                patch.object(checker, "_lookup_vpnapi", return_value=vpnapi), \
                patch.object(checker, "_lookup_iplogs", return_value=iplogs), \
                patch.object(checker, "_lookup_whoer_ip", return_value={"proxy": False}):
            result = checker.check_proxy("8.8.8.8")
        summary = result["summary"]
        providers = summary["providers"]
        self.assertNotIn("IP2LOCATION", providers)
        self.assertEqual(providers["VPNAPI"]["status"], "ok")
        self.assertEqual(providers["IPLOGS"]["status"], "ok")
        self.assertEqual(providers["IPLOGS"]["label"], "VPN (residential, 80)")
        self.assertEqual(summary["scores"]["IPLOGS"], 80)
        self.assertNotIn("IP2LOCATION", summary["scores"])
        self.assertEqual(summary["usage"], {"IPLOGS": "Residential Proxy"})
        self.assertEqual(summary["ip_type"], "Residential Proxy")
        self.assertIn("VPNAPI", summary["factors"]["proxy"])
        self.assertIn("IPLOGS", summary["factors"]["proxy"])
        self.assertIs(summary["vpnapi"]["detected"], True)
        self.assertEqual(summary["vpnapi"]["label"], "Yes (VPN)")
        self.assertNotIn("ip2location", summary)


class TemplateTests(unittest.TestCase):
    def test_template_has_vpnapi_and_iplogs_and_no_ip2location(self):
        html = (pathlib.Path(__file__).resolve().parents[1]
                / "templates" / "index.html").read_text(encoding="utf-8")
        self.assertIn("<th title=\"vpnapi.io", html)
        self.assertIn("<th title=\"iplogs.com", html)
        self.assertIn("VPNAPI", html)
        self.assertIn("IPLogs", html)
        self.assertNotIn("IP2Location", html)
        self.assertNotIn("IP2LOCATION", html)


if __name__ == "__main__":
    unittest.main()
