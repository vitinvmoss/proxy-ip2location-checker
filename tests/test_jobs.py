import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import app as web
import checker


class JobTests(unittest.TestCase):
    def setUp(self):
        self.auth = patch.object(web, "APP_PASSWORD", "")
        self.auth.start()
        self.addCleanup(self.auth.stop)
        self.client = web.app.test_client()
        with web.LOCK:
            web.JOBS.clear()

    def snapshot(self, job_id, condition=lambda job: job["status"] in {"done", "failed"}):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            response = self.client.get("/api/job/" + job_id)
            job = response.get_json()
            if condition(job):
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                return job
            time.sleep(0.005)
        self.fail("Job did not reach expected state")

    def test_fast_result_publishes_while_other_proxy_is_detecting(self):
        release = threading.Event()

        def detect(line):
            if line == "slow":
                release.wait(2)
                return None, "proxy connection timed out"
            return "8.8.8.8", None

        with patch.object(web, "_detect_for_line", side_effect=detect), \
                patch.object(web, "check_proxy", return_value={"status": "online", "summary": {"ip": "8.8.8.8"}}):
            try:
                job_id = self.client.post("/api/start", json={"text": "fast\nslow"}).get_json()["job_id"]
                job = self.snapshot(job_id, lambda job: job["completed"] == 1)
                self.assertEqual(job["results"][0]["status"], "online")
                self.assertEqual(job["results"][1]["status"], "detecting")
            finally:
                release.set()
                job = self.snapshot(job_id)
            self.assertEqual(job["completed"], 2)
            self.assertIn("timed out", job["results"][1]["error"])

    def test_duplicate_detected_after_primary_finishes_is_cloned(self):
        release = threading.Event()

        def detect(line):
            if line == "duplicate":
                release.wait(2)
            return "8.8.8.8", None

        with patch.object(web, "_detect_for_line", side_effect=detect), \
                patch.object(web, "check_proxy", return_value={"status": "online", "summary": {"ip": "8.8.8.8"}}) as check:
            try:
                job_id = self.client.post("/api/start", json={"text": "primary\nduplicate"}).get_json()["job_id"]
                self.snapshot(job_id, lambda job: job["completed"] == 1)
            finally:
                release.set()
                job = self.snapshot(job_id)
            check.assert_called_once()
            self.assertEqual(job["completed"], 2)
            self.assertTrue(job["results"][1]["deduplicated"])
            self.assertEqual(job["results"][1]["same_exit_ip_as"], "primary")
            self.assertNotIn("deduplicated_from", job["results"][0]["summary"])

    def test_checker_exception_finishes_row(self):
        with patch.object(web, "check_proxy", side_effect=RuntimeError("provider failure")):
            job_id = self.client.post("/api/start", json={"text": "8.8.8.8"}).get_json()["job_id"]
            job = self.snapshot(job_id)
        self.assertEqual(job["completed"], 1)
        self.assertEqual(job["results"][0]["status"], "failed")
        self.assertIn("provider failure", job["results"][0]["error"])

    def test_coordinator_exception_marks_job_failed(self):
        with patch.object(web, "wait", side_effect=RuntimeError("coordinator failure")):
            job_id = self.client.post("/api/start", json={"text": "8.8.8.8"}).get_json()["job_id"]
            job = self.snapshot(job_id)
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["completed"], 1)
        self.assertEqual(job["results"][0]["status"], "failed")

    def test_twenty_entries_finish_and_share_one_provider_check(self):
        with patch.object(web, "_detect_for_line", return_value=("8.8.8.8", None)), \
                patch.object(web, "check_proxy", return_value={"status": "online"}) as check:
            job_id = self.client.post("/api/start", json={"text": "\n".join(f"proxy-{i}" for i in range(20))}).get_json()["job_id"]
            job = self.snapshot(job_id)
        check.assert_called_once()
        self.assertEqual(job["completed"], 20)
        self.assertEqual(len(job["results"]), 20)
        self.assertTrue(all(row["status"] == "online" for row in job["results"]))

    def test_missing_job_and_expired_login(self):
        self.assertEqual(self.client.get("/api/job/missing").status_code, 404)
        with patch.object(web, "APP_PASSWORD", "test-password"):
            self.assertEqual(self.client.get("/api/job/missing").status_code, 401)

    def test_cleanup_keeps_active_jobs(self):
        with web.LOCK:
            web.JOBS.update(active={"created": 0, "status": "running"}, old={"created": 0, "status": "done"})
        self.client.post("/api/clear")
        self.assertIn("active", web.JOBS)
        self.assertNotIn("old", web.JOBS)


class TimeoutTests(unittest.TestCase):
    def test_detection_uses_shared_budget(self):
        clock = [0.0]
        durations = []

        def curl(*args, timeout):
            durations.append(timeout)
            clock[0] += timeout
            return None, "timed out"

        with patch.object(checker.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(checker, "_curl_through_proxy", side_effect=curl), \
                patch.object(checker, "DETECT_BUDGET", 25):
            ip, error = checker.detect_exit_ip("http://example.invalid:80")
        self.assertIsNone(ip)
        self.assertIn("timed out", error)
        self.assertEqual(durations, [20, 5])

    def test_slow_provider_does_not_discard_fast_provider_results(self):
        release = threading.Event()
        with patch.object(checker, "LOOKUP_HARD_CAP", 0.05), \
                patch.object(checker, "_lookup_ipinfo", side_effect=lambda _: release.wait(2)), \
                patch.object(checker, "_lookup_scamalytics", return_value={"score": 12}), \
                patch.object(checker, "_lookup_ip2proxy", return_value={"proxy_type": "RES", "proxy_type_label": "Residential Proxy", "fraud_score": 40, "detected": True, "label": "Residential Proxy (40)"}), \
                patch.object(checker, "_lookup_iplogs", return_value={"verdict": "clean", "score": 0.1, "score_100": 10, "detected": False, "label": "Clean (10)", "is_hosting": True}), \
                patch.object(checker, "_lookup_whoer_ip", return_value={"proxy": False}), \
                patch.object(checker, "_lookup_whois", return_value={"registrant": "Test ISP", "network_type": "ISP / Broadband"}), \
                patch.object(checker, "_lookup_ipqs", side_effect=ValueError("IPQS_API_KEY not configured")):
            try:
                started = time.monotonic()
                result = checker.check_proxy("8.8.8.8")
                self.assertLess(time.monotonic() - started, 0.5)
            finally:
                release.set()
        providers = result["summary"]["providers"]
        self.assertEqual(providers["SCAMALYTICS"]["score"], 12)
        self.assertEqual(providers["IP2PROXY"]["status"], "ok")
        self.assertEqual(providers["IP2PROXY"]["proxy_type"], "RES")
        self.assertEqual(providers["IPLOGS"]["status"], "ok")
        self.assertEqual(providers["IPLOGS"]["score_100"], 10)
        self.assertEqual(providers["IPinfo"]["status"], "unavailable")
        self.assertIn("limit", providers["IPinfo"]["error"])

    def test_actual_http_request_times_out_before_server_answers(self):
        release = threading.Event()

        class SlowHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                release.wait(5)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.object(checker, "LOOKUP_TIMEOUT", 0.1):
                started = time.monotonic()
                with self.assertRaisesRegex(ValueError, "timed out"):
                    checker._fetch(f"http://127.0.0.1:{server.server_port}/")
                # Include Windows process startup / antivirus overhead while
                # still proving we stop before the server's five-second wait.
                self.assertLess(time.monotonic() - started, 3)
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join(2)


if __name__ == "__main__":
    unittest.main()
