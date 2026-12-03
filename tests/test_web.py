import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from garita import web


class StartPage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["GARITA_RUNS"] = cls.tmp.name
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        os.environ.pop("GARITA_RUNS", None)
        cls.tmp.cleanup()

    def get(self, path, headers=None):
        req = urllib.request.Request(self.base + path, headers=headers or {})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read().decode(), r.url
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), None

    def post(self, path, data):
        req = urllib.request.Request(self.base + path, urllib.parse.urlencode(data).encode())
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read().decode(), r.url
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), None

    def test_page_opens(self):
        status, body, _ = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("New analysis", body)

    def test_other_host_names_are_refused(self):
        self.assertEqual(self.get("/", {"Host": "evil.example"})[0], 403)

    def test_actions_need_the_token(self):
        self.assertEqual(self.post("/analyze", {"folder": "/tmp"})[0], 403)

    def test_missing_folder_says_so(self):
        _, body, _ = self.post("/analyze", {"t": web.TOKEN, "folder": "/no/such/folder"})
        self.assertIn("No folder or file at", body)

    def test_analyze_the_demo_and_open_the_report(self):
        demo = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "demo_perimeter")
        self.post("/analyze", {"t": web.TOKEN, "folder": demo})
        for _ in range(120):
            job = web.STATE["job"]
            if job and job.get("done"):
                break
            time.sleep(0.25)
        self.assertNotIn("error", web.STATE["job"])
        status, body, url = self.get("/status")
        self.assertEqual(status, 200)
        self.assertTrue(url.endswith("/report.html"), url)
        self.assertIn("Garita report", body)
        self.assertIn("Export IPs", body)
        req = urllib.request.Request(url + "?download=1")
        with urllib.request.urlopen(req) as r:
            self.assertIn("attachment", r.headers["Content-Disposition"])
            self.assertIn(".html", r.headers["Content-Disposition"])
        _, home, _ = self.get("/")
        self.assertIn("Download report", home)

    def test_run_files_cannot_escape_the_runs_folder(self):
        self.assertEqual(self.get("/runs/..%2F..%2Fetc/report.html")[0], 404)


if __name__ == "__main__":
    unittest.main()


class ChooseFolder(unittest.TestCase):
    def test_choose_folder_works_with_an_empty_field(self):
        orig = web.can_browse
        web.can_browse = lambda: True
        try:
            page = web.home().decode()
        finally:
            web.can_browse = orig
        self.assertIn("formnovalidate", page)
        self.assertNotIn(" required", page)
