import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netcheck.diagnosis import diagnose
from netcheck.engine import Engine, Options
from netcheck.history import compare, History, snapshot
from netcheck.model import Check, Report, Status
from netcheck.profiles import load_all
from netcheck.transport import DIRECT, NetError


class RevisionTests(unittest.TestCase):
    def setUp(self):
        self.report = Report("https://user:secret@example.org/private?token=redacted", "demo",
                             {"proxy": "secret", "route": "both"})
        self.report.checks.append(Check("dns", "A", "example.org", Status.OK))

    def test_partial(self):
        text = diagnose(self.report)[0].explanation
        self.assertIn("DNS", text)
        self.assertNotIn("HTTP", text)
        self.assertNotIn("TLS", text)

    def test_no_measurement(self):
        for status in (Status.INFO, Status.SKIP):
            self.report.checks[0].status = status
            self.assertEqual(self.report.overall, Status.SKIP)
            self.assertEqual(diagnose(self.report)[0].confidence, "Недостаточно данных")

    def test_cancel_before_early_return(self):
        self.report.cancelled = True
        self.report.checks[0].tags = ["dns_all_fail"]
        self.assertEqual(self.report.overall, Status.SKIP)
        self.assertEqual(diagnose(self.report)[0].title, "Проверка прервана")

    def test_history(self):
        a = snapshot(self.report)
        for word in ("secret", "private", "redacted"):
            self.assertNotIn(word, json.dumps(a))
        self.report.checks[0].status = Status.FAIL
        b = snapshot(self.report)
        self.assertEqual(compare(a, b), ["DNS  OK → FAIL"])
        with tempfile.TemporaryDirectory() as d:
            store = History(Path(d) / "runs.db")
            store.update(a)
            self.assertEqual(store.update(b), [b, a])
            self.assertEqual(store.update(clear=True), [])

    def test_profiles(self):
        profiles = load_all()
        for key in ("telegram", "vk", "gitlab", "npm", "pypi", "wikipedia"):
            self.assertTrue(profiles[key].base_url.startswith("https://"))
            self.assertTrue(profiles[key].static_hosts)

    def test_sni_retry(self):
        for persistent in (False, True):
            eng = Engine(Options(), profiles={})
            eng.report = Report("https://example.org/", "demo", {})
            eng.primary = DIRECT
            eng.routes = [DIRECT]
            eng.t = type("Target", (), {"host": "example.org"})
            error = NetError("tls", code="reset", text="reset")
            with patch.object(eng, "_tls_session", side_effect=[error, error if persistent else object()]), \
                    patch.object(eng, "_sni_probe", return_value="OK"), patch.object(eng, "_tls_report"):
                eng._tls_one("IPv4", DIRECT, "192.0.2.1", "example.org")
            self.assertEqual(bool(eng.report.by_tag("tls_sni_filtered")), persistent)
            self.assertEqual(bool(eng.report.by_tag("tls_transient")), not persistent)

    def test_invalid_url_reports_error(self):
        result = Engine(Options(target="https://["), profiles={}).run()
        self.assertEqual(result.overall, Status.FAIL)
        self.assertTrue(result.by_tag("fatal"))
