"""Phase 1 of multi-provider support: provider key storage, redaction, the transport contract and the saved profile.
Offline only: nothing here dispatches a model call or opens a network connection other than the loopback test server."""
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from comet import providers, transport
from comet.cursor import Cursor
from comet.engine import Engine
from comet.source import redact
from comet.state import Store, QuotaStop, close_all
from comet.web import App, Server
from test_core import Fake

ENV_KEYS = [p[k] for p in providers.PROVIDERS.values() for k in ("key_env", "base_env") if p[k]]


class ProviderStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.file = Path(self.tmp.name) / "config" / "credentials.env"
        clean = {k: v for k, v in os.environ.items() if k not in ENV_KEYS}
        clean["COMET_CREDENTIALS_FILE"] = str(self.file)
        self.env = patch.dict(os.environ, clean, clear=True);self.env.start()

    def tearDown(self):
        self.env.stop();self.tmp.cleanup()

    def row(self, name):
        return providers.status(name)[0]

    def test_status_never_contains_a_key(self):
        providers.save("openai", api_key="sk-proj-abcdefghijklmnop1234")
        text = json.dumps(providers.status())
        self.assertNotIn("sk-proj-abcdefghijklmnop1234", text)
        self.assertEqual(self.row("openai")["key_hint"], "…1234")
        self.assertTrue(self.row("openai")["configured"])
        self.assertFalse(self.row("anthropic")["configured"])

    def test_saving_keeps_cursor_key_comments_and_other_lines(self):
        self.file.parent.mkdir(parents=True)
        self.file.write_text("# my keys\nCURSOR_API_KEY=crsr_keepme123456\nOTHER=1\n", encoding="utf-8")
        providers.save("anthropic", api_key="sk-ant-api03-first-key-000")
        providers.save("anthropic", api_key="sk-ant-api03-second-key-11")
        lines = self.file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[:3], ["# my keys", "CURSOR_API_KEY=crsr_keepme123456", "OTHER=1"])
        self.assertEqual(lines[3:], ["ANTHROPIC_API_KEY=sk-ant-api03-second-key-11"])
        providers.save("anthropic", clear=True)
        self.assertEqual(self.file.read_text(encoding="utf-8").splitlines(), lines[:3])

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_file_is_owner_only(self):
        providers.save("openai", api_key="sk-proj-abcdefghijklmnop1234")
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.file.parent.stat().st_mode), 0o700)

    def test_cursor_key_cannot_be_changed_here(self):
        with self.assertRaises(ValueError):providers.save("cursor", api_key="crsr_newvalue123456")
        self.assertFalse(self.file.exists())

    def test_keys_cannot_inject_other_settings(self):
        for bad in ("sk-abc\nCURSOR_API_KEY=x", "sk-abc=defghijk", "sk abc defghijk", "short", "sk-#comment1234", "x" * 600):
            with self.assertRaises(ValueError, msg=bad):providers.save("openai", api_key=bad)
        self.assertFalse(self.file.exists())

    def test_base_urls(self):
        ok = {"https://openrouter.ai/api/v1/": "https://openrouter.ai/api/v1", "http://localhost:11434/v1": "http://localhost:11434/v1",
              "http://127.0.0.1:8000/v1": "http://127.0.0.1:8000/v1", "http://[::1]:4000": "http://[::1]:4000"}
        for url, expected in ok.items():self.assertEqual(providers.check_base_url(url), expected)
        for bad in ("http://example.com/v1", "ftp://x.com", "https://user:pw@x.com", "https://x.com/v1?key=1", "https://x.com/#a",
                    "", "javascript:alert(1)", "https://x.com/v1\nOPENAI_API_KEY=x"):
            with self.assertRaises(ValueError, msg=bad):providers.check_base_url(bad)

    def test_compatible_needs_an_endpoint_and_key_is_optional(self):
        with self.assertRaises(ValueError):providers.save("openai-compatible", api_key="gsk_abcdefghijklmnop")
        row = providers.save("openai-compatible", base_url="http://localhost:11434/v1")
        self.assertTrue(row["configured"]);self.assertFalse(row["key_configured"])
        with self.assertRaises(ValueError):providers.save("openai", base_url="https://elsewhere.example/v1")

    def test_environment_wins_over_file(self):
        providers.save("openai", api_key="sk-proj-fromthefile00001")
        with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-proj-fromtheenv000002"}):
            row = self.row("openai")
        self.assertEqual((row["key_source"], row["key_hint"]), ("environment", "…0002"))

    def test_saved_keys_of_any_format_are_redacted(self):
        providers.save("openai-compatible", api_key="gsk_UNUSUALformat7788", base_url="https://api.groq.com/openai/v1")
        self.assertEqual(redact("auth failed for gsk_UNUSUALformat7788 at host"), "auth failed for [REDACTED] at host")
        self.assertEqual(redact("plain words stay"), "plain words stay")


class TransportContractTests(unittest.TestCase):
    def test_cursor_meets_the_contract_and_keeps_its_profile(self):
        self.assertEqual(transport.missing(Cursor), [])
        self.assertEqual(transport.profile_of(Cursor), ("cursor", "Cursor research", "Cursor"))

    def test_older_transports_count_as_cursor(self):
        self.assertEqual(transport.profile_of(Fake()), ("cursor", "Cursor research", "Cursor"))

    def test_cursor_cancel_remote_uses_the_saved_run(self):
        c = Cursor.__new__(Cursor);cancelled = []
        c.client = type("C", (), {"get_run": lambda self, rid: type("R", (), {"cancel": lambda s: cancelled.append(rid)})()})()
        c.cancel_remote({"run_id": "run-7"})
        self.assertEqual(cancelled, ["run-7"])


class OtherProvider(Fake):
    name = "openai";label = "OpenAI";account_label = "OpenAI"
    def run(self, request, action, store, sid, stop):raise QuotaStop("insufficient_quota")


class SavedProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();root = Path(self.tmp.name)
        self.repo = root / "repo";self.repo.mkdir();(self.repo / "app.py").write_text("x=1\n")
        self.store = Store(root / "state")

    def tearDown(self):
        close_all();self.tmp.cleanup()

    def test_cursor_scans_are_unchanged(self):
        s = Engine(self.store, Fake()).create(self.repo)
        self.assertEqual((s["profile"], s["profile_label"]), ("cursor", "Cursor research"))

    def test_scan_resumes_only_with_the_provider_that_created_it(self):
        s = Engine(self.store, Fake()).create(self.repo);self.store.patch(s["id"], status="paused")
        with self.assertRaises(ValueError) as e:Engine(self.store, OtherProvider()).resume(s["id"])
        self.assertIn("Cursor research", str(e.exception))
        other = Engine(self.store, OtherProvider()).create(self.repo)
        self.assertEqual(other["profile"], "openai")

    def test_quota_message_names_the_provider(self):
        engine = Engine(self.store, OtherProvider());s = engine.create(self.repo)
        engine.run(s["id"], threading.Event())
        session = self.store.session(s["id"])
        self.assertEqual(session["status"], "quota_paused")
        self.assertEqual(session["error"], "OpenAI account usage limit; new dispatch stopped")


class ProviderWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        clean = {k: v for k, v in os.environ.items() if k not in ENV_KEYS}
        clean["COMET_CREDENTIALS_FILE"] = str(Path(self.tmp.name) / "credentials.env")
        self.env = patch.dict(os.environ, clean, clear=True);self.env.start()
        store = Store(Path(self.tmp.name) / "state");f = Fake()
        self.server = Server(("127.0.0.1", 0), App(store, Engine(store, f), f))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown();self.server.server_close();close_all();self.env.stop();self.tmp.cleanup()

    def test_keys_come_only_from_the_config_file(self):
        providers.save("anthropic", api_key="sk-ant-api03-webtestkey9876")
        with urllib.request.urlopen(self.url + "/api/providers") as r:listing = r.read().decode()
        self.assertNotIn("webtestkey", listing)
        row = next(p for p in json.loads(listing)["providers"] if p["name"] == "anthropic")
        self.assertEqual((row["configured"], row["key_hint"]), (True, "…9876"))
        names = [p["name"] for p in json.loads(listing)["providers"]]
        self.assertEqual(names, ["cursor", "openai", "openai-compatible", "anthropic", "anthropic-compatible"])
        # There is no way to send a key to the web console.
        req = urllib.request.Request(self.url + "/api/providers/credentials", headers={"Content-Type": "application/json"},
                                     data=json.dumps({"provider": "openai", "api_key": "sk-proj-hostile000000001"}).encode())
        with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(req)
        self.assertEqual(e.exception.code, 400)
        self.assertNotIn("OPENAI_API_KEY", (Path(self.tmp.name) / "credentials.env").read_text())

if __name__ == "__main__":
    unittest.main()
