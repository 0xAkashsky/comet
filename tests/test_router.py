"""Phase 4: the web console offers every configured provider and runs each scan on its own. Keys come only from the
credentials file. Offline: Cursor is a fake, other providers point at a local fake server, composer-2.5 only."""
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from comet import providers
from comet.engine import Engine
from comet.router import Router
from comet.state import Store, close_all
from comet.web import App, Server
from test_core import Fake
from test_openai_chat import FakeServer, FakeStore, reply, action, MODEL

KEYS = [p[k] for p in providers.PROVIDERS.values() for k in ("key_env", "base_env", "models_env") if p.get(k)]


class CursorLike(Fake):
    name = "cursor";label = "Cursor research";account_label = "Cursor"
    def __init__(self):
        super().__init__();self.cancelled = [];self.remote_cancels = [];self.runs = 0
    def run(self, request, action, store, sid, stop, tools=None):
        self.runs += 1;return {"text": "cursor", "usage": {}}
    def cancel(self, sid):self.cancelled.append(sid);return [{"run_id": "r", "acknowledged": True}]
    def cancel_remote(self, remote):self.remote_cancels.append(remote)


class Env(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();self.root = Path(self.tmp.name)
        clean = {k: v for k, v in os.environ.items() if k not in KEYS}
        clean.update(COMET_CREDENTIALS_FILE=str(self.root / "credentials.env"), COMET_TEST_ONLY_COMPOSER="1")
        self.env = mock.patch.dict(os.environ, clean, clear=True);self.env.start()
        self.servers = []

    def tearDown(self):
        for s in self.servers:s.close()
        close_all();self.env.stop();self.tmp.cleanup()

    def fake(self, script=(), models=(MODEL,)):
        server = FakeServer(script, list(models));self.servers.append(server);return server

    def configure_compatible(self, server):
        providers.save("openai-compatible", base_url=server.url)


class RouterTests(Env):
    def test_cursor_only_matches_the_single_transport(self):
        cursor = CursorLike();r = Router(lambda: cursor)
        self.assertEqual((r.default, r.name, r.label, r.account_label), ("cursor", "cursor", "Cursor research", "Cursor"))
        rows = {p["name"]: p for p in r.profiles()}
        self.assertTrue(rows["cursor"]["available"]);self.assertEqual(rows["cursor"]["hint"], "Cursor credential ready")
        self.assertFalse(rows["openai"]["available"]);self.assertIn("OPENAI_API_KEY", rows["openai"]["hint"])
        self.assertIn("OPENAI_COMPATIBLE_BASE_URL", rows["openai-compatible"]["hint"])
        self.assertNotIn("sk-", json.dumps(rows))
        with self.assertRaises(ValueError):r.profile("openai")

    def test_scans_run_on_their_own_provider(self):
        server = self.fake([(200, reply("from-compatible"), {})]);self.configure_compatible(server)
        cursor = CursorLike();r = Router(lambda: cursor)
        store = mock.Mock();store.session.side_effect = lambda sid: {"profile": {"a": "cursor", "b": "openai-compatible"}[sid]}
        self.assertEqual(r.run({"prompt": "p", "model": MODEL}, action(), _Store(store, FakeStore()), "a",
                               threading.Event())["text"], "cursor")
        out = r.run({"prompt": "p", "model": MODEL, "params": []}, action(), _Store(store, FakeStore()), "b", threading.Event())
        self.assertEqual(out["text"], "from-compatible");self.assertEqual(cursor.runs, 1)
        self.assertEqual(len(server.posts()), 1)

    def test_settings_changes_need_no_restart(self):
        first = self.fake();second = self.fake()
        r = Router(lambda: CursorLike())
        self.assertFalse(r.ready("openai-compatible"))
        self.configure_compatible(first)
        t1 = r.get("openai-compatible");self.assertTrue(r.ready("openai-compatible"))
        self.assertIs(r.get("openai-compatible"), t1)
        providers.save("openai-compatible", base_url=second.url)
        t2 = r.get("openai-compatible");self.assertIsNot(t1, t2);self.assertIn(t1, r.retired)

    def test_without_cursor_another_provider_can_serve(self):
        server = self.fake();self.configure_compatible(server)
        def broken():raise ValueError("Set CURSOR_API_KEY or ~/.config/comet2/credentials.env")
        r = Router(broken)
        self.assertEqual(r.default, "openai-compatible");self.assertIn("CURSOR_API_KEY", r.errors["cursor"])
        self.assertFalse(next(p for p in r.profiles() if p["name"] == "cursor")["available"])

    def test_nothing_configured_refuses_to_start(self):
        def broken():raise ValueError("no key")
        with self.assertRaises(RuntimeError):Router(broken)

    def test_cancel_reaches_every_provider_and_saved_runs_go_to_their_own(self):
        server = self.fake();self.configure_compatible(server)
        cursor = CursorLike();r = Router(lambda: cursor);r.get("openai-compatible")
        self.assertEqual(r.cancel("s1"), [{"run_id": "r", "acknowledged": True}])
        r.cancel_remote({"run_id": "x"});self.assertEqual(cursor.remote_cancels, [{"run_id": "x"}])
        self.assertIsNone(r.cancel_remote({"provider": "openai-compatible", "phase": "running"}))


class _Store:
    """Router reads the session from the engine's store and passes its own store to the transport."""
    def __init__(self, sessions, store):self.sessions = sessions;self.store = store
    def session(self, sid):return self.sessions.session(sid)
    def remote(self, *a):return self.store.remote(*a)
    def emit_batch(self, *a):return self.store.emit_batch(*a)


class ConsoleTests(Env):
    def setUp(self):
        super().setUp()
        self.compat = self.fake([(200, reply("{}"), {})]);self.configure_compatible(self.compat)
        store = Store(self.root / "state");self.cursor = CursorLike()
        self.router = Router(lambda: self.cursor)
        self.server = Server(("127.0.0.1", 0), App(store, Engine(store, self.router), self.router))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.repo = self.root / "repo";self.repo.mkdir();(self.repo / "a.py").write_text("x=1\n")

    def tearDown(self):
        self.server.shutdown();self.server.server_close();super().tearDown()

    def get(self, path):
        with urllib.request.urlopen(self.url + path) as r:return json.loads(r.read())

    def create(self, **body):
        req = urllib.request.Request(self.url + "/api/sessions", data=json.dumps({"repo": str(self.repo), **body}).encode(),
                                     headers={"Content-Type": "application/json"})
        with mock.patch.object(self.server.app.engine, "start"):
            with urllib.request.urlopen(req) as r:return json.loads(r.read())["session"]

    def test_config_lists_every_provider_without_keys(self):
        config = self.get("/api/config")
        rows = {p["name"]: p for p in config["profiles"]}
        self.assertEqual(list(rows), ["cursor", "openai", "openai-compatible", "anthropic", "anthropic-compatible"])
        self.assertEqual({n for n, p in rows.items() if p["available"]}, {"cursor", "openai-compatible"})
        self.assertEqual(config["default_profile"], "cursor")
        self.assertEqual(config["credentials_file"], str(self.root / "credentials.env"))

    def test_models_per_provider(self):
        self.assertEqual(self.get("/api/models?provider=openai-compatible")["models"], [{"id": MODEL, "variants": []}])
        self.assertEqual(self.get("/api/cursor/models")["models"], [{"id": MODEL, "variants": []}])
        with self.assertRaises(urllib.error.HTTPError) as e:self.get("/api/models?provider=anthropic")
        self.assertEqual(e.exception.code, 400)

    def test_new_scans_record_the_chosen_provider(self):
        self.assertEqual(self.create(profile="cursor")["profile"], "cursor")
        self.assertEqual(self.create()["profile"], "cursor")
        s = self.create(profile="openai-compatible", deepdive_initial_model=MODEL)
        self.assertEqual((s["profile"], s["profile_label"], s["primary"]), ("openai-compatible", "OpenAI-compatible", MODEL))
        for bad in ({"profile": "openai-compatible"}, {"profile": "anthropic", "deepdive_initial_model": MODEL}):
            req = urllib.request.Request(self.url + "/api/sessions", data=json.dumps({"repo": str(self.repo), **bad}).encode(),
                                         headers={"Content-Type": "application/json"})
            with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(req)
            self.assertEqual(e.exception.code, 400)

    def test_scan_resumes_on_its_provider_while_it_is_configured(self):
        s = self.create(profile="openai-compatible", deepdive_initial_model=MODEL)
        engine = self.server.app.engine;engine.store.patch(s["id"], status="paused")
        with mock.patch.object(engine, "start"):engine.resume(s["id"])
        providers.save("openai-compatible", clear=True)
        engine.store.patch(s["id"], status="paused")
        with self.assertRaises(ValueError):engine.resume(s["id"])


if __name__ == "__main__":
    unittest.main()
