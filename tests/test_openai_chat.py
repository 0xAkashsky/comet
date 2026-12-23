"""OpenAI Chat Completions transport against a local fake server. Offline: no request leaves this machine, and the
COMET_TEST_ONLY_COMPOSER guard is exercised, not bypassed (every call uses composer-2.5 on 127.0.0.1)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from comet import openai_chat, pricing, providers
from comet.openai_chat import OpenAIChat, ProviderError, usage_of
from comet.state import Paused, QuotaStop, Store, close_all
from comet.engine import Engine

MODEL = "composer-2.5"


def reply(content=None, calls=None, usage=None, finish=None):
    message = {"role": "assistant", "content": content}
    if calls:message["tool_calls"] = [{"id": f"call_{i}", "type": "function",
                                       "function": {"name": n, "arguments": a}} for i, (n, a) in enumerate(calls)]
    return {"id": "chatcmpl-1", "object": "chat.completion",
            "choices": [{"index": 0, "message": message, "finish_reason": finish or ("tool_calls" if calls else "stop")}],
            "usage": usage if usage is not None else {"prompt_tokens": 100, "completion_tokens": 10,
                                                      "prompt_tokens_details": {"cached_tokens": 40},
                                                      "completion_tokens_details": {"reasoning_tokens": 3}}}


class FakeServer:
    """Answers each POST /chat/completions with the next scripted (status, body, headers) and records requests."""
    def __init__(self, script=(), models=None, delay=0):
        self.script = list(script);self.requests = [];self.models = models;self.delay = delay;self.pages = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):pass
            def send(self, status, body, headers=None):
                data = json.dumps(body).encode()
                self.send_response(status);self.send_header("Content-Type", "application/json")
                for k, v in (headers or {}).items():self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)));self.end_headers();self.wfile.write(data)
            def do_GET(self):
                outer.requests.append(("GET", self.path, dict(self.headers), None))
                if outer.pages:return self.send(200, outer.pages.pop(0))
                if outer.models is None:return self.send(404, {"error": {"message": "no listing", "type": "not_found"}})
                self.send(200, {"object": "list", "data": [{"id": m, "object": "model"} for m in outer.models]})
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append(("POST", self.path, dict(self.headers), body))
                if outer.delay:time.sleep(outer.delay)
                status, payload, headers = outer.script.pop(0) if outer.script else (500, {"error": {"message": "empty"}}, {})
                try:self.send(status, payload, headers)
                except OSError:pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/v1"

    def posts(self):
        return [r for r in self.requests if r[0] == "POST"]

    def close(self):
        self.httpd.shutdown();self.httpd.server_close()


class FakeStore:
    def __init__(self):self.remotes = [];self.events = []
    def remote(self, aid, value):self.remotes.append(json.loads(json.dumps(value)))
    def emit_batch(self, sid, kind, items):self.events += [(kind, x) for _, x in items]


class FakeTools:
    """HostTools' surface: submit completes the run; read returns a line."""
    def __init__(self):self.complete = False;self.evidence = [];self.calls = [];self.answer = None;self.seen = []
    def specs(self):
        return {"read": {"description": "Read lines", "input_schema": {"type": "object", "properties": {"reads": {"type": "array"}}}},
                "submit": {"description": "Send the answer", "input_schema": {"type": "object", "properties": {"answer": {"type": "object"}}}}}
    def bind(self, persist):self.persist = persist
    def call(self, name, args):
        self.seen.append((name, args));self.calls.append({"tool": name, "ok": True, "ms": 1})
        if name == "submit":
            self.answer = args.get("answer");self.complete = True
            self.persist({"text": json.dumps(self.answer), "evidence": []})
            return json.dumps({"complete": True, "next": "Complete: reply DONE."})
        return json.dumps({"lines": ["1: def f(): pass"]})
    def final_text(self):return json.dumps(self.answer) if self.answer is not None else None


def action(state="prepared", remote=None, response=None):
    return {"id": "a1", "state": state, "remote": json.dumps(remote) if remote else None,
            "response": json.dumps(response) if response else None}


class Base(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"COMET_TEST_ONLY_COMPOSER": "1"});self.env.start()
        self.patch_wait = mock.patch.object(openai_chat, "MAX_WAIT", 0);self.patch_wait.start()

    def tearDown(self):
        self.patch_wait.stop();self.env.stop()
        if getattr(self, "server", None):self.server.close()

    def transport(self, script=(), models=None, configured=(), delay=0, key="sk-test-localfakekey0001"):
        self.server = FakeServer(script, models, delay)
        return OpenAIChat("openai-compatible", settings={"api_key": key, "base_url": self.server.url,
                                                          "models": list(configured)})

    def run_once(self, t, tools=None, act=None, stop=None, params=None):
        self.store = FakeStore()
        return t.run({"prompt": "Review service.py", "model": MODEL, "params": params or []}, act or action(), self.store,
                     "sid", stop or threading.Event(), tools=tools)


class ToolLoopTests(Base):
    def test_tool_loop_sends_results_back_and_returns_the_submitted_answer(self):
        t = self.transport([(200, reply(calls=[("read", '{"reads":[{"file":"a.py","start":1}]}'), ("read", '{"reads": [bad')]), {}),
                            (200, reply(calls=[("submit", '{"answer":{"action":"done","summary":"ok"}}')]), {}),
                            (200, reply("DONE"), {})])
        tools = FakeTools()
        out = self.run_once(t, tools)
        self.assertEqual(json.loads(out["text"]), {"action": "done", "summary": "ok"})
        self.assertEqual(out["status"], "finished")
        # submit completed the run: no third request was needed
        posts = self.server.posts();self.assertEqual(len(posts), 2)
        first = posts[0][3]
        self.assertEqual(first["model"], MODEL);self.assertEqual(first["tool_choice"], "auto")
        self.assertEqual(first["tools"][0], {"type": "function", "function": {"name": "read", "description": "Read lines",
                         "parameters": {"type": "object", "properties": {"reads": {"type": "array"}}}}})
        self.assertEqual(first["messages"], [{"role": "user", "content": "Review service.py"}])
        second = posts[1][3]["messages"]
        self.assertEqual(second[1]["role"], "assistant");self.assertEqual(len(second[1]["tool_calls"]), 2)
        self.assertEqual([m["tool_call_id"] for m in second[2:]], ["call_0", "call_1"])
        self.assertIn("not valid JSON", second[3]["content"])          # bad arguments go back to the model
        self.assertEqual([n for n, _ in tools.seen], ["read", "submit"])  # the broken call never reached the host
        self.assertEqual(posts[0][2]["Authorization"], "Bearer sk-test-localfakekey0001")
        self.assertEqual(out["usage"], {"input_tokens": 200, "output_tokens": 20, "cache_read_tokens": 80, "reasoning_tokens": 6})
        self.assertEqual(self.store.remotes[0]["phase"], "sending")
        self.assertNotIn("sk-test-localfakekey0001", json.dumps(self.store.events) + json.dumps(self.store.remotes))

    def test_plain_call_without_tools(self):
        t = self.transport([(200, reply('{"action":"done"}'), {})])
        out = self.run_once(t, params=[{"id": "reasoning_effort", "value": "high"}, {"id": "evil", "value": "x"}])
        self.assertEqual(out["text"], '{"action":"done"}')
        body = self.server.posts()[0][3]
        self.assertNotIn("tools", body);self.assertEqual(body["reasoning_effort"], "high");self.assertNotIn("evil", body)

    def test_missing_usage_makes_usage_unknown_not_zero(self):
        t = self.transport([(200, reply("x", usage={}), {})])
        self.assertEqual(self.run_once(t)["usage"], {})
        self.assertEqual(usage_of([{"prompt_tokens": 5, "completion_tokens": 1}, None]), {})

    def test_saved_answers_are_replayed_without_a_request(self):
        t = self.transport()
        out = self.run_once(t, act=action("received", response={"text": "saved"}))
        self.assertEqual(out["text"], "saved");self.assertEqual(self.server.posts(), [])

    def test_half_sent_run_is_never_resent(self):
        t = self.transport()
        remote = {"phase": "running", "partial": {"text": '{"action":"record"}', "evidence": [{"id": "e1"}]}}
        out = self.run_once(t, FakeTools(), act=action("sent", remote=remote))
        self.assertEqual(self.server.posts(), [])
        self.assertEqual((out["status"], out["transient"], out["text"]), ("interrupted", False, '{"action":"record"}'))
        out = self.run_once(t, FakeTools(), act=action("sent", remote={"phase": "sending"}))
        self.assertTrue(out["transient"]);self.assertEqual(self.server.posts(), [])


class ErrorTests(Base):
    def test_rate_limit_is_retried(self):
        t = self.transport([(429, {"error": {"message": "Rate limit reached", "type": "rate_limit_error", "code": "slow_down"}},
                             {"Retry-After": "0"}), (503, {"error": {"code": "server_is_overloaded"}}, {}), (200, reply("ok"), {})])
        self.assertEqual(self.run_once(t)["text"], "ok");self.assertEqual(len(self.server.posts()), 3)

    def test_billing_errors_stop_the_scan(self):
        for body in ({"error": {"message": "You exceeded your current quota", "type": "insufficient_quota", "code": "insufficient_quota"}},
                     {"error": {"message": "No credit", "type": "insufficient_quota", "code": "credit_balance_exhausted"}}):
            t = self.transport([(429, body, {})])
            with self.assertRaises(QuotaStop):self.run_once(t)
            self.assertEqual(len(self.server.posts()), 1);self.server.close()

    def test_bad_key_stops_with_the_reason_and_hides_the_key(self):
        t = self.transport([(401, {"error": {"message": "Incorrect API key provided: sk-test-localfakekey0001",
                                             "type": "invalid_request_error", "code": "invalid_api_key"}}, {})])
        with self.assertRaises(ProviderError) as e:self.run_once(t)
        self.assertNotIn("localfakekey", str(e.exception));self.assertIn("refused the API key", str(e.exception))

    def test_repeated_server_errors_become_a_retryable_result(self):
        t = self.transport([(500, {"error": {"message": "boom"}}, {})] * openai_chat.ATTEMPTS)
        out = self.run_once(t, FakeTools())
        self.assertTrue(out["transient"]);self.assertIn("after", out["error"])
        self.assertEqual(len(self.server.posts()), openai_chat.ATTEMPTS)

    def test_other_client_errors_are_not_retried(self):
        t = self.transport([(400, {"error": {"message": "maximum context length exceeded", "type": "invalid_request_error"}}, {})])
        out = self.run_once(t);self.assertTrue(out["transient"]);self.assertEqual(len(self.server.posts()), 1)

    def test_pause_cancels_a_request_in_flight(self):
        t = self.transport([(200, reply("late"), {})], delay=3);stop = threading.Event();result = {}
        def go():
            try:result["out"] = self.run_once(t, stop=stop)
            except Exception as e:result["error"] = e
        worker = threading.Thread(target=go);worker.start()
        time.sleep(.5);stop.set();t.cancel("sid");worker.join(5)
        self.assertFalse(worker.is_alive());self.assertIsInstance(result.get("error"), Paused)


class GuardAndModelTests(Base):
    def test_test_mode_allows_only_composer_on_this_machine(self):
        t = self.transport()
        with self.assertRaises(ValueError):
            t.run({"prompt": "x", "model": "gpt-real", "params": []}, action(), FakeStore(), "sid", threading.Event())
        remote = OpenAIChat("openai", settings={"api_key": "sk-proj-notused000000001", "base_url": "https://api.openai.com/v1"})
        with self.assertRaises(ValueError):
            remote.run({"prompt": "x", "model": MODEL, "params": []}, action(), FakeStore(), "sid", threading.Event())
        with self.assertRaises(ValueError):remote.models()
        self.assertEqual(self.server.requests, [])

    def test_models_listed_or_configured(self):
        t = self.transport(models=["composer-2.5", "other"], configured=["composer-2.5"])
        self.assertEqual(t.models(), [{"id": "composer-2.5", "variants": []}])
        self.server.close()
        t = self.transport(models=None, configured=["composer-2.5"])
        self.assertEqual([m["id"] for m in t.models()], ["composer-2.5"])
        self.server.close()
        t = self.transport(models=None)
        with self.assertRaises(ValueError):t.models()

    def test_meets_the_transport_contract(self):
        from comet import transport
        t = self.transport()
        self.assertEqual(transport.missing(t), [])
        self.assertEqual(transport.profile_of(t), ("openai-compatible", "OpenAI-compatible", "OpenAI-compatible"))


class SettingsAndPricingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();root = Path(self.tmp.name)
        keys = [p[k] for p in providers.PROVIDERS.values() for k in ("key_env", "base_env", "models_env") if p.get(k)]
        clean = {k: v for k, v in os.environ.items() if k not in keys}
        clean.update(COMET_CREDENTIALS_FILE=str(root / "credentials.env"), COMET_PRICES_FILE=str(root / "prices.json"))
        self.env = mock.patch.dict(os.environ, clean, clear=True);self.env.start()
        self.root = root

    def tearDown(self):
        close_all();self.env.stop();self.tmp.cleanup()

    def test_settings_need_a_key_for_openai_and_an_endpoint_for_compatible(self):
        with self.assertRaises(ValueError):providers.settings("openai")
        with self.assertRaises(ValueError):providers.settings("openai-compatible")
        providers.save("openai-compatible", base_url="http://localhost:11434/v1", models="qwen3:32b, llama3.3")
        cfg = providers.settings("openai-compatible")
        self.assertEqual((cfg["base_url"], cfg["models"], cfg["api_key"]), ("http://localhost:11434/v1", ["qwen3:32b", "llama3.3"], ""))
        with self.assertRaises(ValueError):providers.save("openai-compatible", models="bad model id")
        self.assertEqual(providers.status("openai-compatible")[0]["models"], ["qwen3:32b", "llama3.3"])

    def test_custom_prices_apply_only_to_models_cursor_does_not_price(self):
        usage = {"input_tokens": 1_000_000, "output_tokens": 1_000_000, "cache_read_tokens": 0}
        self.assertIsNone(pricing.call_cost("gpt-x", [], usage));self.assertFalse(pricing.priced("gpt-x"))
        (self.root / "prices.json").write_text(json.dumps({"gpt-x": {"input": 1.25, "cached_input": 0.125, "output": 10},
                                                           "composer-2.5": {"input": 99, "output": 99}, "broken": {"input": "x"}}))
        self.assertEqual(pricing.call_cost("gpt-x", [], usage), 11.25);self.assertTrue(pricing.priced("gpt-x"))
        self.assertEqual(pricing.call_cost("composer-2.5", [], usage), 3.0)   # Cursor's table always wins
        self.assertFalse(pricing.priced("broken"))

    def test_scan_records_the_provider_and_warns_about_unpriced_models(self):
        repo = self.root / "repo";repo.mkdir();(repo / "a.py").write_text("x=1\n")
        store = Store(self.root / "state")
        t = OpenAIChat("openai-compatible", settings={"api_key": "", "base_url": "http://127.0.0.1:9/v1"})
        # Test mode allows only composer-2.5, so pretend this endpoint's composer-2.5 has no price.
        with mock.patch("comet.engine.priced", return_value=False):s = Engine(store, t).create(repo, primary=MODEL)
        self.assertEqual(s["profile"], "openai-compatible")
        self.assertIn("composer-2.5 has no price", json.dumps(store.log_tail(s["id"])))
        cursor_scan = Engine(store, FakeCursorLike()).create(repo)
        self.assertNotIn("has no price", json.dumps(store.log_tail(cursor_scan["id"])))


class EngineEndToEndTests(Base):
    """The real engine and HostTools behind this transport: the harness's investigate scenario, sent as tool calls."""
    def test_engine_runs_a_tool_stage_through_the_transport(self):
        import test_core as core
        from test_harness import HarnessEngineTests
        from workflow_fixture import record, TRACE, DEEP
        harness = HarnessEngineTests("test_host_tools_check_each_submit_and_commit_only_the_final_answer")
        core.CoreTests.setUp(harness)
        try:
            bad = record("PATH", "3");del bad["data"]["falsifier"]
            first = {"answer": {"action": "done", "disposition": "refuted", "reason": "tenant scoped", "evidence": ["service.py:1-2"],
                     "records": [record("PATH", "1"), record("PATH", "2"), bad, record("BEDROCK", "contract"),
                                 record("TRIAGE", "exploitability", triage=DEEP)]}}
            second = {"answer": {"action": "record", "records": [record("PATH", "3")]}}
            t = self.transport([
                (200, reply(calls=[("read", json.dumps({"reads": [{"file": "service.py", "start": 1, "end": 2}]}))]), {}),
                (200, reply(calls=[("submit", json.dumps(first))]), {}),
                (200, reply(calls=[("submit", json.dumps(second))]), {})])
            s = harness.session(t);sid = s["id"];source = harness.source(sid)
            tid = harness.store.task(sid, "investigate", {"name": "lead", "turn": 0, "files": ["service.py"], "observations": [],
                                                          "evidence": TRACE, "plan": {"policy": "adaptive", "impact_rung": 4}})
            harness.engine.step(sid, harness.store.tasks(sid)[0], source, threading.Event())
            task = next(x for x in harness.store.tasks(sid) if x["id"] == tid)
            self.assertEqual(task["state"], "done")
            self.assertEqual(sorted(f'{r["kind"]}:{r["key"]}' for r in harness.store.workflow(sid)),
                             ["BEDROCK:contract", "PATH:1", "PATH:2", "PATH:3", "TRIAGE:exploitability"])
            posts = self.server.posts();self.assertEqual(len(posts), 3)
            self.assertIn("HOST TOOLS", posts[0][3]["messages"][0]["content"])
            read_result = posts[1][3]["messages"][2]["content"]
            self.assertIn("1: def read", read_result)                       # real HostTools read the snapshot
            rejected = json.loads(posts[2][3]["messages"][4]["content"])
            self.assertFalse(rejected["complete"]);self.assertIn("PATH:3", rejected["missing"])
            action = harness.store.actions(sid)[0]
            self.assertIsNotNone(action["cost"])                            # composer-2.5 is priced
            self.assertEqual(json.loads(action["response"])["usage"]["input_tokens"], 300)
        finally:core.CoreTests.tearDown(harness)


class FakeCursorLike:
    def models(self):return [{"id": MODEL, "variants": []}]
    def cancel(self, sid):return []
    def close(self):pass


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        from comet.__main__ import main
        with mock.patch("sys.argv", ["comet", *argv]), mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit) as e:main()
        return e.exception.code

    def test_cli_rules(self):
        self.assertEqual(self.run_cli("scan", "--provider", "openai-compatible", "--repo", "."), 2)
        self.assertEqual(self.run_cli("scan", "--provider", "anthropic"), 2)


if __name__ == "__main__":
    unittest.main()
