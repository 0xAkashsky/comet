"""Anthropic Messages transport against a local fake server (offline; composer-2.5 on 127.0.0.1 only)."""
import json
import threading
import unittest
from unittest import mock

from comet import transport as contract
from comet.anthropic_messages import AnthropicMessages, usage_of, request_options, mark_cache
from comet.openai_chat import ProviderError
from comet.state import QuotaStop
from test_openai_chat import Base, FakeServer, FakeStore, FakeTools, action, MODEL

KEY = "sk-ant-api03-localfaketestkey01"


def message(blocks, stop="end_turn", usage=None):
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": MODEL, "content": blocks,
            "stop_reason": stop, "stop_sequence": None,
            "usage": usage if usage is not None else {"input_tokens": 50, "output_tokens": 10, "cache_creation_input_tokens": 30,
                                                      "cache_read_input_tokens": 20, "output_tokens_details": {"thinking_tokens": 4}}}


def use(i, name, args):
    return {"type": "tool_use", "id": f"toolu_{i}", "name": name, "input": args}


THINKING = {"type": "thinking", "thinking": "I should read the file first.", "signature": "sig-abc=="}


class AnthropicBase(Base):
    def anthropic(self, script=(), official=False, models=None, configured=(), delay=0):
        self.server = FakeServer(script, models, delay)
        name = "anthropic" if official else "anthropic-compatible"
        return AnthropicMessages(name, settings={"api_key": KEY, "base_url": self.server.url, "models": list(configured)})


class ToolLoopTests(AnthropicBase):
    def test_tool_loop_echoes_the_turn_and_returns_the_submitted_answer(self):
        t = self.anthropic([
            (200, message([THINKING, {"type": "text", "text": "Reading."}, use(0, "read", {"reads": [{"file": "a.py", "start": 1}]}),
                           {"type": "tool_use", "id": "toolu_1", "name": "read", "input": "not-an-object"}], stop="tool_use"), {}),
            (200, message([use(2, "submit", {"answer": {"action": "done", "summary": "ok"}})], stop="tool_use"), {})])
        tools = FakeTools()
        out = self.run_once(t, tools)
        self.assertEqual(json.loads(out["text"]), {"action": "done", "summary": "ok"})
        posts = self.server.posts();self.assertEqual(len(posts), 2)
        method, path, headers, first = posts[0]
        self.assertEqual(path, "/v1/messages")
        self.assertEqual((headers["anthropic-version"], headers["x-api-key"], headers["Authorization"]),
                         ("2023-06-01", KEY, "Bearer " + KEY))
        self.assertEqual(first["max_tokens"], 16384);self.assertEqual(first["tool_choice"], {"type": "auto"})
        self.assertEqual(first["tools"][0], {"name": "read", "description": "Read lines",
                                             "input_schema": {"type": "object", "properties": {"reads": {"type": "array"}}}})
        self.assertEqual(first["messages"], [{"role": "user", "content": [{"type": "text", "text": "Review service.py"}]}])
        second = posts[1][3]["messages"]
        # the assistant turn comes back exactly as received, thinking block and signature included
        self.assertEqual(second[1], {"role": "assistant", "content": [THINKING, {"type": "text", "text": "Reading."},
                         use(0, "read", {"reads": [{"file": "a.py", "start": 1}]}),
                         {"type": "tool_use", "id": "toolu_1", "name": "read", "input": "not-an-object"}]})
        results = second[2]["content"]
        self.assertEqual(second[2]["role"], "user")
        self.assertEqual([(r["type"], r["tool_use_id"], r["is_error"]) for r in results],
                         [("tool_result", "toolu_0", False), ("tool_result", "toolu_1", True)])
        self.assertEqual([n for n, _ in tools.seen], ["read", "submit"])
        self.assertEqual(out["usage"], {"input_tokens": 200, "output_tokens": 20, "cache_read_tokens": 40, "reasoning_tokens": 8})
        self.assertNotIn(KEY, json.dumps(self.store.events) + json.dumps(self.store.remotes))

    def test_official_api_caches_the_prompt_and_the_newest_results(self):
        t = self.anthropic([(200, message([use(i, "read", {"reads": []})], stop="tool_use"), {}) for i in range(4)] +
                           [(200, message([{"type": "text", "text": "DONE"}]), {})], official=True)
        self.run_once(t, FakeTools())
        posts = self.server.posts()
        self.assertEqual(posts[0][2]["anthropic-version"], "2026-10-21");self.assertNotIn("Authorization", posts[0][2])
        for _, _, _, body in posts:
            marks = [b for m in body["messages"] if isinstance(m["content"], list) for b in m["content"] if "cache_control" in b]
            self.assertLessEqual(len(marks), 4)
            self.assertIn("cache_control", body["messages"][0]["content"][0])
        last = posts[-1][3]["messages"]
        self.assertIn("cache_control", last[-1]["content"][-1])
        self.assertNotIn("cache_control", last[2]["content"][-1])        # older rolling breakpoint removed

    def test_compatible_endpoints_get_no_cache_markers(self):
        t = self.anthropic([(200, message([{"type": "text", "text": "x"}]), {})])
        self.run_once(t)
        self.assertNotIn("cache_control", json.dumps(self.server.posts()[0][3]))

    def test_paused_turn_is_continued(self):
        t = self.anthropic([(200, message([{"type": "text", "text": "partial"}], stop="pause_turn"), {}),
                            (200, message([use(0, "submit", {"answer": {"action": "done"}})], stop="tool_use"), {})])
        out = self.run_once(t, FakeTools())
        self.assertEqual(json.loads(out["text"]), {"action": "done"})
        self.assertEqual(self.server.posts()[1][3]["messages"][-1]["role"], "assistant")

    def test_parameters(self):
        self.assertEqual(request_options([{"id": "effort", "value": "high"}, {"id": "thinking", "value": "disabled"},
                                          {"id": "max_tokens", "value": "64000"}, {"id": "temperature", "value": 1},
                                          {"id": "effort", "value": "extreme"}]),
                         {"max_tokens": 64000, "output_config": {"effort": "high"}, "thinking": {"type": "disabled"}})

    def test_usage(self):
        self.assertEqual(usage_of([{"input_tokens": 10, "output_tokens": 2, "cache_read_input_tokens": None,
                                    "cache_creation_input_tokens": None}]),
                         {"input_tokens": 10, "output_tokens": 2, "cache_read_tokens": 0, "reasoning_tokens": 0})
        self.assertEqual(usage_of([{"input_tokens": 10}]), {})
        self.assertEqual(usage_of([]), {})

    def test_cache_marks_stay_within_the_limit(self):
        msgs = [{"role": "user", "content": [{"type": "text", "text": "p", "cache_control": {"type": "ephemeral"}}]}]
        for i in range(6):
            msgs += [{"role": "assistant", "content": [use(i, "read", {})]},
                     {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"toolu_{i}", "content": "x"}]}]
            mark_cache(msgs)
        self.assertEqual(sum("cache_control" in b for m in msgs for b in m["content"]), 2)

    def test_half_sent_run_is_never_resent(self):
        t = self.anthropic()
        out = self.run_once(t, FakeTools(), act=action("sent", remote={"phase": "running"}))
        self.assertTrue(out["transient"]);self.assertEqual(self.server.posts(), [])


class ErrorTests(AnthropicBase):
    def err(self, status, kind, text, code=None, headers=None):
        e = {"type": kind, "message": text}
        if code:e["details"] = {"error_code": code}
        return (status, {"type": "error", "error": e, "request_id": "req_1"}, headers or {})

    def test_overload_and_rate_limits_are_retried(self):
        t = self.anthropic([self.err(529, "overloaded_error", "Overloaded"), self.err(429, "rate_limit_error", "slow down",
                            headers={"retry-after": "0"}), (200, message([{"type": "text", "text": "ok"}]), {})])
        self.assertEqual(self.run_once(t)["text"], "ok");self.assertEqual(len(self.server.posts()), 3)

    def test_should_retry_false_is_respected(self):
        t = self.anthropic([self.err(429, "rate_limit_error", "no", headers={"x-should-retry": "false"})])
        self.assertTrue(self.run_once(t)["transient"]);self.assertEqual(len(self.server.posts()), 1)

    def test_billing_problems_stop_the_scan(self):
        for case in (self.err(400, "invalid_request_error", "Your credit balance is too low to access the Anthropic API."),
                     self.err(402, "billing_error", "Payment required"),
                     self.err(429, "rate_limit_error", "Spend limit reached", code="enforced_spend_limit_reached")):
            t = self.anthropic([case])
            with self.assertRaises(QuotaStop):self.run_once(t)
            self.assertEqual(len(self.server.posts()), 1);self.server.close()

    def test_bad_key_and_unknown_model(self):
        t = self.anthropic([self.err(401, "authentication_error", f"invalid x-api-key {KEY}")])
        with self.assertRaises(ProviderError) as e:self.run_once(t)
        self.assertNotIn("localfaketestkey", str(e.exception));self.server.close()
        t = self.anthropic([self.err(404, "not_found_error", "model: nope")])
        with self.assertRaises(ProviderError):self.run_once(t)


class ModelAndContractTests(AnthropicBase):
    def test_models_are_paged(self):
        t = self.anthropic()
        self.server.pages = [{"data": [{"type": "model", "id": "other-1"}], "has_more": True, "first_id": "other-1", "last_id": "other-1"},
                             {"data": [{"type": "model", "id": MODEL}], "has_more": False, "first_id": MODEL, "last_id": MODEL}]
        self.assertEqual(t.models(), [{"id": MODEL, "variants": []}])
        paths = [r[1] for r in self.server.requests]
        self.assertEqual(paths, ["/v1/models?limit=1000", "/v1/models?limit=1000&after_id=other-1"])

    def test_contract_and_base_paths(self):
        t = self.anthropic()
        self.assertEqual(contract.missing(t), [])
        self.assertEqual(contract.profile_of(t)[0], "anthropic-compatible")
        bare = AnthropicMessages("anthropic", settings={"api_key": KEY, "base_url": "https://api.anthropic.com"})
        self.assertEqual(bare.path + bare.prefix + "/messages", "/v1/messages")
        proxy = AnthropicMessages("anthropic-compatible", settings={"api_key": "", "base_url": "https://openrouter.ai/api"})
        self.assertEqual(proxy.path + proxy.prefix + "/messages", "/api/v1/messages")

    def test_test_mode_guard(self):
        t = self.anthropic()
        with self.assertRaises(ValueError):
            t.run({"prompt": "x", "model": "claude-real", "params": []}, action(), FakeStore(), "sid", threading.Event())
        self.assertEqual(self.server.requests, [])


class EngineEndToEndTests(AnthropicBase):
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
            t = self.anthropic([
                (200, message([THINKING, use(0, "read", {"reads": [{"file": "service.py", "start": 1, "end": 2}]})], stop="tool_use"), {}),
                (200, message([use(1, "submit", first)], stop="tool_use"), {}),
                (200, message([use(2, "submit", {"answer": {"action": "record", "records": [record("PATH", "3")]}})], stop="tool_use"), {})],
                official=True)
            s = harness.session(t);sid = s["id"];source = harness.source(sid)
            tid = harness.store.task(sid, "investigate", {"name": "lead", "turn": 0, "files": ["service.py"], "observations": [],
                                                          "evidence": TRACE, "plan": {"policy": "adaptive", "impact_rung": 4}})
            harness.engine.step(sid, harness.store.tasks(sid)[0], source, threading.Event())
            task = next(x for x in harness.store.tasks(sid) if x["id"] == tid)
            self.assertEqual(task["state"], "done")
            self.assertEqual(sorted(f'{r["kind"]}:{r["key"]}' for r in harness.store.workflow(sid)),
                             ["BEDROCK:contract", "PATH:1", "PATH:2", "PATH:3", "TRIAGE:exploitability"])
            posts = self.server.posts()
            self.assertIn("1: def read", posts[1][3]["messages"][2]["content"][0]["content"])
            rejected = json.loads(posts[2][3]["messages"][4]["content"][0]["content"])
            self.assertFalse(rejected["complete"]);self.assertIn("PATH:3", rejected["missing"])
            response = json.loads(harness.store.actions(sid)[0]["response"])
            self.assertEqual(response["usage"]["input_tokens"], 300);self.assertEqual(response["usage"]["cache_read_tokens"], 60)
            self.assertEqual(s["profile"], "anthropic")
        finally:core.CoreTests.tearDown(harness)


if __name__ == "__main__":
    unittest.main()
