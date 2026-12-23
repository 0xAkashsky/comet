"""Anthropic Messages transport: Anthropic and Anthropic-compatible endpoints (LiteLLM, OpenRouter, Ollama...).

Shares HTTP, retries, cancel, interruption and the test-mode guard with the OpenAI transport (comet/openai_chat.py)
and follows the same contract (comet/transport.py). What differs, per the official docs (docs/providers.md):
- tools are {name, description, input_schema}; tool_use input arrives as an object, not a JSON string
- the assistant turn is echoed back unchanged (thinking blocks included, in order), then ONE user message whose
  content starts with a tool_result for every tool_use of that turn
- max_tokens is required; thinking is adaptive with an effort level; tool_choice is always auto
- input_tokens EXCLUDES cache reads and writes, so Comet's input is input + cache_read + cache_creation
- on the official API the prompt and the newest tool results carry cache_control breakpoints, so later rounds of a
  run re-read the shared prefix at the cache price
"""
import json
import os

from .openai_chat import OpenAIChat, Transient, ProviderError, test_guard, RETRY_STATUS
from .source import redact
from .state import Paused, QuotaStop, ReconciliationRequired, now
from . import openai_chat
import http.client

# Official API version (docs/providers.md). Compatible endpoints get the long-supported original version.
API_VERSION = "2026-10-21"
COMPATIBLE_API_VERSION = "2023-06-01"
# Required by the API and counted with thinking. Override per scan with the max_tokens parameter.
DEFAULT_MAX_TOKENS = 16384
PARAMS = {"max_tokens": int, "effort": str, "thinking": str}
EFFORTS = {"low", "medium", "high", "xhigh", "max"}
# Spend caps and billing problems: retrying never helps.
QUOTA_CODES = {"enforced_spend_limit_reached"}
QUOTA_WORDS = ("credit balance", "billing", "spend limit")
MAX_MODEL_PAGES = 10


def usage_of(rounds):
    """Comet usage from every round's Anthropic usage; {} when any round did not report input or output tokens."""
    total = {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "reasoning_tokens": 0}
    if not rounds:return {}
    for u in rounds:
        if not isinstance(u, dict):return {}
        try:
            fresh = int(u["input_tokens"]);out = int(u["output_tokens"])
            read = int(u.get("cache_read_input_tokens") or 0);write = int(u.get("cache_creation_input_tokens") or 0)
            thinking = int(((u.get("output_tokens_details") or {}).get("thinking_tokens")) or 0)
        except (KeyError, TypeError, ValueError):return {}
        if min(fresh, out, read, write, thinking) < 0:return {}
        total["input_tokens"] += fresh + read + write;total["output_tokens"] += out
        total["cache_read_tokens"] += read;total["reasoning_tokens"] += thinking
    return total


def request_options(params):
    """Body fields from the scan's model parameters; unknown or invalid values are ignored."""
    out = {"max_tokens": DEFAULT_MAX_TOKENS}
    for p in params or []:
        if not isinstance(p, dict) or p.get("id") not in PARAMS:continue
        try:value = PARAMS[p["id"]](p.get("value"))
        except (TypeError, ValueError):continue
        if p["id"] == "max_tokens" and value > 0:out["max_tokens"] = value
        elif p["id"] == "effort" and value in EFFORTS:out["output_config"] = {"effort": value}
        elif p["id"] == "thinking" and value in ("adaptive", "disabled"):out["thinking"] = {"type": value}
    return out


def tool_specs(tools):
    return [{"name": name, "description": spec["description"], "input_schema": spec["input_schema"]}
            for name, spec in tools.specs().items()]


def is_error(result):
    try:return isinstance(json.loads(result), dict) and "error" in json.loads(result)
    except (TypeError, ValueError):return False


def mark_cache(messages):
    """Two breakpoints at most: the prompt (first block) and the newest user turn (its last block). Older rolling
    breakpoints are removed so a long run never passes the limit of four."""
    for i, m in enumerate(messages):
        if m["role"] != "user" or not isinstance(m["content"], list):continue
        for j, block in enumerate(m["content"]):
            if i == 0 and j == 0:continue
            block.pop("cache_control", None)
    last = messages[-1]
    if last["role"] == "user" and isinstance(last["content"], list) and last["content"]:
        last["content"][-1]["cache_control"] = {"type": "ephemeral"}


class AnthropicMessages(OpenAIChat):
    format = "anthropic-messages"

    def __init__(self, provider_name, root=None, settings=None):
        super().__init__(provider_name, root, settings)
        self.official = provider_name == "anthropic"
        self.version = os.environ.get("COMET_ANTHROPIC_VERSION") or (API_VERSION if self.official else COMPATIBLE_API_VERSION)
        self.caching = self.official
        # https://api.anthropic.com -> /v1/messages; a base that already ends in /v1 -> /messages
        self.prefix = "" if self.path.endswith("/v1") else "/v1"

    def _headers(self):
        h = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "comet-research",
             "anthropic-version": self.version}
        if self.key:
            h["x-api-key"] = self.key
            # Proxies such as OpenRouter read the Bearer form; the official API takes x-api-key.
            if not self.official:h["Authorization"] = "Bearer " + self.key
        return h

    def _error(self, status, data, raw):
        err = (data or {}).get("error") if isinstance(data, dict) else None
        if isinstance(err, dict):
            kind = str(err.get("type") or "");message = str(err.get("message") or "")
            code = str(((err.get("details") or {}).get("error_code")) or "")
        else:
            kind = "";code = "";message = str(err or raw or "")
        return code, kind, redact(f"HTTP {status} {kind}{(' ' + code) if code else ''}: {message}".strip())[:400]

    def _classify(self, status, data, raw, headers):
        code, kind, message = self._error(status, data, raw)
        lowered = message.lower()
        if status == 402 or kind == "billing_error" or code in QUOTA_CODES or \
                (status in (400, 429) and any(w in lowered for w in QUOTA_WORDS)):
            return "quota", message
        if status in (401, 403) or kind in ("authentication_error", "permission_error"):return "auth", message
        if status == 404 or kind == "not_found_error":return "missing", message
        if str(headers.get("x-should-retry", "")).lower() == "false":return "fail", message
        if status in RETRY_STATUS or kind in ("rate_limit_error", "overloaded_error", "api_error", "timeout_error"):
            return "retry", message
        return "fail", message

    def models(self):
        test_guard(None, self.base_url)
        listed = [];after = None
        try:
            for _ in range(MAX_MODEL_PAGES):
                query = "?limit=1000" + (f"&after_id={after}" if after else "")
                data, _ = self._request("GET", f"{self.prefix}/models{query}", None, None, None)
                rows = [m["id"] for m in data.get("data") or [] if isinstance(m, dict) and isinstance(m.get("id"), str)]
                listed += rows
                if not data.get("has_more") or not data.get("last_id") or not rows:break
                after = str(data["last_id"])
        except (Transient, ProviderError, QuotaStop) as e:
            if not self.configured_models:raise ValueError(f"{self.label} model list unavailable ({redact(str(e))[:200]}); "
                                                           "save the model ids to use for this provider") from e
        ids = sorted(set(listed) | set(self.configured_models))
        if os.environ.get("COMET_TEST_ONLY_COMPOSER") == "1":ids = [x for x in ids if x == "composer-2.5"]
        return [{"id": x, "variants": []} for x in ids]

    def run(self, request, action, store, sid, stop, tools=None):
        model = request["model"]
        test_guard(model, self.base_url)
        if action["state"] in ("received", "committed"):return json.loads(action["response"])
        if stop.is_set():raise Paused()
        remote = json.loads(action["remote"]) if action.get("remote") else {}
        aid = action["id"]
        if remote.get("phase") in ("sending", "running"):return self._interrupted(remote)
        remote.clear();remote.update(provider=self.name, model=model, phase="sending", rounds=0, request_ids=[])
        store.remote(aid, remote)
        if tools is not None:
            def persist(partial):
                remote["partial"] = partial;store.remote(aid, remote)
            tools.bind(persist)
        prompt_block = {"type": "text", "text": request["prompt"]}
        if self.caching:prompt_block["cache_control"] = {"type": "ephemeral"}
        messages = [{"role": "user", "content": [prompt_block]}]
        body = {"model": model, **request_options(request.get("params"))}
        if tools is not None:body.update(tools=tool_specs(tools), tool_choice={"type": "auto"})
        rounds = [];events = [];text = "";stop_reason = None;paused_turns = 0
        try:
            for n in range(openai_chat.MAX_ROUNDS if tools is not None else 1):
                if self.caching and n:mark_cache(messages)
                data, headers = self._request("POST", f"{self.prefix}/messages", {**body, "messages": messages}, sid, stop)
                rounds.append(data.get("usage"))
                content = [b for b in data.get("content") or [] if isinstance(b, dict)]
                stop_reason = data.get("stop_reason")
                text = "".join(b.get("text", "") for b in content if b.get("type") == "text" and isinstance(b.get("text"), str))
                uses = [b for b in content if b.get("type") == "tool_use"] if tools is not None else []
                remote["rounds"] = n + 1;remote["phase"] = "running"
                if headers.get("request-id"):remote["request_ids"] = (remote["request_ids"] + [headers["request-id"]])[-50:]
                events.append((now(), {"kind": "round", "round": n + 1, "stop_reason": stop_reason,
                                       "tool_calls": [str(b.get("name"))[:40] for b in uses], "usage": data.get("usage")}))
                store.remote(aid, remote)
                if stop_reason == "pause_turn" and not uses and tools is not None and paused_turns < 2:
                    # The model paused a long turn: send its partial turn back so it continues.
                    paused_turns += 1;messages.append({"role": "assistant", "content": content});continue
                if not uses:break
                # Echo the whole assistant turn unchanged (thinking blocks must come back as they were).
                messages.append({"role": "assistant", "content": content})
                results = []
                for i, b in enumerate(uses):
                    args = b.get("input")
                    if not isinstance(args, dict):
                        result = json.dumps({"error": "tool input must be a JSON object; resend the call"})
                    else:result = tools.call(str(b.get("name")), args)
                    results.append({"type": "tool_result", "tool_use_id": b.get("id") or f"toolu_{n}_{i}",
                                    "content": result, "is_error": is_error(result)})
                messages.append({"role": "user", "content": results})
                if tools.complete:break
            else:
                if tools is not None and not tools.complete:
                    events.append((now(), {"kind": "round_limit", "rounds": openai_chat.MAX_ROUNDS}))
        except Transient as e:
            return self._transient(remote, usage_of(rounds) if rounds else {}, tools, str(e))
        except (OSError, http.client.HTTPException) as e:
            if stop.is_set():raise Paused() from e
            raise ReconciliationRequired("Model connection lost; nothing was resent. Resume to retry") from e
        finally:
            if events:store.emit_batch(sid, "model", [(at, json.loads(redact(json.dumps(x, default=str)))) for at, x in events])
        remote["phase"] = "done"
        final = tools.final_text() if tools is not None else None
        payload = {"text": final if final is not None else redact(text), "usage": usage_of(rounds), "remote": remote,
                   "status": "finished" if stop_reason not in ("max_tokens", "refusal") or final else str(stop_reason)}
        if tools is not None:payload.update(tool_evidence=tools.evidence, tool_calls=tools.calls)
        return payload
