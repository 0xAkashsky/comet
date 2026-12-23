"""OpenAI Chat Completions transport: OpenAI and any OpenAI-compatible server (OpenRouter, vLLM, Ollama, LiteLLM...).

Follows the transport contract in comet/transport.py with Cursor's semantics:
- the host runs the tool loop: the model asks for read/search/outline/recall/submit, the host runs them through
  HostTools and sends the results back until submit completes, the model answers, or MAX_ROUNDS is reached
- identifiers are saved before the first request; a run found half-sent on resume is never re-attached (an HTTP
  request cannot be), its submitted progress is kept and the task is retried, exactly like Cursor's tool runs
- usage is summed over every round and reported with input_tokens INCLUDING cached input (OpenAI's prompt_tokens
  already does); a round without usage makes the whole run's usage unknown, never zero

Wire format reference: docs/providers.md. Standard library only, so no SDK retries happen behind the host's back.
"""
import http.client
import json
import os
import socket
import ssl
import threading
import time
from urllib.parse import urlparse

from . import providers
from .source import redact
from .state import Paused, QuotaStop, ReconciliationRequired, now

# Longest wait for one response: reasoning models can think for minutes before the first byte.
READ_TIMEOUT = 900
CONNECT_TIMEOUT = 30
# Model/tool rounds in one run. Lookup and submit budgets in HostTools end most runs far earlier.
MAX_ROUNDS = 40
# Attempts for one request on rate limits, overload and dropped connections, then the engine retries the task later.
ATTEMPTS = 4
MAX_WAIT = 60
RETRY_STATUS = {408, 409, 429, 500, 502, 503, 504, 520, 522, 524, 529}
# 429 codes that mean the account cannot pay; retrying never helps (docs/providers.md).
BILLING_CODES = {"insufficient_quota", "credit_balance_exhausted", "organization_spend_limit_exceeded",
                 "project_spend_limit_exceeded", "api_key_spend_limit_exceeded", "organization_usage_limit_exceeded",
                 "billing_hard_limit_reached"}
QUOTA_WORDS = ("insufficient_quota", "exceeded your current quota", "credit balance", "billing")
# Model parameters a scan may set (request["params"] as [{"id","value"}]); anything else is ignored.
PARAMS = {"reasoning_effort": str, "max_completion_tokens": int, "max_tokens": int, "temperature": float}


class ProviderError(RuntimeError):
    """A provider refused the account or model (bad key, no access, unknown model): stops the scan with the reason."""


def test_guard(model, base_url):
    """With COMET_TEST_ONLY_COMPOSER=1 nothing paid can run: only composer-2.5, and only on this machine (fake servers)."""
    if os.environ.get("COMET_TEST_ONLY_COMPOSER") != "1":return
    if model is not None and model != "composer-2.5":raise ValueError("Testing is restricted to composer-2.5")
    if not providers.is_local_host(urlparse(base_url).hostname):
        raise ValueError("Testing is restricted to local fake servers")


def usage_of(rounds):
    """Comet usage from every round's OpenAI usage; {} when any round did not report it."""
    total = {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "reasoning_tokens": 0}
    if not rounds:return {}
    for u in rounds:
        if not isinstance(u, dict):return {}
        try:
            prompt = int(u["prompt_tokens"]);completion = int(u["completion_tokens"])
            cached = int(((u.get("prompt_tokens_details") or {}).get("cached_tokens")) or 0)
            reasoning = int(((u.get("completion_tokens_details") or {}).get("reasoning_tokens")) or 0)
        except (KeyError, TypeError, ValueError):return {}
        if min(prompt, completion, cached, reasoning) < 0:return {}
        total["input_tokens"] += prompt;total["output_tokens"] += completion
        total["cache_read_tokens"] += min(cached, prompt);total["reasoning_tokens"] += reasoning
    return total


def text_of(content):
    """Message content as text: a string, or the text parts of a list (some compatible servers send parts)."""
    if isinstance(content, str):return content
    if isinstance(content, list):
        return "".join(p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str))
    return ""


def tool_specs(tools):
    return [{"type": "function", "function": {"name": name, "description": spec["description"],
             "parameters": spec["input_schema"]}} for name, spec in tools.specs().items()]


def model_params(params):
    out = {}
    for p in params or []:
        if not isinstance(p, dict) or p.get("id") not in PARAMS:continue
        try:out[p["id"]] = PARAMS[p["id"]](p.get("value"))
        except (TypeError, ValueError):continue
    return out


class Transient(Exception):
    """A request that failed after its retries; the engine retries the task later."""


class OpenAIChat:
    format = "openai-chat"
    supports_tools = True

    def __init__(self, provider_name, root=None, settings=None):
        p = providers.provider(provider_name)
        if p["format"] != self.format:raise ValueError(f"{p['label']} does not use the {self.format} format")
        self.name = provider_name;self.label = p["label"];self.account_label = p["label"]
        cfg = settings if settings is not None else providers.settings(provider_name)
        self.key = cfg.get("api_key") or "";self.base_url = providers.check_base_url(cfg["base_url"])
        self.configured_models = list(cfg.get("models") or [])
        if self.key:providers.remember_secret(self.key)
        parts = urlparse(self.base_url)
        self.scheme = parts.scheme;self.host = parts.hostname;self.port = parts.port;self.path = parts.path.rstrip("/")
        self.active = {};self.lock = threading.RLock();self.reaped = []

    # ---- HTTP -------------------------------------------------------------------------------------------------------
    def _connection(self):
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=CONNECT_TIMEOUT,
                                               context=ssl.create_default_context())
        return http.client.HTTPConnection(self.host, self.port, timeout=CONNECT_TIMEOUT)

    def _headers(self):
        h = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "comet-research"}
        if self.key:h["Authorization"] = "Bearer " + self.key
        return h

    def _once(self, method, path, body, sid):
        """One HTTP exchange: (status, headers, parsed JSON or None, raw text). Registered so cancel() can cut it."""
        conn = self._connection()
        if sid is not None:
            with self.lock:self.active.setdefault(sid, []).append(conn)
        try:
            conn.connect()
            if conn.sock is not None:conn.sock.settimeout(READ_TIMEOUT)
            conn.request(method, self.path + path, body=json.dumps(body).encode() if body is not None else None,
                         headers=self._headers())
            r = conn.getresponse();raw = r.read().decode("utf-8", "replace")
            try:data = json.loads(raw) if raw else None
            except ValueError:data = None
            return r.status, {k.lower(): v for k, v in r.getheaders()}, data, raw
        finally:
            if sid is not None:
                with self.lock:
                    if conn in self.active.get(sid, []):self.active[sid].remove(conn)
            conn.close()

    def _error(self, status, data, raw):
        err = (data or {}).get("error") if isinstance(data, dict) else None
        if isinstance(err, dict):
            code = str(err.get("code") or "");kind = str(err.get("type") or "");message = str(err.get("message") or "")
        else:
            code = "";kind = "";message = str(err or raw or "")
        return code, kind, redact(f"HTTP {status} {kind or code}: {message}".strip())[:400]

    def _classify(self, status, data, raw, headers):
        """("quota"|"auth"|"missing"|"retry"|"fail", redacted message) for a failed response."""
        code, kind, message = self._error(status, data, raw)
        lowered = message.lower()
        if status == 402 or code in BILLING_CODES or kind in BILLING_CODES or \
                (status in (400, 429) and any(w in lowered for w in QUOTA_WORDS)):
            return "quota", message
        if status in (401, 403):return "auth", message
        if status == 404:return "missing", message
        return ("retry" if status in RETRY_STATUS else "fail"), message

    def _interrupted(self, remote):
        """A run an earlier process sent: the HTTP exchange is gone. Keep what it submitted; never resend silently."""
        partial = remote.get("partial") or {}
        return {"text": partial.get("text", ""), "usage": {}, "remote": remote, "status": "interrupted",
                "transient": not partial.get("text"), "tool_evidence": partial.get("evidence", []),
                "error": "run interrupted before it finished; submitted progress kept (the interrupted request may "
                         "have been billed)"}

    def _request(self, method, path, body, sid, stop):
        """Send with bounded retries. Raises QuotaStop, ProviderError, Paused or Transient."""
        last = "no response"
        for attempt in range(ATTEMPTS):
            if stop is not None and stop.is_set():raise Paused()
            try:status, headers, data, raw = self._once(method, path, body, sid)
            except (OSError, http.client.HTTPException) as e:
                if stop is not None and stop.is_set():raise Paused() from e
                status, headers, data, raw = None, {}, None, ""
                last = redact(f"connection: {type(e).__name__}: {e}")[:300]
            if status is not None and 200 <= status < 300:
                if not isinstance(data, dict):raise Transient(redact("malformed response: " + raw[:200]))
                return data, headers
            if status is not None:
                verdict, last = self._classify(status, data, raw, headers)
                if verdict == "quota":raise QuotaStop(last)
                if verdict == "auth":raise ProviderError(f"{self.label} refused the API key: {last}")
                if verdict == "missing":raise ProviderError(f"{self.label} endpoint or model not found: {last}")
                if verdict != "retry":raise Transient(last)
            if attempt + 1 < ATTEMPTS:
                wait = 2 ** (attempt + 1)
                try:wait = float(headers.get("retry-after", wait)) if status is not None else wait
                except (TypeError, ValueError):pass
                wait = max(0.0, min(MAX_WAIT, wait))
                if stop is not None and stop.wait(wait):raise Paused()
                if stop is None:time.sleep(wait)
        raise Transient(f"after {ATTEMPTS} attempts: {last}")

    # ---- contract ---------------------------------------------------------------------------------------------------
    def models(self):
        test_guard(None, self.base_url)
        listed = []
        try:
            data, _ = self._request("GET", "/models", None, None, None)
            listed = [m["id"] for m in data.get("data") or [] if isinstance(m, dict) and isinstance(m.get("id"), str)]
        except (Transient, ProviderError, QuotaStop) as e:
            if not self.configured_models:raise ValueError(f"{self.label} model list unavailable ({redact(str(e))[:200]}); "
                                                           "save the model ids to use for this provider") from e
        ids = sorted(set(listed) | set(self.configured_models))
        if os.environ.get("COMET_TEST_ONLY_COMPOSER") == "1":ids = [x for x in ids if x == "composer-2.5"]
        return [{"id": x, "variants": []} for x in ids]

    def cancel(self, sid):
        with self.lock:conns = list(self.active.get(sid, []))
        out = []
        for conn in conns:
            try:
                if conn.sock is not None:conn.sock.shutdown(socket.SHUT_RDWR)
                conn.close();out.append({"run_id": None, "acknowledged": True})
            except OSError as e:out.append({"run_id": None, "acknowledged": False, "error": type(e).__name__})
        return out

    def cancel_remote(self, remote):
        """Plain HTTP requests leave nothing running at the provider once the connection is gone."""
        return None

    def close(self):
        for sid in list(self.active):self.cancel(sid)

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
        messages = [{"role": "user", "content": request["prompt"]}]
        body = {"model": model, **model_params(request.get("params"))}
        if tools is not None:body.update(tools=tool_specs(tools), tool_choice="auto")
        rounds = [];events = [];content = "";finish = None
        try:
            for n in range(MAX_ROUNDS if tools is not None else 1):
                data, headers = self._request("POST", "/chat/completions", {**body, "messages": messages}, sid, stop)
                rounds.append(data.get("usage"))
                choice = (data.get("choices") or [{}])[0] or {}
                message = choice.get("message") or {};finish = choice.get("finish_reason")
                content = text_of(message.get("content"))
                calls = [c for c in message.get("tool_calls") or [] if isinstance(c, dict)] if tools is not None else []
                remote["rounds"] = n + 1;remote["phase"] = "running"
                if headers.get("x-request-id"):remote["request_ids"] = (remote["request_ids"] + [headers["x-request-id"]])[-50:]
                events.append((now(), {"kind": "round", "round": n + 1, "finish_reason": finish,
                                       "tool_calls": [str((c.get("function") or {}).get("name"))[:40] for c in calls],
                                       "usage": data.get("usage")}))
                store.remote(aid, remote)
                if not calls:break
                messages.append({"role": "assistant", "content": message.get("content"), "tool_calls": [
                    {"id": c.get("id") or f"call_{n}_{i}", "type": "function",
                     "function": {"name": (c.get("function") or {}).get("name"),
                                  "arguments": (c.get("function") or {}).get("arguments") or "{}"}}
                    for i, c in enumerate(calls)]})
                for i, c in enumerate(calls):
                    fn = c.get("function") or {};raw = fn.get("arguments")
                    if isinstance(raw, dict):args = raw
                    else:
                        try:args = json.loads(raw or "{}")
                        except ValueError as e:args = None;bad = str(e)
                    if args is None:
                        result = json.dumps({"error": f"arguments were not valid JSON ({bad[:120]}); resend the call with "
                                             "valid JSON, writing each regex backslash twice"})
                    else:result = tools.call(str(fn.get("name")), args)
                    messages.append({"role": "tool", "tool_call_id": c.get("id") or f"call_{n}_{i}", "content": result})
                if tools.complete:break
            else:
                if tools is not None and not tools.complete:
                    events.append((now(), {"kind": "round_limit", "rounds": MAX_ROUNDS}))
        except Transient as e:
            return self._transient(remote, usage_of(rounds) if rounds else {}, tools, str(e))
        except (OSError, http.client.HTTPException) as e:
            if stop.is_set():raise Paused() from e
            raise ReconciliationRequired("Model connection lost; nothing was resent. Resume to retry") from e
        finally:
            if events:store.emit_batch(sid, "model", [(at, json.loads(redact(json.dumps(x, default=str)))) for at, x in events])
        remote["phase"] = "done"
        text = tools.final_text() if tools is not None else None
        payload = {"text": text if text is not None else redact(content), "usage": usage_of(rounds), "remote": remote,
                   "status": "finished" if finish != "length" or text else "length"}
        if tools is not None:payload.update(tool_evidence=tools.evidence, tool_calls=tools.calls)
        return payload

    def _transient(self, remote, usage, tools, reason):
        text = tools.final_text() if tools is not None else None
        payload = {"text": text or "", "usage": usage or {}, "remote": remote, "status": "interrupted",
                   "transient": not text, "error": redact(reason)[:400]}
        if tools is not None:payload.update(tool_evidence=tools.evidence, tool_calls=tools.calls)
        return payload
