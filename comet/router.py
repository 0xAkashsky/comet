"""One transport for the web console that holds every configured provider and sends each scan to its own.

A scan's provider is the profile saved on it (comet/transport.py); the router looks it up and hands the call to that
provider's transport unchanged, so Cursor scans run exactly as they did with Cursor alone. Other providers are
created on first use from ~/.config/comet2/credentials.env (keys are never taken from the browser) and recreated
when their saved settings change, so editing the file needs no restart.
"""
import threading

from . import providers
from .source import redact

CURSOR_DETAIL = "Evidence-led research"


class Router:
    supports_tools = True

    def __init__(self, cursor_factory, default="cursor"):
        self.lock = threading.RLock();self.transports = {};self.fingerprints = {};self.retired = [];self.errors = {}
        self.sessions = {};self.store = None
        try:self.transports["cursor"] = cursor_factory()
        except Exception as e:self.errors["cursor"] = redact(f"{type(e).__name__}: {e}")[:300]
        self.default = default if self.ready(default) else next((n for n in providers.PROVIDERS if self.ready(n)), None)
        if self.default is None:
            raise RuntimeError("No model provider is configured: set CURSOR_API_KEY (or another provider's key) in "
                               "~/.config/comet2/credentials.env" + (f" ({self.errors['cursor']})" if "cursor" in self.errors else ""))

    @property
    def reaped(self):
        return getattr(self.transports.get("cursor"), "reaped", [])

    # ---- providers ----------------------------------------------------------------------------------------------------
    def ready(self, name):
        """True when a scan could use this provider now."""
        if name == "cursor":return "cursor" in self.transports
        try:
            p = providers.provider(name)
            if not p["available"]:return False
            providers.settings(name);return True
        except ValueError:return False

    def get(self, name):
        if name == "cursor":
            if "cursor" not in self.transports:raise ValueError("Cursor is not available: " + self.errors.get("cursor", "not configured"))
            return self.transports["cursor"]
        p = providers.provider(name)
        if not p["available"]:raise ValueError(f"{p['label']} is not supported yet")
        cfg = providers.settings(name)
        mark = (cfg["api_key"], cfg["base_url"], tuple(cfg["models"]))
        with self.lock:
            if self.fingerprints.get(name) != mark:
                from .openai_chat import OpenAIChat
                from .anthropic_messages import AnthropicMessages
                kind = AnthropicMessages if p["format"] == "anthropic-messages" else OpenAIChat
                fresh = kind(name, settings=cfg)
                if name in self.transports:self.retired.append(self.transports[name])
                self.transports[name] = fresh;self.fingerprints[name] = mark
            return self.transports[name]

    def profile(self, name=None):
        """(name, label, account label) of a provider a new scan may use."""
        name = name or self.default
        if not self.ready(name):
            label = providers.PROVIDERS.get(name, {}).get("label", name)
            raise ValueError(f"{label} is not configured; add its key to {providers.credentials_file()}")
        t = self.get(name)
        return t.name, t.label, t.account_label

    def handles(self, name):
        return self.ready(name or "cursor")

    def profiles(self):
        """What the web console offers: every provider, with whether it is ready and what to add when it is not.
        Never a key."""
        rows = []
        for row in providers.status():
            name = row["name"];ready = self.ready(name)
            if name == "cursor":
                hint = "Cursor credential ready" if ready else ("Needs CURSOR_API_KEY + cursor-sdk" +
                                                               (f" ({self.errors['cursor']})" if "cursor" in self.errors else ""))
                detail = CURSOR_DETAIL
            else:
                p = providers.PROVIDERS[name]
                missing = [v for v in ([p["key_env"]] if p["key_required"] and not row["key_configured"] else []) +
                           ([p["base_env"]] if p["base_env"] and not row["base_url"] else []) if v]
                hint = (f"Key {row['key_hint']} from {row['key_source']}" if row["key_configured"] else "Ready") if ready else \
                       ("Add " + " and ".join(missing) + " to credentials.env" if missing else "Not supported yet")
                detail = row["base_url"] or ""
            rows.append({"name": name, "label": row["label"], "available": ready, "sandbox": False, "detail": detail,
                         "hint": hint, "account": "Cursor" if name == "cursor" else row["label"]})
        return rows

    def _session_provider(self, store, sid):
        with self.lock:
            if sid not in self.sessions:self.sessions[sid] = (store.session(sid) or {}).get("profile") or "cursor"
            return self.sessions[sid]

    # ---- transport contract -------------------------------------------------------------------------------------------
    @property
    def name(self):
        return self.profile()[0]

    @property
    def label(self):
        return self.profile()[1]

    @property
    def account_label(self):
        return self.profile()[2]

    def models(self, name=None):
        return self.get(name or self.default).models()

    def run(self, request, action, store, sid, stop, tools=None):
        t = self.get(self._session_provider(store, sid))
        return t.run(request, action, store, sid, stop, tools=tools) if tools is not None else t.run(request, action, store, sid, stop)

    def cancel(self, sid):
        with self.lock:live = list(self.transports.values()) + list(self.retired)
        out = []
        for t in live:
            try:out += t.cancel(sid) or []
            except Exception as e:out.append({"run_id": None, "acknowledged": False, "error": redact(type(e).__name__)})
        return out

    def cancel_remote(self, remote):
        return self.get(remote.get("provider") or "cursor").cancel_remote(remote)

    def close(self):
        with self.lock:live = list(self.transports.values()) + list(self.retired)
        for t in live:
            try:t.close()
            except Exception:pass
