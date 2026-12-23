"""Model providers and their saved credentials.

Credentials live in one owner-only file outside every repository and scan folder
(~/.config/comet2/credentials.env, or COMET_CREDENTIALS_FILE). Environment variables take precedence over the file.
Keys are never returned to the browser, written to scan state or logged: status() gives only whether a key is
configured and its last four characters, and every saved key is registered for redaction.

Cursor's key is read by comet/cursor.py exactly as before; this module only reports its status and never edits it.
"""
import ipaddress
import os
from pathlib import Path
import threading
from urllib.parse import urlparse

from .source import remember_secret

# "available" turns true for a provider once its transport exists; until then it is not offered for scans.
PROVIDERS = {
    "cursor": {"label": "Cursor research", "format": "cursor", "key_env": "CURSOR_API_KEY", "base_env": None,
               "default_base": None, "editable": False, "key_required": True, "available": True},
    "openai": {"label": "OpenAI", "format": "openai-chat", "key_env": "OPENAI_API_KEY", "base_env": None,
               "default_base": "https://api.openai.com/v1", "editable": True, "key_required": True, "available": True,
               "models_env": "OPENAI_MODELS"},
    "openai-compatible": {"label": "OpenAI-compatible", "format": "openai-chat", "key_env": "OPENAI_COMPATIBLE_API_KEY",
                          "base_env": "OPENAI_COMPATIBLE_BASE_URL", "default_base": None, "editable": True,
                          "key_required": False, "available": True, "models_env": "OPENAI_COMPATIBLE_MODELS"},
    "anthropic": {"label": "Anthropic", "format": "anthropic-messages", "key_env": "ANTHROPIC_API_KEY", "base_env": None,
                  "default_base": "https://api.anthropic.com", "editable": True, "key_required": True, "available": True,
                  "models_env": "ANTHROPIC_MODELS"},
    "anthropic-compatible": {"label": "Anthropic-compatible", "format": "anthropic-messages",
                             "key_env": "ANTHROPIC_COMPATIBLE_API_KEY", "base_env": "ANTHROPIC_COMPATIBLE_BASE_URL",
                             "default_base": None, "editable": True, "key_required": False, "available": True,
                             "models_env": "ANTHROPIC_COMPATIBLE_MODELS"},
}
MAX_KEY = 512
MAX_MODELS = 50
MODEL_ID = __import__("re").compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}")
MAX_URL = 2048
_LOCK = threading.Lock()


def credentials_file():
    override = os.environ.get("COMET_CREDENTIALS_FILE")
    return Path(override) if override else Path.home() / ".config/comet2/credentials.env"


def _read():
    """KEY=value pairs of the credentials file; comments and malformed lines are ignored."""
    path = credentials_file();values = {}
    if not path.exists():return values
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("#") or "=" not in line:continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def _value(name, saved):
    """(value, source) for a setting: the environment wins over the file."""
    if not name:return "", None
    if os.environ.get(name):return os.environ[name], "environment"
    if saved.get(name):return saved[name], "file"
    return "", None


def provider(name):
    if name not in PROVIDERS:raise ValueError("Unknown provider")
    return PROVIDERS[name]


def is_local_host(host):
    host = (host or "").strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):return True
    try:return ipaddress.ip_address(host).is_loopback
    except ValueError:return False


def check_base_url(url):
    """A provider endpoint: https anywhere, plain http only on this machine (the key would otherwise travel unencrypted).
    No credentials, query or fragment in the URL. Returns it without a trailing slash."""
    url = str(url or "").strip()
    if not url or len(url) > MAX_URL or any(c.isspace() or ord(c) < 32 for c in url):raise ValueError("Enter a valid base URL")
    parts = urlparse(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:raise ValueError("Base URL must start with https://")
    if parts.username or parts.password:raise ValueError("Put the key in the key field, not in the URL")
    if parts.query or parts.fragment:raise ValueError("Base URL cannot have a query or fragment")
    if parts.scheme == "http" and not is_local_host(parts.hostname):
        raise ValueError("Plain http is allowed only for localhost; use https")
    return url.rstrip("/")


def check_key(key):
    key = str(key or "").strip()
    if not key:raise ValueError("Enter an API key")
    if len(key) > MAX_KEY or len(key) < 8:raise ValueError("API key length is not valid")
    # One line in the file: no whitespace, control characters or '=' that could add or alter another setting.
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in key) or "=" in key or "#" in key:
        raise ValueError("API key contains characters that are not allowed")
    return key


def check_models(models):
    """Model ids to offer when the endpoint cannot list them: a list or a comma-separated string."""
    items = models.split(",") if isinstance(models, str) else list(models or [])
    out = []
    for m in items:
        m = str(m).strip()
        if not m:continue
        if not MODEL_ID.fullmatch(m):raise ValueError("Model ids may use letters, digits and . _ : / @ + -")
        if m not in out:out.append(m)
    if len(out) > MAX_MODELS:raise ValueError(f"At most {MAX_MODELS} model ids")
    return out


def settings(name):
    """Everything a transport needs to connect: key, base URL and configured model ids. Only transports call this;
    the result holds the key, so it is never returned to the browser."""
    p = provider(name)
    with _LOCK:saved = _read()
    key, _ = _value(p["key_env"], saved)
    base, _ = _value(p["base_env"], saved)
    models, _ = _value(p.get("models_env"), saved)
    base = base or p["default_base"]
    if p["key_required"] and not key:raise ValueError(f"No {p['label']} API key: set {p['key_env']} in credentials.env or the environment")
    if not base:raise ValueError(f"No {p['label']} base URL: set {p['base_env']} in credentials.env or the environment")
    if key:remember_secret(key)
    return {"api_key": key, "base_url": base, "models": check_models(models)}


def hint(key):
    return ("…" + key[-4:]) if len(key) >= 12 else "set"


def status(name=None):
    """What the UI may see: never a key, only whether it is configured, its last 4 characters and the endpoint."""
    with _LOCK:saved = _read()
    rows = []
    for pid, p in PROVIDERS.items():
        if name and pid != name:continue
        key, key_source = _value(p["key_env"], saved)
        base, base_source = _value(p["base_env"], saved)
        models, _ = _value(p.get("models_env"), saved)
        if key:remember_secret(key)
        configured = bool(key) if p["key_required"] else bool(base)
        rows.append({"name": pid, "label": p["label"], "format": p["format"], "available": p["available"],
                     "editable": p["editable"], "configured": configured, "key_configured": bool(key),
                     "key_hint": hint(key) if key else None, "key_source": key_source,
                     "base_url": base or p["default_base"], "base_url_editable": bool(p["base_env"]),
                     "base_url_source": base_source or ("default" if p["default_base"] else None),
                     "key_required": p["key_required"], "models": [m for m in models.split(",") if m.strip()]})
    return rows


def remember_saved_secrets():
    """Register every configured key for redaction (called once at start-up)."""
    status()


def save(name, api_key=None, base_url=None, clear=False, models=None):
    """Save or clear one provider's key and base URL. Other lines of the file, including Cursor's, are kept as they are."""
    p = provider(name)
    if not p["editable"]:raise ValueError("This provider's key is set in credentials.env or the environment")
    updates = {}
    if clear:
        updates[p["key_env"]] = None
        if p["base_env"]:updates[p["base_env"]] = None
        if p.get("models_env"):updates[p["models_env"]] = None
    else:
        if api_key not in (None, ""):updates[p["key_env"]] = check_key(api_key)
        if base_url not in (None, ""):
            if not p["base_env"]:raise ValueError("This provider's endpoint is fixed")
            updates[p["base_env"]] = check_base_url(base_url)
        if models is not None:
            if not p.get("models_env"):raise ValueError("This provider lists its own models")
            updates[p["models_env"]] = ",".join(check_models(models)) or None
        if not updates:raise ValueError("Nothing to save")
    with _LOCK:
        path = credentials_file()
        current = _read()
        if not clear and p["base_env"] and not updates.get(p["base_env"]) and not current.get(p["base_env"]) \
                and not os.environ.get(p["base_env"]):
            raise ValueError("Enter the endpoint's base URL")
        if not clear and p["key_required"] and not updates.get(p["key_env"]) and not current.get(p["key_env"]) \
                and not os.environ.get(p["key_env"]):
            raise ValueError("Enter an API key")
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        out = [];done = set()
        for line in lines:
            key = line.split("=", 1)[0].strip() if "=" in line and not line.strip().startswith("#") else None
            if key in updates:
                if key not in done and updates[key] is not None:out.append(f"{key}={updates[key]}")
                done.add(key)
            else:out.append(line)
        for key, value in updates.items():
            if key not in done and value is not None:out.append(f"{key}={value}")
        _write_private(path, "\n".join(out) + ("\n" if out else ""))
    if updates.get(p["key_env"]):remember_secret(updates[p["key_env"]])
    return status(name)[0]


def _write_private(path, text):
    """Atomic owner-only write (0600 file in a 0700 folder) so a crash never leaves a half-written credentials file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:os.chmod(path.parent, 0o700)
    except OSError:pass
    tmp = path.with_name(path.name + f".{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text);f.flush();os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:os.unlink(tmp)
        except OSError:pass
        raise
    try:os.chmod(path, 0o600)
    except OSError:pass
