"""Threat policy: which attackers, preconditions and outcomes deserve research, decided per product, not per scan target.

One rule for every kind of application: a lead exists only when an IN-SCOPE attacker can CROSS a privilege boundary
and gain a CONCRETE outcome. What varies per product is who the attackers are (their starting positions), which
preconditions are realistic, and which outcomes matter; those come from the product type of the component a flow runs
in (survey), the scan's own opt-ins, and defaults learned from the operator's past triage. Every judgement here is
deterministic host code over structured fields; uncertainty keeps a lead (a wrong exclusion costs more than a wrong
inclusion), and every exclusion is recorded with its reason, never hidden.
"""
import json
import threading
from pathlib import Path

# Where an attacker starts. The first group is in scope for some product types by default; the second never by default.
STARTS = ("anonymous", "user", "tenant_user", "remote_peer", "untrusted_input", "other_app", "web_page", "local_user",
    "adjacent", "external_account", "low_cloud_principal",
    "admin", "operator", "internal_service", "infra_access", "local_admin", "physical", "build_pipeline", "developer")
PRECONDITIONS = ("none", "victim_action", "race", "non_default_config", "higher_secret", "prior_compromise",
    "dependency_failure", "admin_action", "local_access", "physical_access")
# availability_server: crash, hang, restart or resource exhaustion of a shared server process or service (down for everyone).
# availability_other: degrades specific other users only. availability_self: affects the attacker alone.
OUTCOMES = ("read", "write", "execute", "privilege", "availability_server", "availability_other", "availability_self", "none")
# Server-side impact reachable from any user-side input is in policy whoever the in-scope attacker is (signed in or not),
# but only when it is high impact: an estimated CVSS 3.1 base score of at least SERVER_CVSS_MIN. Below that, normal rules.
SERVER_IMPACT = ("execute", "availability_server", "write", "read", "privilege")
SERVER_CVSS_MIN = 7.0
NEAR_BAR_MIN = 6.0
# A privileged attacker label (internal, admin, ...) only excludes a flow when the tracer cites the check that keeps
# everyone else out (restricted_by: path:line, verified to exist in code). An uncited label is a guess: the flow is kept.
UNVERIFIED = "kept: privileged attacker label cites no restricting check"
ROLES = ("runtime", "build_deploy", "dev_tooling", "test", "docs")
PRODUCT_TYPES = ("saas", "server", "desktop_agent", "mobile", "library", "cli_tool", "browser_extension", "iac",
    "firmware", "smart_contract")
# The legacy exposure enum, kept for compatibility, read as a starting position.
EXPOSURE_START = {"unauthenticated": "anonymous", "any_user": "user", "tenant_user": "tenant_user", "admin": "admin",
    "internal": "internal_service"}
COMMON_STARTS = ("anonymous", "user", "tenant_user", "remote_peer", "untrusted_input")
LOW_TRUST = {"anonymous", "user", "remote_peer", "untrusted_input", "web_page", "external_account"}

_BASE_EXCLUDED = ("higher_secret", "prior_compromise", "dependency_failure", "admin_action", "physical_access",
    "local_access", "non_default_config")
TYPES = {
    "saas": {"label": "Multi-tenant SaaS / web API", "starts": ("anonymous", "user", "tenant_user", "remote_peer", "untrusted_input")},
    "server": {"label": "Self-hosted server application", "starts": ("anonymous", "user", "tenant_user", "remote_peer", "untrusted_input"),
        "penalized": ("non_default_config",)},
    "desktop_agent": {"label": "Desktop application / endpoint agent",
        "starts": ("anonymous", "user", "remote_peer", "untrusted_input", "local_user"), "allowed": ("local_access",)},
    "mobile": {"label": "Mobile application", "starts": ("anonymous", "user", "remote_peer", "untrusted_input", "other_app")},
    "library": {"label": "Library / SDK / framework", "starts": ("untrusted_input", "anonymous", "remote_peer")},
    "cli_tool": {"label": "CLI / developer tool", "starts": ("untrusted_input", "remote_peer")},
    "browser_extension": {"label": "Browser extension", "starts": ("web_page", "untrusted_input", "remote_peer", "anonymous")},
    "iac": {"label": "Infrastructure as code / cloud configuration", "starts": ("anonymous", "low_cloud_principal", "user", "tenant_user"),
        "penalized": ("non_default_config",), "maps_tooling": True},
    "firmware": {"label": "Firmware / embedded / IoT", "starts": ("anonymous", "adjacent", "remote_peer", "untrusted_input")},
    "smart_contract": {"label": "Smart contract", "starts": ("external_account", "anonymous", "user")},
}
KIND_TYPE = {"service": "server", "worker": "server", "library": "library", "cli": "cli_tool", "tool": "cli_tool",
    "client": "desktop_agent", "infra": "server"}
# Operator opt-ins (scan creation): each widens the policy for the whole scan.
INCLUDES = {
    "internal_attackers": {"label": "Attackers holding internal service credentials or infrastructure access",
        "starts": ("internal_service", "infra_access", "operator"), "preconditions": ("higher_secret", "prior_compromise")},
    "admin_abuse": {"label": "Administrators abusing their own scope", "starts": ("admin",), "preconditions": ("admin_action",)},
    "local_attackers": {"label": "Local or physical attackers", "starts": ("local_user", "local_admin", "physical"),
        "preconditions": ("local_access", "physical_access")},
    "misconfiguration": {"label": "Issues that need a non-default configuration", "preconditions": ("non_default_config",)},
    "outage_fail_open": {"label": "Fail-open behaviour during a backend outage", "preconditions": ("dependency_failure",)},
    "authenticated_dos": {"label": "Denial of service by signed-in users", "dos": True},
    "build_tooling": {"label": "Build, deploy and developer tooling", "tooling": True, "starts": ("build_pipeline", "developer")},
}
# Operator triage reasons (report UI). Reasons that name a policy knob tighten that knob for the product type once the
# operator has given them LEARN_MIN times (across scans); the rest are informational.
REASONS = {
    "no_crossing": {"label": "No privilege boundary crossed"},
    "internal_only": {"label": "Needs internal / service access", "exclude_starts": ("internal_service", "infra_access", "operator")},
    "admin_only": {"label": "Admin acting within their own scope", "exclude_starts": ("admin",)},
    "needs_compromise": {"label": "Needs a prior compromise or stolen secret", "exclude_pre": ("prior_compromise", "higher_secret")},
    "needs_misconfig": {"label": "Needs a non-default configuration", "exclude_pre": ("non_default_config",)},
    "needs_outage": {"label": "Only during a backend outage", "exclude_pre": ("dependency_failure",)},
    "needs_victim": {"label": "Needs unlikely victim interaction", "exclude_pre": ("victim_action",)},
    "local_only": {"label": "Needs local or physical access", "exclude_pre": ("local_access", "physical_access"),
        "exclude_starts": ("local_user", "local_admin", "physical")},
    "low_value_dos": {"label": "Low-value denial of service", "dos": True},
    "design_choice": {"label": "Design choice / hardening, not a vulnerability"},
    "self_only": {"label": "Only affects the attacker themselves", "exclude_outcomes": ("availability_self",)},
    "duplicate": {"label": "Duplicate of another finding"},
    "not_reproducible": {"label": "Wrong or not reproducible"},
    "other": {"label": "Other"},
}
LEARN_MIN = 5
ANCHORS_MAX = 8
_LOCK = threading.Lock()


def _enum(value, allowed):
    v = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    return v if v in allowed else None


def _list(value, allowed, limit=8):
    items = value if isinstance(value, list) else [value] if isinstance(value, str) else []
    return list(dict.fromkeys(x for x in (_enum(i, allowed) for i in items[:limit]) if x))


def _cvss(value):
    try:v = float(value)
    except (TypeError, ValueError):return None
    return round(v, 1) if 0 <= v <= 10 else None


def server_high_impact(b):
    """A server-side flaw rated high/critical (CVSS >= 7.0) with a server-side outcome."""
    cvss = _cvss(b.get("cvss"))
    return _enum(b.get("outcome"), OUTCOMES) in SERVER_IMPACT and cvss is not None and cvss >= SERVER_CVSS_MIN


def normalize_flow(b):
    """The structured attacker fields of a traced flow (boundary), invalid values dropped (unknown = kept)."""
    out = {}
    start = _enum(b.get("attacker_start"), STARTS)
    if start:out["attacker_start"] = start
    pre = _list(b.get("preconditions"), PRECONDITIONS)
    if pre:out["preconditions"] = pre
    outcome = _enum(b.get("outcome"), OUTCOMES)
    if outcome:out["outcome"] = outcome
    if type(b.get("crosses_privilege")) is bool:out["crosses_privilege"] = b["crosses_privilege"]
    cvss = _cvss(b.get("cvss"))
    if cvss is not None:out["cvss"] = cvss
    for k in ("control_gap", "trust_anchor", "restricted_by"):
        if isinstance(b.get(k), str) and b[k].strip():out[k] = b[k].strip()[:200]
    return out


# ---- profile ---------------------------------------------------------------------------------------
def learning_path(root):
    return Path(root) / "policy-learning.json"


def load_learning(root):
    try:d = json.loads(learning_path(root).read_text(encoding="utf-8"))
    except (OSError, ValueError):d = {}
    return d if isinstance(d, dict) and isinstance(d.get("marks"), dict) else {"marks": {}}


def learned_knobs(learning):
    """{product_type: [reason, ...]} for reasons given at least LEARN_MIN times (one count per finding)."""
    counts = {}
    for mark in learning.get("marks", {}).values():
        if not isinstance(mark, dict) or mark.get("reason") not in REASONS:continue
        key = (mark.get("product_type") or "server", mark["reason"])
        counts[key] = counts.get(key, 0) + 1
    out = {}
    for (ptype, reason), n in counts.items():
        knob = REASONS[reason]
        if n >= LEARN_MIN and any(k in knob for k in ("exclude_starts", "exclude_pre", "exclude_outcomes", "dos")):
            out.setdefault(ptype, []).append(reason)
    return {k: sorted(v) for k, v in out.items()}


def type_rules(ptype, includes=(), learned=()):
    """Effective rules for one product type: allowed starts, excluded preconditions/outcomes, DoS rule, penalties."""
    t = TYPES.get(ptype) or TYPES["server"]
    # Common outside attackers are in scope for every type: a wrong or missing product type can only fail to add
    # type-specific attackers, never drop an outside-attacker lead.
    starts = set(t["starts"]) | set(COMMON_STARTS);excluded = set(_BASE_EXCLUDED) - set(t.get("allowed", ())) - set(t.get("penalized", ()))
    outcomes = {"none", "availability_self"};dos_auth = True;tooling = bool(t.get("maps_tooling"))
    for name in includes:
        inc = INCLUDES.get(name) or {}
        starts |= set(inc.get("starts", ()));excluded -= set(inc.get("preconditions", ()))
        if inc.get("dos"):dos_auth = False
        if inc.get("tooling"):tooling = True
    for reason in learned:
        knob = REASONS.get(reason) or {}
        starts -= set(knob.get("exclude_starts", ()));excluded |= set(knob.get("exclude_pre", ()))
        outcomes |= set(knob.get("exclude_outcomes", ()))
        if knob.get("dos"):dos_auth = True
    return {"type": ptype if ptype in TYPES else "server", "starts": sorted(starts), "excluded_preconditions": sorted(excluded),
        "penalized_preconditions": sorted(set(t.get("penalized", ())) - excluded | {"victim_action", "race"} - excluded),
        "excluded_outcomes": sorted(outcomes), "authenticated_dos_excluded": dos_auth, "maps_tooling": tooling}


def build_profile(survey, options=None, learning=None):
    """The scan's threat profile from the survey's own answer (no extra model call), the scan's opt-ins and learned
    defaults. Applied automatically: nothing waits for the operator."""
    survey = survey or {};options = options or {}
    includes = [x for x in options.get("threat_includes") or [] if x in INCLUDES]
    learned = learned_knobs(learning or {"marks": {}})
    raw = survey.get("threat_profile") if isinstance(survey.get("threat_profile"), dict) else {}
    comps = []
    for c in survey.get("components", []):
        ptype = c.get("product_type") if c.get("product_type") in PRODUCT_TYPES else KIND_TYPE.get(c.get("kind"), "server")
        comps.append({"name": c.get("name"), "paths": c.get("paths", []), "kind": c.get("kind"), "product_type": ptype,
            "role": c.get("role") if c.get("role") in ROLES else "runtime", "exposure": c.get("exposure")})
    present = sorted({c["product_type"] for c in comps if c["role"] == "runtime"}) or ["server"]
    types = {p: type_rules(p, includes, learned.get(p, ())) for p in set(present) | {c["product_type"] for c in comps}}
    anchors = []
    for a in raw.get("trust_anchors") or []:
        if isinstance(a, dict) and isinstance(a.get("name"), str) and isinstance(a.get("where"), str):
            anchors.append({k: str(a.get(k) or "")[:300] for k in ("name", "kind", "where", "protects")})
    def texts(key, limit=20):
        return [str(x)[:160] for x in raw.get(key) or [] if isinstance(x, (str, int))][:limit] if isinstance(raw.get(key), list) else []
    return {"version": 1, "components": comps, "types": types, "includes": includes,
        "learned": {p: r for p, r in learned.items() if p in types},
        "privilege_ladder": texts("privilege_ladder"), "assets": texts("assets"), "entry_channels": texts("entry_channels"),
        "trust_anchors": anchors[:20], "main_type": max(present, key=lambda p: sum(c["product_type"] == p for c in comps))}


def component_for(profile, files):
    if not profile:return None
    best = None;size = -1
    for f in files or []:
        if not isinstance(f, str):continue
        for c in profile.get("components", []):
            for p in c.get("paths") or []:
                p = str(p).rstrip("/") + "/"
                if (f + "/").startswith(p) and len(p) > size:best, size = c, len(p)
    return best


def rules_for(profile, files):
    c = component_for(profile, files)
    ptype = (c or {}).get("product_type") or profile.get("main_type") or "server"
    return profile["types"].get(ptype) or type_rules(ptype, profile.get("includes", ()))


def maps_tooling(profile):
    return any(r.get("maps_tooling") for r in (profile or {}).get("types", {}).values())


def _files_of(b):
    pts = [str(e).split(":")[0] for e in (b.get("entrypoints") or []) + [b.get("entrypoint")] if isinstance(e, str)]
    return pts + list(b.get("files") or [])


def near_bar(b):
    """A server-side flaw scored just under the CVSS bar (6.0-6.9): excluded, but listed for manual review."""
    cvss = _cvss(b.get("cvss"))
    return _enum(b.get("outcome"), OUTCOMES) in SERVER_IMPACT and cvss is not None and NEAR_BAR_MIN <= cvss < SERVER_CVSS_MIN


def judge(b, profile, cited=None):
    """(in_policy, reason, start, risk_rung) for a traced flow. No profile, or unlabeled fields: in policy.
    cited(ref) -> bool verifies a restricted_by citation against the source (no file reads; index lookups only).
    In policy with a reason = kept by a safeguard (reason says which)."""
    rung = b.get("impact_rung") if type(b.get("impact_rung")) is int else None
    exposure_start = EXPOSURE_START.get(b.get("exposure"))
    start = _enum(b.get("attacker_start"), STARTS) or exposure_start
    if not profile or b.get("policy_override"):return True, "", start, rung
    r = rules_for(profile, _files_of(b))
    pre = set(_list(b.get("preconditions"), PRECONDITIONS));outcome = _enum(b.get("outcome"), OUTCOMES)
    label = TYPES.get(r["type"], {}).get("label", r["type"])
    # Two independent labels that disagree (a low-trust exposure vs a privileged start) keep the lead.
    conflict = exposure_start in LOW_TRUST and start not in LOW_TRUST
    kept = ""
    if start and start not in r["starts"] and not conflict:
        ref = b.get("restricted_by")
        if start not in _DEFAULT_OUT or (isinstance(ref, str) and ref.strip() and (cited is None or cited(ref))):
            return False, f"attacker '{start}' is not an in-scope starting position for {label}", start, rung
        kept = UNVERIFIED
    blocked = sorted(pre & set(r["excluded_preconditions"]))
    if blocked:return False, "needs " + ", ".join(p.replace("_", " ") for p in blocked), start, rung
    if outcome in r["excluded_outcomes"]:return False, f"outcome '{outcome}' is out of policy", start, rung
    high = server_high_impact(b)
    if outcome in ("availability_other", "availability_server") and r["authenticated_dos_excluded"] and not high \
            and start in ("user", "tenant_user", "local_user", "low_cloud_principal"):
        return False, "denial of service by a signed-in user below CVSS 7.0", start, rung
    if b.get("crosses_privilege") is False and not high:
        return False, "no privilege boundary is crossed", start, rung
    risk = rung
    if high and risk is not None:risk = max(risk, 5)
    if risk is not None:
        risk = max(0, risk - len(pre & set(r["penalized_preconditions"])))
    return True, kept, start, risk


def triage_out(triage, profile, files):
    """Reason a researched lead is out of policy by its own TRIAGE (explicit in_policy=false, or an out-of-policy
    attacker), else ''. Mapping already filtered; this catches what research learned."""
    if not profile or not isinstance(triage, dict):return ""
    if triage.get("in_policy") is False:
        return "research judged the lead out of policy: " + str(triage.get("policy_reason") or "no in-scope attacker crosses a boundary")[:300]
    start = _enum(triage.get("attacker_start"), STARTS) or EXPOSURE_START.get(triage.get("attacker"))
    r = rules_for(profile, files)
    if start and start not in r["starts"]:return f"research found the attacker is '{start}', not an in-scope starting position"
    return ""


def prompt_view(profile):
    """Compact policy for prompts (cached per stage prefix in the CONTEXT DATA)."""
    if not profile:return None
    types = {p: {"in_scope_attackers": r["starts"], "excluded_preconditions": r["excluded_preconditions"],
        "excluded_outcomes": r["excluded_outcomes"] + (["availability_other (degrading specific other users) by signed-in users"] if r["authenticated_dos_excluded"] else []),
        "always_in_scope": "server-side flaws with CVSS 3.1 base score >= 7.0 (code execution, server data read/write, "
            "availability_server) reachable from any user-side input, by any in-scope attacker, signed in or not"}
        for p, r in profile.get("types", {}).items()}
    return {"product_types": types, "components": [{"name": c["name"], "type": c["product_type"], "role": c["role"]}
        for c in profile.get("components", [])][:40], "trust_anchors": [a["name"] for a in profile.get("trust_anchors", [])][:20],
        "assets": profile.get("assets", [])[:12]}


def anchor_boundaries(profile, source):
    """One lead per trust anchor (Phase 2): can an in-scope attacker obtain, forge or reach it? Replaces per-endpoint
    'what if the internal caller is malicious' leads."""
    out = []
    for a in (profile or {}).get("trust_anchors", [])[:ANCHORS_MAX]:
        file, _, line = a["where"].partition(":")
        try:line = int(line.split("-")[0])
        except ValueError:continue
        if file not in source.index or not 1 <= line <= source.line_count(file):continue
        r = rules_for(profile, [file])
        out.append({"name": f"Trust anchor: {a['name']}"[:160], "actor": "in-scope attacker", "boundary": "trust anchor",
            "files": [file], "entrypoints": [f"{file}:{line}"], "entrypoint": f"{file}:{line}", "sink": f"{file}:{line}",
            "evidence": [{"file": file, "start": max(1, line - 8), "end": min(source.line_count(file), line + 20)}],
            "exposure": "unauthenticated", "attacker_start": r["starts"][0] if r["starts"] else "anonymous", "impact_rung": 5,
            "question": (f"Can an in-scope attacker ({', '.join(r['starts'])}) obtain, forge, replay or directly reach "
                f"{a['name']} ({a.get('kind') or 'trust anchor'})? It protects: {a.get('protects') or 'internal trust'}. Trace how it "
                "is issued, stored, transmitted, logged, defaulted and accepted; a finding needs a concrete path from an in-scope "
                "starting position, not an assumption that the anchor is already held.")[:900],
            "anchor": a["name"], "priority": 2})
    return out


# ---- out-of-policy ledger ----------------------------------------------------------------------------
def ledger_path(session_dir):
    return Path(session_dir) / "out-of-policy.json"


def load_ledger(session_dir):
    try:d = json.loads(ledger_path(session_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):d = {}
    return d if isinstance(d, dict) and isinstance(d.get("items"), list) else {"items": []}


def record(session_dir, items, stats=None):
    """Add excluded flows (deduplicated by key) and gate counters {product_type: {judged, excluded, kept_unverified,
    near_bar}}. Kept for the report and for anchor reopening; never deleted. One small JSON write per tracing answer."""
    if not items and not stats:return 0
    from .state import atomic
    with _LOCK:
        d = load_ledger(session_dir);known = {x.get("key") for x in d["items"]};added = 0
        for x in items:
            if x["key"] in known:continue
            d["items"].append(x);known.add(x["key"]);added += 1
        total = d.setdefault("stats", {}) if isinstance(d.get("stats"), dict) else d.setdefault("stats", {})
        for ptype, counts in (stats or {}).items():
            row = total.setdefault(ptype, {})
            for k, v in counts.items():row[k] = row.get(k, 0) + v
        if added or stats:atomic(ledger_path(session_dir), d)
    return added


def take_anchor(session_dir, anchor):
    """Out-of-policy flows that depend on a trust anchor now shown reachable; marked reopened (returned once)."""
    from .state import atomic
    name = str(anchor or "").strip().lower()
    if not name:return []
    with _LOCK:
        d = load_ledger(session_dir);out = []
        for x in d["items"]:
            if not x.get("reopened") and str(x.get("trust_anchor") or "").strip().lower() == name:
                x["reopened"] = True;out.append(x)
        if out:atomic(ledger_path(session_dir), d)
    return out


def summary(session_dir):
    from collections import Counter
    d = load_ledger(session_dir);items = d["items"]
    stats = d.get("stats") if isinstance(d.get("stats"), dict) else {}
    near = [x for x in items if x.get("near_bar")]
    return {"total": len(items), "reopened": sum(bool(x.get("reopened")) for x in items),
        "by_reason": dict(Counter(x.get("reason", "")[:80] for x in items).most_common(12)),
        "near_bar": [{k: x.get(k) for k in ("name", "entrypoints", "attacker_start", "outcome", "cvss", "reason")} for x in
            sorted(near, key=lambda x: -(x.get("cvss") or 0))[:40]], "near_bar_total": len(near), "gate": stats}


def learn(root, sid, finding_id, reason, product_type):
    """Record one operator triage reason (one per finding) for learned defaults."""
    from .state import atomic
    key = f"{sid}:{finding_id}"
    with _LOCK:
        d = load_learning(root)
        if reason in REASONS:d["marks"][key] = {"reason": reason, "product_type": product_type or "server"}
        else:d["marks"].pop(key, None)
        atomic(learning_path(root), d)


_HIDDEN_STATUSES = ("refuted", "unresolved", "dropped")
_DEFAULT_OUT = {"admin", "operator", "internal_service", "infra_access", "local_admin", "physical", "build_pipeline", "developer"}


def report_gate(f, profile=None):
    """Why a finding belongs in the report's 'Not reported' appendix, else ''. Nothing is deleted; the operator's
    triage marks still apply. Scans without a profile use the default out-of-scope attacker set."""
    if f.get("status") in _HIDDEN_STATUSES:return f"status {f['status']}"
    if f.get("rule_check"):return ""  # an invariant the operator asked for: never filtered by the threat policy
    if f.get("out_of_policy"):return "out of policy: " + str(f["out_of_policy"])[:200]
    if f.get("likelihood") == "unlikely":return "likelihood unlikely"
    start = _enum(f.get("attacker_start"), STARTS) or EXPOSURE_START.get(f.get("attacker"))
    if start:
        allowed = set(rules_for(profile, [f.get("file", "")])["starts"]) if profile else None
        if (start not in allowed) if allowed is not None else (start in _DEFAULT_OUT):
            return f"attacker '{start}' is not an in-scope starting position"
    return ""
