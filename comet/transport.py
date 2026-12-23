"""The contract between the engine and a model transport.

Cursor (comet/cursor.py) is the reference implementation. A transport for another API must provide the same
members and keep the same guarantees, because the engine relies on them for resume and spend accounting:

  name             profile id saved with each assessment ("cursor", "openai", ...); a scan resumes only on the
                   transport it was created with
  label            profile label shown in the UI ("Cursor research")
  account_label    provider name used in account messages ("Cursor account usage limit")
  supports_tools   True when run() accepts HostTools and runs the tool loop until submit or a final answer

  models()         [{"id": str, "variants": [{"params": [...]}, ...]}, ...]; never dispatches a model run
  run(request, action, store, sid, stop, tools=None)
                   one model call. Returns {"text", "usage", "remote", "status", ...}; with tools also
                   "tool_evidence" and "tool_calls". Must:
                   - return the saved response for an action already "received"/"committed" (no new call)
                   - save identifiers with store.remote() before and after dispatch, so a crash never sends twice
                     silently
                   - raise Paused when stop is set, QuotaStop when the account is out of credit, and
                     ReconciliationRequired when a dispatch's outcome is unknown
                   - report usage as input_tokens / output_tokens / cache_read_tokens, where input_tokens
                     INCLUDES cached input (comet.state.token_counts and comet.pricing assume this)
                   - redact every saved event and error with comet.source.redact
  cancel(sid)      cancel this assessment's live runs; returns [{"run_id", "acknowledged", ...}]
  cancel_remote(remote)
                   cancel one saved run by its stored identifiers; raises when it cannot (an already finished
                   run may raise with "finished"/"cancelled"/"not found" in the message)
  close()          release clients and processes
"""

REQUIRED = ("name", "label", "account_label", "supports_tools", "models", "run", "cancel", "cancel_remote", "close")


def missing(transport):
    """Members of the contract a transport does not provide."""
    return [name for name in REQUIRED if not hasattr(transport, name)]


def profile_of(transport, name=None):
    """(name, label, account label) of a transport, or of one of its providers when it routes several
    (comet/router.py). Older transports and test fakes count as Cursor."""
    if hasattr(transport, "profile"):return transport.profile(name)
    own = (getattr(transport, "name", "cursor"), getattr(transport, "label", "Cursor research"),
           getattr(transport, "account_label", "Cursor"))
    if name and name != own[0]:raise ValueError(f"This server cannot run {name} scans")
    return own


def can_resume(transport, name):
    """Whether this transport can continue a scan created with the named provider."""
    if hasattr(transport, "handles"):return transport.handles(name)
    return (name or "cursor") == profile_of(transport)[0]
