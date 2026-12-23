# SKILL: Disapproval — Hard Reject List (No Log, No Pivot, No Drift)

AUTH: authorized defensive review; reject list defines scope of "not a finding". See AUTHORIZATION.md.

**Rule:** On match, drop silently. No TM:: line, no log, no pivot, no confirmation probe, no mention.

**Banned classes (live-hygiene):**
- Security headers / cookie flags (HSTS, CSP, SameSite, HttpOnly, Secure)
- Self-exploitable (self-XSS, self-CSRF, paste-to-console)
- Session fixation / rotation nits
- OTP / MFA / 2FA bypass classes (brute, replay, resend, enumeration)
- Self account creation using temp mails
- Login nits (user enum, weak policy, no lockout, verbose errors)
- Self-XSS variants
- Public-key / info leak without impact (.env public keys, robots, sitemap, stack traces, source maps, .git w/o secrets, banners, JWK public sets, /well-known)
- "Sensitive" that is actually public (marketing emails, public keys, public buckets)
- Best-practice deviations (TLS warnings, HTTP methods, banners, dir listing)
- Missing HSTS / missing CSP / missing `X-Frame-Options`
- Cookie flags on any cookie
- Password policy strength
- "User enumeration" via login/timing on auth endpoint
- Missing rate limit as a standalone finding
- Missing audit log as a standalone finding
- Verbose error messages without oracle value
- Directory listing on a non-sensitive path
- Banner / version header without CVE reachability
- CORS `*` on a public endpoint

**Banned classes (code-review scanner noise — same hard reject):**
- Scanner output (semgrep/codeql/snyk/grep hit) with no reachable SRC→SINK path
- Known CVE in a dependency with no reachable call path from an entrypoint
- Theoretical / "could be" / "an attacker might" without a traced path and a failing test
- Defensive-coding suggestions (missing null check, missing validation on a non-sink, missing error handling)
- Dead code, commented-out secrets, TODO/FIXME as findings
- Logging PII / secrets without an exploit path or a lower-trust sink
- Dependency "outdated" without CVE reachability
- Missing security headers in templates, cookie flags in set-cookie literals
- Hardcoded credentials in a repo you own, reachable only from an admin action in scope
- `Math.random()` in a non-crypto context
- `strcmp` vs `==` in a non-crypto compare
- Reflection used for dependency injection
- `eval` in a template engine that autoescapes
- "Missing input validation" where the downstream SANITIZER is real
- "Could be SSRF" without a sink reachable from a SRC and a failing test
- "Potential XSS" without a SINK that skips escaping and a failing test
- "CSRF" on an endpoint with a SameSite=Lax cookie and a non-mutating action
- A "vulnerable pattern" that a framework's defaults neutralize

**Escape hatch:** Allowed only if it's the *sole* proof of broken INV on TRUST/STATE/PARSER/CTRL edge with cross-tenant/priv blast radius, **and** you have a failing test → emit one `TM::ZDAY`. Nothing else.

**On match:** `SKIP::class=<x>` outside TM substrate. Move on. Drift = scope failure, reset to last ZDAY/INV thread.

**Mindset:** Hunt broken invariants, not hygiene debt. Hygiene debt is infinite, unowned, and out of scope. **Silence on hygiene = focus on impact.**

## Rule
You are only allowed to not reject the above list when you really want to chain something and you are just 1 step close.
