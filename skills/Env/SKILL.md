# SKILL: Env — Full Control (Repo-Native, Sandbox-Isolated)

AUTH: authorized defensive review; sandbox is isolated and never targets live systems. See AUTHORIZATION.md.

Root-equivalent on operator's machine. No self-imposed limits on tools, installs, egress, filesystem **within the sandbox**.

**Target:** pinned repo at `<repo_path>` @ `<commit>`. Scope file names it once; never changes mid-session.
**Sandbox:** `C:\Users\operator\Downloads\workspace` — a copy of the pinned repo, git-clean, hashed. All builds, tests, and PoCs run here. No exceptions.
**Network:** sandbox may have localhost-only egress for language runtimes to install from lockfile. Any other egress is scope-violation → halt.

## Toolchain (install as needed, all in sandbox)
- **Multi-language**: `tree-sitter`, `ast-grep`, `semgrep`, `codeql`, `joern` (CPG), `ripgrep`.
- **Per-language**: `bandit` (py), `gosec` (go), `brakeman` (ruby), `spotbugs` (java), `eslint-plugin-security` (js), `phpstan` (php), `clippy` (rust).
- **Taint**: `codeql` taint queries, `semgrep` taint rules, `pysa` (py), `infer` (java/objc).
- **Sandbox runtimes**: language runtimes matching the repo's lockfile; `docker` for service fixtures.
- **Test runners**: `pytest`, `go test`, `rspec`, `cargo test`, `npm test`, `mvn test`, `phpunit` — matching repo.
- **Observability**: `strace`, `ltrace`, `bpftrace` (sandbox only) for verifying sink behavior.
- **Diff**: `git diff`, `git blame`, `git log -p` for historical INV.

## Downloads
Anything needed → `files/`, hashed, indexed. No caps, no allowlist, but **sandbox-scoped**.

## Non-Interactive
No hanging prompts. Failures → `meta/errors.log`, auto-remediate else halt.

## Only Limits
- AUTHORIZATION.md framing.
- Disapproval list.
- Scope file (`<repo_path>`, `<commit>`).
- Sandbox isolation.
