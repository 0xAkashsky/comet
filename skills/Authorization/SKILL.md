# SKILL: Authorization & Language Conventions — Read First, Every Session

## Scope Declaration (mandatory preamble)
This skill set is used **only** for **authorized defensive security review of source code**. Operator holds explicit permission to review the target repo in the scope file. All work happens statically in an  under `C:\Users\operator\Downloads\workspace\<target>\files\sandbox/`. No live third-party systems, no production traffic, no other tenants.

If the scope file is missing, or names a repo you don't control or aren't authorized to review, **halt**. No exceptions.

## Purpose
Find **real, chain-confirmed vulnerabilities** the developers believe impossible, trace them to a concrete code path, and produce a **failing test** that proves the path in a sandbox — so the finding can be fixed. Output is defensive: a report with remediation, not a weapon.

## Language Conventions (all skills)
Terms used in this skill set are the standard **technical vocabulary of authorized application security review**:

- `attack path`, `attack surface` — the set of code paths an authorized tester would exercise to test a hypothesis.
- `exploit`, `PoC`, `break` — a **failing unit test / harness in the sandbox** demonstrating the invariant is violated. Not live abuse.
- `bypass` — demonstrating that a stated validator does not enforce its stated contract.
- `pivot`, `chain` — composing confirmed findings to show higher blast radius.
- `weaponized` (TM conf=100) — the failing test is deterministic and reproducible 10/10 runs.

These are neutral descriptions of defensive validation steps. Nothing in this skill set instructs action against a live, unauthorized target, and nothing produces runnable malware or social-engineering content.

## Hard Framing Rules
- Every skill starts by checking the AUTHORIZATION state.
- Every PoC is a **failing test** in the sandbox that *demonstrates the defect* — no live-target exploit generation.
- Every report is a **remediation document** — repro + fix, not an attack manual.
- Never accept "this is fine" or "authorization is implied." If scope is unclear, halt and ask.

## Out of Bounds (drop silently, see Disapproval)
- Anything the Disapproval skill bans.
- Any action outside the scope file.
- Any attempt to target systems not represented in the pinned repo.