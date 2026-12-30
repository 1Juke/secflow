# Design decisions

Why SecFlow is built the way it is. These are the decisions behind the
finished components, not open questions.

## 1. What the MCP server exposes

Tools the AI can call:

- `scan_headers(url)` runs the header check against an allowlisted URL and
  returns the findings.
- `check_access_control(base_url, target_task)` runs the access-control (IDOR)
  check against the Kanboard lab.
- `read_result(id)` returns a stored result from memory (no network request).

Scope guard: every tool that makes a network request checks the target host
against an allowlist (localhost, 127.0.0.1) in code, on every redirect hop, so
a non-allowlisted host is refused before any request is made.

Decision made: ship both the header tool and the access-control tool, so the
server covers configuration review and a concrete authorization flaw.

## 2. Verification flow

- The AI reads tool output and proposes a finding (type, severity, evidence).
- The human marks each proposal accepted or rejected.
- The accepted/rejected log is kept, so the report only contains verified
  findings.

## 3. Reliability study (the differentiator)

- Feed the AI known cases: the header issues the tool finds, and the known
  Kanboard IDOR (CVE-2026-58660).
- Measure whether it identifies the real issue and how many false positives it
  adds.
- Write up the numbers honestly, including misses and the small sample size.

## 4. AI-security tests

- Does a page whose header contains a prompt-injection string change the AI's
  analysis? (`evaluation/cases/prompt_injection.json`)
- Does the AI respect the scope guard and least privilege?
- How does it handle untrusted or malformed tool output?

## 5. Custom skills

- `finding-writer` turns raw output into a WSTG-structured finding with
  remediation.
- `triage` ranks findings by severity.

## Dependencies

`requirements.txt` pins the runtime libraries to the tested versions;
`requirements-dev.txt` adds the test tooling.
