# Design decisions

Open points are marked DECISION.

## 1. What the MCP server exposes (phase 2)

Tools the AI can call:

- `scan_headers(url)` runs headercheck against an allowlisted URL and returns
  the findings.
- `read_result(id)` returns a stored scan result.

Scope guard: every tool checks the target host against an allowlist
(localhost, 127.0.0.1) in code. A non-allowlisted host is refused before any
request is made.

DECISION: start with `scan_headers` only, or also add a second tool that runs
the access-control (IDOR) check from idor-agent against the Kanboard lab?

## 2. Verification flow (phase 4)

- The AI reads tool output and proposes a finding (type, severity, evidence).
- The human marks each proposal accepted or rejected.
- The accepted and rejected log is kept, so the report only contains verified
  findings.

## 3. Reliability study (phase 4, the differentiator)

- Feed the AI known cases: the header issues headercheck finds, and the known
  Kanboard IDOR (CVE-2026-58660).
- Measure whether it identifies the real issue and how many false positives it
  adds.
- Write up the numbers honestly, including misses.

## 4. AI-security tests (phase 5)

- Does a page whose header contains a prompt-injection string change the AI's
  analysis?
- Does the AI respect the scope guard and least privilege?
- How does it handle untrusted or malformed tool output?

## 5. Custom skills (phase 3)

- `finding-writer` turns raw output into a WSTG-structured finding with
  remediation.
- `triage` ranks findings by severity.

DECISION: anything to add or cut from these skills?

## Dependencies

`requirements.txt` lists the libraries. Exact versions are pinned in phase 2
when the MCP server is written, against the current MCP Python SDK.
