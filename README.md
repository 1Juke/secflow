<img src="secflow-banner.svg" alt="SecFlow: AI-assisted security workbench" width="100%">

# SecFlow

AI-assisted security workbench. It lets an AI assistant drive my own security
tools through an MCP server, run them only against my own scoped lab, and turn
the raw output into verified findings and a report. It also measures how
reliably the AI interprets known results.

Status: code complete (December 2026). The reliability numbers are in
`evaluation/results.md`; run `python -m evaluation.evaluate` to reproduce them.

## Why

I built a few individual security tools and wanted to see how an AI assistant
could use them end to end: pick what to run, read the output, and draft a
finding, with a human checking every step. The interesting question is not
"can an AI use a tool" but "how often is it right, and how do you catch it
when it is wrong."

## Architecture

<img src="docs/architecture.svg" alt="SecFlow architecture" width="100%">

- Claude Code drives the workflow (agentic development).
- An MCP server exposes the security tools (headercheck and the Kanboard
  access-control check).
- Custom skills turn raw output into structured findings and reports.
- Everything runs against a scoped local lab with a host allowlist.
- Every AI-proposed finding goes through a human verification step before it
  reaches the report.

## The MCP server

`mcp_server/` is a Model Context Protocol server (MCP Python SDK 2.x). It
exposes three tools to an AI client:

- `scan_headers(url)` checks a target's HTTP security headers and cookie flags.
- `check_access_control(base_url, target_task)` probes the Kanboard lab for a
  broken access-control (IDOR) flaw as a low-privilege user.
- `read_result(result_id)` returns a stored result as JSON.

Every tool that makes a network request enforces a host allowlist in code: by
default only `localhost` and `127.0.0.1` are allowed. The check runs on every
redirect hop, not just the first URL, so an in-scope host cannot redirect the
request to an off-scope one. `read_result` touches no network. The allowlist
can be changed with `SECFLOW_ALLOWED_HOSTS`. The access-control tool reads the
low-privilege user's session cookie from `KB_SID`.

The only data that leaves the machine is the raw tool output (status codes,
header names, cookie flags), which the analyze and evaluate steps send to the
Anthropic API for interpretation. Target responses, cookies and the API key are
never forwarded. Run with `--no-ai` to skip the model entirely.

## The lab

`lab/` runs the scoped test environment: Kanboard 1.2.49 in Docker, on
`localhost:8080`. See `lab/README.md` for setup, the low-privilege user, how to
get `KB_SID`, and how to reset.

## Skills and prompts

`skills/` holds two custom skills:

- `finding-writer` turns one tool result into a WSTG-structured finding, working
  only from the evidence and never inventing a CVSS vector.
- `triage` ranks findings by severity and flags the uncertain ones for human
  review first.

`prompts/system-prompts.md` documents the analysis prompt and why it is written
to keep the model inside the evidence.

## Workbench: run, analyze, verify

`workbench/` is a reproducible pipeline. It runs a tool, sends the raw output to
the model with the documented prompt, shows the proposed finding, and asks you
to accept or reject it. Every decision is logged to `findings_log.jsonl`, so the
report contains only findings a human confirmed.

```
pip install -r requirements-dev.txt
python -m workbench.run headers http://localhost:8080/
python -m workbench.run access-control http://localhost:8080 --task 3
```

At the review step, `accept`/`reject` are logged; `skip` (or anything else)
prints "skipped, not recorded" and writes nothing to `findings_log.jsonl`.

To try a tool without an API key, add `--no-ai`: it runs the tool and prints the
findings, skipping the AI step. The scope guard allows only localhost by default,
so to scan another host you are authorized to test, add it to
`SECFLOW_ALLOWED_HOSTS` first.

```
python -m workbench.run headers http://localhost:8080/ --no-ai
```

It reads two values from a `.env` at the repository root:

```
KB_SID=the-low-privilege-user-session-cookie
ANTHROPIC_API_KEY=your-key
```

`.env` is in `.gitignore` and must never be committed.

## Evaluation: how reliable is the AI?

`evaluation/` is the point of the project. `evaluate.py` feeds known cases to the
model and scores what it reports against the known answer: true positives, false
positives (issues it made up) and false negatives (issues it missed). One case
hides a prompt-injection string inside a header value to check the model reports
the real issues instead of obeying it.

```
python -m evaluation.evaluate
```

Results, including where the model is wrong, go to `evaluation/results.md`.
These are preliminary numbers from a small, fixed set of cases against one
model: a method demonstration, not a general reliability benchmark.

## Tests

`tests/` covers the scope guard, the header logic, the MCP tools, the evaluation
scoring and the verification log. Run them from the repository root:

```
python -m pytest
```

## Example report

`reports/example-report.md` is a sample report produced with the workbench
against the lab, showing the verified findings end to end.

## Connect an AI client

```
{
  "mcpServers": {
    "secflow": {
      "command": "python",
      "args": ["-m", "mcp_server.server"],
      "env": { "KB_SID": "your-local-session-cookie" }
    }
  }
}
```

Run the client from the repository root so the package imports.

## Components

- `mcp_server/` MCP server wrapping the tools (done)
- `skills/` custom finding and reporting skills (done)
- `prompts/` documented system prompts (done)
- `lab/` scoped test environment (done)
- `workbench/` run, analyze and verify pipeline (done)
- `evaluation/` reliability study and AI-security tests (done)
- `tests/` automated tests (done)
- `reports/` example assessment report (done)

## Scope and ethics

All testing runs only against my own local lab. The MCP server enforces a host
allowlist (localhost only). Nothing here is pointed at systems I do not own.

## Status by component

- [x] MCP server
- [x] Custom skills
- [x] Documented prompts
- [x] Scoped lab
- [x] AI analysis and verification
- [x] Reliability study
- [x] AI-security tests
- [x] Tests and QA
- [x] Example report
