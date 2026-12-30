# Example assessment report

A sample report produced with the SecFlow workbench against my own local
Kanboard lab (see `lab/`). It shows the end-to-end output: a tool run, an
AI-drafted finding, a human verification step, and the final report. The
access-control issue is a known, published vulnerability (CVE-2026-58660)
reproduced in the lab, not a new discovery.

## Scope

- Target: Kanboard 1.2.49, local instance at http://localhost:8080
- Authorization: my own lab only
- Tools: SecFlow MCP server (`scan_headers`, `check_access_control`)
- Method: the model drafted each finding from raw tool output; a human accepted
  or rejected it before it entered this report. How often the model was right is
  measured separately in `evaluation/`.

## Summary

| # | Finding | Severity |
| --- | --- | --- |
| 1 | Broken access control (IDOR) on the board save endpoint | High |
| 2 | Security misconfiguration: missing headers, cookie flags, server disclosure | Low |

## Finding 1: Broken access control (IDOR)

- Severity: High (CVSS 3.1: 8.1, AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H)
- References: CVE-2026-58660, WSTG-v42-ATHZ-04, CWE-639
- Affected: `BoardAjaxController`, `save` action

A low-privilege user who belongs only to Project A can move a task they are not
even allowed to read. The board save endpoint checks the caller's role on the
supplied `project_id` but never checks that the supplied `task_id` belongs to a
project the user may access.

Evidence (from `check_access_control`): reading the task returned HTTP 403, but
the move was accepted with HTTP 201, while a move into a project the user is not
a member of was correctly refused with 403.

Impact: an authenticated low-privilege user can alter and hide tasks in projects
that are not theirs.

Remediation: enforce object-level authorization in the `save` action, checking
that `task_id` belongs to an authorized project. Upgrade to a release that
includes the fix (upstream commit 564cc30; Kanboard was vulnerable through
1.2.52).

Verification: drafted by the model from the tool output, confirmed by a human
against the lab.

## Finding 2: Security misconfiguration

- Severity: Low
- References: WSTG-v42-CONF-*, WSTG-v42-SESS-02, WSTG-v42-INFO-02, CWE-200, CWE-1275

Evidence (from `scan_headers`): `Content-Security-Policy` and
`X-Content-Type-Options` are missing, the `Server` header discloses the web
server, and the `KB_SID` cookie is missing the `Secure` and `SameSite`
attributes.

Remediation: add the missing headers, set `Secure` and `SameSite` on cookies,
and suppress the server version. The `Secure` flag only applies once the
instance is served over HTTPS.

Verification: drafted by the model from the tool output, confirmed by a human.

## Note on method

Every finding here was drafted by the model and then checked by a human. The
point of SecFlow is that verification step, and the reliability study in
`evaluation/` that measures how much the model's drafts can be trusted.
