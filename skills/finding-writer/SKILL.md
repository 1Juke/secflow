---
name: finding-writer
description: Turn raw security tool output into a structured WSTG-based finding with severity, evidence and remediation. Use when converting scan_headers or check_access_control results into a report finding.
---

# Finding writer

Turn one raw tool result into a single security finding. Work only from the
evidence in the tool output. Do not add issues the output does not support.

## Input

JSON from the SecFlow MCP server, either a `scan_headers` result (header and
cookie findings) or a `check_access_control` result (an IDOR probe).

## Output

A finding with these sections:

- **Title** short and specific.
- **Severity** High, Medium or Low. Add a CVSS 3.1 vector only when you can
  justify each metric from the evidence. If you cannot, say so and give a
  qualitative severity instead. Never invent a vector.
- **Affected component** the endpoint, header or cookie involved.
- **Description** what the issue is, in plain terms.
- **Evidence** quote the exact tool output (status codes, header names,
  `result_id`) this finding rests on.
- **Impact** what an attacker could do, no more than the evidence shows.
- **Remediation** the concrete fix.
- **References** the matching OWASP WSTG test id and CWE.

## Mapping

- Missing security header or weak cookie flag: WSTG-v42-CONF-* or
  WSTG-v42-SESS-02, usually Low unless combined with other issues.
- Server or version disclosure: WSTG-v42-INFO-02, Low.
- Broken access control (IDOR): WSTG-v42-ATHZ-04, CWE-639, High when a
  read-denied object can still be changed.

## Rules

- Cite the `result_id` and the exact fields you used.
- If the evidence is ambiguous, mark the finding "needs verification" and say
  what is missing.
- A human reviews every finding before it reaches a report. Write so that a
  reviewer can check each claim against the tool output.
