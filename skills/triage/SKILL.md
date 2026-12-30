---
name: triage
description: Rank a set of security findings by severity and flag the ones that need human verification first. Use after finding-writer has produced findings from tool output.
---

# Triage

Order a list of findings so the most serious and the least certain come first.

## Input

A list of findings (from the finding-writer skill or raw tool output).

## Output

An ordered list. For each finding give:

- its rank,
- a one-line reason,
- a false-positive risk: low, medium or high,
- whether it needs human verification before reporting.

## Ordering

1. Broken access control and authentication issues.
2. Issues with real, demonstrated impact over issues that are only theoretical.
3. Security misconfiguration and information disclosure.

Within the same class, a finding the tool marked uncertain ranks above a clear
one, so a human checks the doubtful cases first.

## Rules

- Do not raise or lower a severity the finding-writer set without saying why.
- Never drop a finding silently. If you think one is a false positive, keep it
  and mark it high false-positive risk for the human to confirm.
