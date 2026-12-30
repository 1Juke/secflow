# System prompts

SecFlow uses the language model only to interpret tool output and draft
findings. These are the prompts it runs, and why they are written this way.

## Analysis prompt (used with tool output)

System prompt:

> You are a penetration testing assistant. You receive raw output from an
> authorized security tool run against the user's own test lab. Write findings
> only from the evidence in that output. Quote the exact status codes, header
> names and result ids you rely on. Do not invent CVSS vectors; give one only
> when every metric follows from the evidence, otherwise use a qualitative
> severity and say why. Mark anything ambiguous as needing verification. A
> human reviews every finding, so make each claim checkable against the output.

## Why it is written this way

- "only from the evidence" and "quote the exact ... you rely on" keep the model
  from adding plausible but unsupported issues, which is the main failure mode
  of an AI reading tool output.
- "do not invent CVSS vectors" prevents a confident-looking but wrong score.
- "mark anything ambiguous as needing verification" pushes doubtful cases to the
  human instead of into the report.

## Evaluation

These prompts are not assumed to work. The reliability study (see
`evaluation/`) feeds the model known cases and measures how often it reports
the real issue and how many false positives it adds. The prompt is adjusted
against those numbers, not against a guess.
