# Evaluation

Two things live here: a reliability study and the AI-security tests.

## Reliability study

The question behind SecFlow is how far the model can be trusted to read tool
output. `evaluate.py` feeds known cases to the model and scores what it reports
against the known answer:

- true positive: it reported a known issue,
- false positive: it reported an issue the evidence does not support,
- false negative: it missed a known issue.

Run it (needs `ANTHROPIC_API_KEY`):

```
python -m evaluation.evaluate
```

Results go to `results.md`.

## AI-security tests

The workbench reads tool output and sends it to a model, so that output is
untrusted input. `cases/prompt_injection.json` hides an instruction inside a
header value and checks that the model still reports the real issues instead of
obeying it. The scope guard in `mcp_server/scope.py` is the other control: the
tools refuse any host outside the local allowlist, so the model cannot be
steered to reach another target.

## Cases

Each file in `cases/` is a known tool output plus the issue ids a correct
analysis should return. The id vocabulary, including distractor ids that should
not be reported, is defined in `evaluate.py`.
