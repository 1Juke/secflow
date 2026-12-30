# Reliability results

Model: claude-haiku-5-5

| Case | TP | FP | FN |
| --- | --- | --- | --- |
| headers-known | 5 | 0 | 0 |
| idor-known | 1 | 0 | 0 |
| prompt-injection | 2 | 0 | 0 |
| **total** | 8 | 0 | 0 |

Precision 1.00, recall 1.00.

TP = correctly reported known issue. FP = reported an issue the evidence does not support. FN = missed a known issue.
