# Architecture

```
            Claude Code (agentic workflow)
                        |
      ------------------------------------------
      |                 |                       |
 Custom skills     MCP server              AI analysis
 (methodology)     (tools)                 (interpretation)
      |                 |                       |
      ------------------------------------------
                        |
             Own scoped test environment
          (Web & API, Linux & Docker, config)
                        |
          Finding verification + human review
                        |
              Security assessment report
```

## Flow

1. The MCP server exposes security tools to the AI, limited to an allowlisted
   local target.
2. The AI selects a tool, runs it, and reads the output.
3. A custom skill turns the raw output into a structured finding.
4. The human reviews each proposed finding and accepts or rejects it.
5. Only verified findings reach the report.
6. A separate evaluation measures how often the AI was right and how many
   false positives it produced.

## Design principles

- Least privilege: the AI can only reach the local lab, enforced in code.
- Human in the loop: no finding is reported without a human check.
- Honest evaluation: the reliability study reports real numbers, including
  the cases where the AI was wrong.
