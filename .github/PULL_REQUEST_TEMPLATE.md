## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Security / guardrail improvement
- [ ] Documentation / CI / chore

## Checklist
- [ ] Strict read-only guardrails preserved (AST + DB transaction)
- [ ] No `stdout` pollution (all logging goes to `stderr`)
- [ ] No credentials/DSNs leaked in tool outputs, errors, or logs
- [ ] Unit tests added/updated and passing (`uv run pytest tests/unit/`)
- [ ] Integration tests verified (if adapter/database logic changed)
