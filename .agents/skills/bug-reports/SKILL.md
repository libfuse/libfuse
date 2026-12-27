---
name: bug-reports
description: Where to report a libfuse bug and how to write the report. Use before writing any bug report, security report or review finding.
---

# Bug reports

## Security report or public issue

Send a [security report](../../../SECURITY.md) only if a released version has
the vulnerability. Check the code of the release, not of master:

```
git tag -l 'fuse-[0-9]*' --sort=-v:refname
git show <tag>:<file>
```

- In a release: private security report, never a public issue.
- Only in master: public issue, or a pull request with the fix.
- Only in a pull request: comment there.

## Before you write

- Follow the code path from the input to the bug. Read every check on the way,
  callers included. One of them stops it: no report.
- No code path to a real failure: no report.
- One report per bug. Search the existing issues first.

## Format

- Explain why it goes wrong, with the [code flow](../code-flows/SKILL.md), not with
  prose.
- What the code does: only if it is not obvious.
- Short sentences, no long phrases. The fewer words, the better.
- Exact details: the function, the condition, the error code, as in the code.
- Present tense. An error or race that can happen: "if" or "might", and "would"
  for what follows: "If malloc() fails, xyz_stop() would wait forever".

```
<function>(): <what goes wrong>

Affected: <release tags you checked>
Trigger:  <who does what>
Impact:   <what the trigger achieves>
Code flow:
  <caller>()
    <function>()
      <statement>   <- <what goes wrong, under which condition>
Reproducer: <commands and output, or "not reproduced, code reading only">
Fix:      <one line, or a patch>
```

No introduction, background, severity essay, general advice or summary.
