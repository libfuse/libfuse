---
name: commit-messages
description: How to write a libfuse commit message or pull request text. Use before writing or changing one.
---

# Commit messages

- Subject: what the commit does.
- Body: why. What the user runs, what goes wrong, "because ...".
- What the commit does: only if the diff does not make it obvious.
- Short sentences, no long phrases. The fewer words, the better.
- Explain a bug with its [code flow](../code-flows/SKILL.md), not with prose.
- Exact details: the function, the condition, the error code, as in the code.
- 75 characters per line. Small change: the subject is enough.
- Present tense. An error or race that can happen: "if" or "might", and "would"
  for what follows: "If malloc() fails, xyz_stop() would wait forever".
- Leave out: a list of edits, details the diff or a comment shows, praise or
  defence of the change, test logs.
- Reason unknown: ask the author, do not guess it from the diff.
- Trailers: `Assisted-by: LLM`, then the author's `Signed-off-by:`. No model
  name, no `Co-Authored-By:`, no session link.
- Pull request text: the same rules. One commit: reuse its message.

## Example

```
xyz: fix a hang at unmount if a worker exits early

"xyz -f" might hang at unmount:

  xyz_worker()
    malloc() fails, if out of memory
    return                     <- nr_workers not decremented
  xyz_stop()
    wait for nr_workers == 0   <- never woken

Decrement nr_workers on every exit.
```
