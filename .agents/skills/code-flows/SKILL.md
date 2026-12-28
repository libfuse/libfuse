---
name: code-flows
description: How to draw a code flow in a libfuse bug report, commit message or pull request text. Use before explaining how code reaches a bug.
---

# Code flows

- One line per call or statement, indented by call depth.
- Real function and variable names, only the lines that lead to the bug.
- `<-` marks where it goes wrong, with the condition.
- Two threads: two columns, time runs down.

## Example

```
thread A: xyz_stop()          thread B: xyz_worker()
  lock(q)
  free(q->ring)
  unlock(q)
                                lock(q)
                                read q->ring   <- use after free
```
