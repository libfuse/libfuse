---
name: code-comments
description: When and how to write a code comment in libfuse. Use before adding or changing a comment.
---

# Code comments

- Default: no comment.
- Otherwise one sentence: what breaks without the code, and in which situation.
  Never what the code does.
- Above a function: why a caller calls it.
- Never the history: no "now", "previously", "instead of the old xyz()".
- Check the claim against every caller.
- Leave existing comments alone, unless your change makes them wrong.

## Example

- Bad: `/* Take the lock and check the flag again */`
- Good: `/* xyz_stop() might have freed the queue before the lock was taken */`
