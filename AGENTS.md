# Instructions for AI agents

Read the skill before you start:

- Bug or security report: [bug-reports](.agents/skills/bug-reports/SKILL.md)
- Commit message, pull request text: [commit-messages](.agents/skills/commit-messages/SKILL.md)
- Code flow: [code-flows](.agents/skills/code-flows/SKILL.md)
- Code comment: [code-comments](.agents/skills/code-comments/SKILL.md)

## All text

- Draft, cut half, then send. Every word the reader does not need is a defect.
- Name the function, field or option, never "the flag" or "this path".
- Write only what you checked in the code.
- An error or race that can happen is "if" or "might", never "fails".

## Changes

- Change only the lines the task needs. No reformatting, no renames.
- `scripts/run-checkpatch.sh <commit>` must exit with 0 for every commit.
