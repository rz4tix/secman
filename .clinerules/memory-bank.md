# Memory Bank Rules

## Read
At the start of every task:
1. Read `memory-bank/progress.md`
2. Understand the current state, theme rules, and "Do NOT Change" list before making any edits.

## Update
Update `memory-bank/progress.md` after any of the following:
- A new page or component is added
- A page/feature is completed
- Theme tokens, fonts, colors, or component classes change
- Image assets are added or removed
- Build configuration changes
- Any item in "Remaining" is finished or a new item is added

## Constraints
- Never change auth, API calls, routing, state management, backend logic, or business logic unless explicitly instructed.
- Follow the Wild West pixel theme rules defined in `progress.md`.
- Check builds (`go build ./...` + `npm run build`) after every change phase.
- Restart Docker containers (`docker restart secman-db secman-api secman-frontend`) after every task/prompt.
