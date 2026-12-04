# Attribution

The hunting/methodology skill files under `redteam/knowledge/skills/` are vendored from:

- **Claude-BugHunter** by **Sachin Sharma** — https://github.com/elementalsouls/Claude-BugHunter

Skill/methodology content is licensed under **Creative Commons Attribution 4.0
International (CC BY 4.0)** — see `LICENSE-CONTENT`. Some skills were themselves
vendored upstream (e.g. `shuvonsec/claude-bug-bounty`, MIT); see the source repo's
`docs/credits.md` for full upstream attribution.

The URL→skill classification regexes in `redteam/ai/knowledge.py` are adapted from
the project's MIT-licensed `cbh` CLI (`cbh/cli.py`).

RedTeamAI uses these as a **knowledge base** to ground AI-generated test cases.
We have not modified the skill content; adaptations and integration code are our own.

Credit: Sachin Sharma / Claude-BugHunter.
