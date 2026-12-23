# SecureKeyAgent project skills

These [Codex skills](https://developers.openai.com/codex/skills/) are local to this repository. They do not ship in either Swift product.

| Skill | Use in this project | Pinned upstream source | License |
| --- | --- | --- | --- |
| [`$create-cli`](skills/create-cli/SKILL.md) | Commands, help, completion, output and exit behavior | [Peter Steinberger · f960956](https://github.com/steipete/agent-scripts/tree/f96095604b87c0541e02d8652237a6d79481a9a6/skills/create-cli) | [MIT](skills/create-cli/LICENSE) |
| [`$swiftui-pro`](skills/swiftui-pro/SKILL.md) | KeyManager state, accessibility, layout and SwiftUI review | [Paul Hudson · f2920b6](https://github.com/twostraws/SwiftUI-Agent-Skill/tree/f2920b63995263f57b3e198674e89a602efba6d2/swiftui-pro) | [MIT](skills/swiftui-pro/LICENSE) |

The original skill directories are unchanged. Each includes a copy of its repository's root license. The CLI guide referenced by its upstream path is [available locally](skills/create-cli/references/cli-guidelines.md). Apply SwiftUI advice to the macOS target defined in [Package.swift](../Package.swift).

When updating a skill, compare its files and license with the pinned revision, review any new instructions and executable files, then update the source link.
