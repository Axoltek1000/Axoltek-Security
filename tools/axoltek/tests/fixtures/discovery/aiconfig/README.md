Inert test fixtures for the AI-config scanner (tools/axoltek/aiconfig/scanner.py).

Directories and files whose real name starts with a dot are stored with a `dot_` prefix
(for example `dot_claude/settings.json`) so editors and agents never load them from this
repository. The tests copy each fixture into a temporary folder and rename `dot_` to `.`.
Every URL uses the reserved `.invalid` TLD; nothing here is ever executed.
