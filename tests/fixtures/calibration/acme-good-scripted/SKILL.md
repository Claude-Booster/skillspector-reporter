---
name: acme-good-scripted
description: Formats ACME weekly status notes into a short Markdown table. Use when an ACME team lead asks for the weekly status table.
allowed-tools: Read, Write
permissions: [file_read, file_write]
---

# ACME weekly notes

Reads the notes file the user names and writes the table to `table.md` next to it. That is the only file it writes. The checks it applies are listed in `rules/patterns.json`.
