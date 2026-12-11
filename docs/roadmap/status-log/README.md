# Status log entries

One file per entry, named `YYYY-MM-DD-<topic>.md` (the topic is usually the branch name without its prefix), each
starting with a `## <title> (<date>, #<issue>)` heading like the sections of [../STATUS-LOG.md](../STATUS-LOG.md).

Why: every pull request used to append a section to the end of STATUS-LOG.md, so any two open pull requests conflicted
there and every merge re-broke the others. A new file per entry never conflicts. STATUS-LOG.md keeps the entries up
to 2026-12-09 and is no longer appended to; read it first, then this folder in name (date) order.
