# init stage

Prepares the analysis foundations for the target repository in three deterministic checks plus one `InitAgent` session:

1. **YASA (`yasa/`)**: initializes the YASA code-graph cache, verifies cache status, and runs a connectivity probe via MCP.
2. **CWE (`cwe/`)**: validates the offline CWE Top 25 ZIP/XML archive (defaults to `.knowledge/cwe-top25-1435.xml.zip`).
3. **Repository scan (`scanner.py`)**: builds `repo_profile` (languages, frameworks, runtime hints), candidate documentation list, and candidate security-fix Git commits.
4. **InitAgent (`node.py`)**: inspects key docs and security commits, persists document notes, security history, and `overview_markdown` into the unified run-scoped `workspace.sqlite`.

Artifacts are written under `stages/init/` (`stage.json`, `overview.md`, `usage.json`, `sessions/`).
