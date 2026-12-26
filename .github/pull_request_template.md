## What and why

<!-- First, three easy sentences for people: what was wrong or missing, and what is better now.
Link the issue: "Closes #123". -->

## After the update

<!-- What somebody has to do after updating, or "Nothing". -->

---

<!-- The technical part: what changed and how you checked it. -->

## Checklist

See the full list, by kind of change, in [AGENTS.md](https://github.com/kazyklas/monaitoring/blob/main/AGENTS.md#definition-of-done-change-checklist).
Tick what applies; say why anything relevant was skipped.

- [ ] Tests added or updated; `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy`, `uv run pytest` pass
- [ ] Dashboard builds (`cd frontend && npm run build`) if `frontend/` or the API changed
- [ ] Config keys: `config.py` (safe default, secrets as `*_file`), `examples/monaitoring.yaml`, `packaging/container/config.yaml` if needed
- [ ] Website docs updated: the page of the topic in `website/docs/`, including the config reference and API/CLI tables (details go here); `uv run python scripts/check_docs.py` passes
- [ ] `README.md` only if its feature bullets, quick start, minimal config, docs links or status changed (keep it short; links absolute)
- [ ] Landing page (`website/index.html`) still accurate (feature cards, install tabs, example config)
- [ ] Packaging: `nix/package.nix` (deps, `npmDepsHash`), `nix/module.nix` + VM test, `src/monaitoring/data/systemd`, `packaging/container`, `Containerfile`
- [ ] Design doc (`docs/design.md`) updated if a decision, requirement or milestone changed
- [ ] `AGENTS.md` updated if layout, commands, conventions or this checklist changed
