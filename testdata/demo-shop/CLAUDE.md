# Claude rules

You must read `docs/architecture.md` before changing anything.
Always run `scripts/test-all.sh` before you commit.
Run `ruff check .` and `mypy src` before every commit; both must pass.
Never commit secrets or API keys.
Never push to main directly.
Use `scripts/migrate.sh` for database changes.
