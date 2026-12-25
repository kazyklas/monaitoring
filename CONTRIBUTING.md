# Contributing

Thank you for helping. You do not need to write code: a good report helps a lot.

## Report a problem

[Open an issue](https://github.com/kazyklas/monaitoring/issues/new/choose) and pick the form
that fits: something does not work, a missed problem or an idea. The page is public, so
take passwords and private names out of what you paste.

A security problem is different: report it privately, as [SECURITY.md](SECURITY.md) says.

## Ask a question

You want to know how something works, or how to set it up?
[Ask in Discussions](https://github.com/kazyklas/monaitoring/discussions/new?category=q-a).
That page is public too, and others can answer.

## A problem that monaitoring did not notice

**These are the most welcome reports.** Something on your machine broke and no message came.
Tell us what broke and how you could have seen it, for example a line in a log. That is how
monaitoring learns what to watch next.

## Run it from source

You need Linux, git, [uv](https://docs.astral.sh/uv/) and Node 22.

```sh
git clone https://github.com/kazyklas/monaitoring.git
cd monaitoring
npm --prefix frontend ci
npm --prefix frontend run build
uv run monaitoring run --config examples/monaitoring.yaml --state-dir ./state
```

Then open <http://127.0.0.1:9130>. The example config sends no message to anybody. If
monaitoring already runs on this machine, add `--port 9131` to the last command and open
that port.

## Send a change

For something large, open an issue first, so that no work is lost. Then:

1. Fork the repository and make a branch from `main`.
2. Change the code. A fix comes with a test that fails without it.
3. Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy` and
   `uv run pytest` (about 7 minutes; `.github/scripts/tests.sh` runs the same tests in
   parts at the same time, in 1 to 3 minutes). If you changed `frontend/`, also run
   `npm --prefix frontend run build` and `npm --prefix frontend test`.
4. Open a pull request. It asks what changes, in a few easy sentences.

[AGENTS.md](AGENTS.md) has the details: what lives where, the rules of the code, and the
list of places that a change has to update. It is written for people and for AI assistants.
