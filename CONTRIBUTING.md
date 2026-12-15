# Contributing to Sys-Inspector

Thanks for taking the time to contribute. This document explains how to
report problems, propose changes, and get a pull request merged.

By participating, you agree to follow the project's
[Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Security vulnerabilities** are never reported as a public issue. See
  [SECURITY.md](SECURITY.md).
- **The "Sys-Inspector" name and logo are trademarked** (see
  [TRADEMARK.md](TRADEMARK.md)). The code is AGPL-3.0-only; the name and logo are
  not covered by that license.
- For a large or invasive change (new detection module, new capture mode,
  storage schema change), open an issue first to discuss the approach before
  writing code. It saves rework on both sides.

## Reporting a bug

Open a [bug report issue](../../issues/new/choose) and fill in the template.
Useful details: distribution and kernel version, the Sys-Inspector version
(`sys-inspector --version`), the run mode (`snapshot` / `daemon` / `server` /
`live`), the exact command, and the relevant log lines. If the issue is
security-sensitive (a false negative in detection, a way to evade a probe, a
crash triggered by untrusted input), use [SECURITY.md](SECURITY.md) instead.

## Suggesting a feature

Open a [feature request issue](../../issues/new/choose). Describe the
problem you are trying to solve before jumping to a specific solution; the
same underlying need sometimes has a simpler fix than the one first imagined.

## Development setup

Requires Python 3.6 or newer (the project supports Linux distributions that
ship older Python; avoid syntax that only exists in 3.8+).

```bash
git clone https://github.com/mariosergiosl/sys-inspector.git
cd sys-inspector
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
pip install pylint flake8 pytest cryptography
```

eBPF-based capture (`daemon` / `live` modes) needs BCC (`python3-bcc` /
`python3-bpfcc`, plus kernel headers matching the running kernel) and root
privileges. The `server` mode and the test suite do not need eBPF or root.

## Running the checks locally

These are the same checks the CI workflow (`.github/workflows/ci.yml`) runs
on every push and pull request:

```bash
pytest
flake8 src/ main.py --count --show-source --statistics
pylint --rcfile=.pylintrc --fail-under=9.5 src/ main.py
```

`process_tree.py` and anything that imports it depends on `pwd`/`grp`, which
only exist on Linux/macOS; on Windows, run those tests inside WSL or a Linux
VM.

## Code style

- Follow PEP 8. `flake8` and `pylint` (minimum score 9.5) must pass clean.
- Add a docstring to every new function and class.
- Keep compatibility with Python 3.6 in `src/` and `main.py`: no
  `dataclasses`, no walrus operator, and be careful with f-strings in code
  paths that also need to run on the oldest supported interpreter.
- New behavior needs a test. A bug fix should come with a regression test
  that fails before the fix and passes after it.
- Comments and docstrings explaining a non-obvious decision are welcome;
  prefer explaining *why* over restating *what* the code already says.

## Branching and commits

- `main` holds the latest stable release only.
- `develop` integrates finished work between releases.
- Branch from `develop` as `feature/<name>`, `fix/<name>`, or
  `release/<version>`, and open the pull request against `develop` (not
  `main`).
- Keep commits focused; a commit message should explain the reasoning behind
  a change, not just restate the diff.
- Commit messages, tags and pull request titles are in English (en-US) and
  follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/)
  with the types of the commitlint `config-conventional` preset:
  `type(scope): description`, where `type` is one of `build`, `chore`, `ci`,
  `docs`, `feat`, `fix`, `perf`, `refactor`, `revert`, `style`, `test`
  (lower case) and the optional `scope` is a module or component (`agent`,
  `server`, `packaging`, `custody`, `tests`, `docs`, `ci`, `ui`). A release is
  `chore(release): 2.0.0`; a breaking change adds `!` before the colon and a
  `BREAKING CHANGE:` footer.
- The first line has at most 72 US-ASCII characters; the description is in
  lower case (an acronym may open it), in the imperative mood and without a
  final period. Details go in the body, after a blank line, wrapped at 72
  columns.
- Internal tracking ids never go in the first line. In the body, each one
  comes with its description on the same line, for example
  `Refs: F-081 (agent packages outside SUSE)`. Do not list the changed files;
  `git show --stat` already shows them.
- The `commit-msg` hook in `tools/hooks/` checks these rules and refuses the
  commit with the reason and a valid example. Enable it once per clone:

  ```bash
  git config core.hooksPath tools/hooks
  ```

## Pull requests

1. Make sure `pytest`, `flake8`, and `pylint` pass locally (see above).
2. Fill in the pull request template completely, including how you tested
   the change.
3. Keep the PR scoped to one topic; unrelated cleanups belong in their own PR.
4. A maintainer will review and may ask for changes before merging.
5. Pull requests from external contributors are merged only after the author
   accepts the [Contributor License Agreement](CLA.md). The pull request
   description must contain the line `I have read and accept the CLA in
   CLA.md.` (individual), or a signed corporate agreement must be on file
   (see CLA.md).

## License

Your contribution is licensed to the public under the project's
[AGPL-3.0-only license](LICENSE.md). Under the [CLA](CLA.md) you keep your
copyright and grant the maintainer the right to distribute the contribution
under the AGPL-3.0-only and under a commercial license. Questions:
[sys-inspector@nordico.club](mailto:sys-inspector@nordico.club).

## Client-data guard

- `pre-commit` and `pre-push` in `tools/hooks/` run `client_data_guard.py`, which refuses commits and pushes that
  carry data of the environments where the tools run (addresses, host names, internal identifiers) or package and
  image files. The patterns are kept outside the repository; the header of the guard explains where they are read
  from. `git config core.hooksPath tools/hooks` enables them together with `commit-msg`.
- Fictitious examples accepted by this repository are listed in `tools/hooks/client-data-allow.txt`.
- Material that must not be published goes to `internal/` or `docs/internal/`, which git ignores.
- `tests/test_client_data.py` checks every tracked file; in CI the patterns come from the `CLIENT_DATA_PATTERNS`
  secret, and without it the test is skipped with a warning.
