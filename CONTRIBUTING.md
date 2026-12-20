# Contributing to Verdictlog

Thanks for helping. Bug reports, fixes, docs and new integrations are all welcome.

## Before you start

- **Security issues:** don't open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Bigger changes** (a new record type, a change to the evidence format in [docs/SPEC.md](docs/SPEC.md), a new dependency): open an issue first so we can agree on the approach.
- **Never put real patient data** in issues, tests, fixtures or screenshots. Use synthetic data.

## Set up

```bash
git clone https://github.com/Patil1707/verdictlog
cd verdictlog
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

To also run the suite on Postgres:

```bash
VL_TEST_POSTGRES_URL=postgresql+psycopg://user:pass@localhost/postgres pytest
```

## Making a change

1. Create a branch from `main`.
2. Add or update tests. Every security fix needs a regression test in `tests/test_security.py`.
3. If you change the database schema, add an Alembic migration under `verdictlog/migrations/`.
4. If you change what is signed or how it is verified, update [docs/SPEC.md](docs/SPEC.md) and keep old records verifiable.
5. Add a line to [CHANGELOG.md](CHANGELOG.md) under "Unreleased".
6. Run the same checks as CI, then open a pull request. GitHub runs the tests on Linux, Windows and macOS.

```bash
ruff check . && ruff format --check .   # lint and formatting (`ruff format .` fixes formatting)
mypy                                    # type check
bandit -q -r verdictlog -x verdictlog/migrations
pytest --cov                            # tests, with a coverage floor
```

## Checks on every pull request

GitHub runs these automatically, and the test jobs must pass before a change can be merged into `main`:

- the test suite on Linux (Python 3.10 to 3.13), Windows and macOS, and on Postgres;
- a Docker build that must start and answer its health check;
- a package build that is installed and runs the demo setup;
- a dependency audit (`pip-audit`) and CodeQL code scanning.

## Releasing (maintainer)

1. Move the "Unreleased" notes in `CHANGELOG.md` under a new version heading, and set the same version in `pyproject.toml`, `verdictlog/__init__.py`, `clients/typescript/package.json` (and its lock file), and the Helm chart (`Chart.yaml` and the image tag in `values.yaml`).
2. Commit, then tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. The release workflow tests and builds it, creates the GitHub Release from the changelog and publishes the Docker image to `ghcr.io/patil1707/verdictlog`.
4. Approve the `pypi` and `npm` deployments in the workflow run; they then publish to PyPI and npm with provenance.

## Licensing of contributions

Verdictlog is licensed under [Apache-2.0](LICENSE). By submitting a contribution you agree that it is licensed under the same terms (section 5 of the license), and that you have the right to submit it.

Please follow the [code of conduct](CODE_OF_CONDUCT.md).
