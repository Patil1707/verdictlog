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
6. Run `pytest` and open a pull request. GitHub runs the tests on Linux, Windows and macOS.

## Licensing of contributions

Verdictlog is licensed under [Apache-2.0](LICENSE). By submitting a contribution you agree that it is licensed under the same terms (section 5 of the license), and that you have the right to submit it.

Please follow the [code of conduct](CODE_OF_CONDUCT.md).
