# Contributing

Thanks for considering a contribution to `app_sec_testing`.

## Setting up

```bash
git clone https://github.com/michaellanuso/app_sec_testing.git
cd app_sec_testing
pip install -r requirements-dev.txt
```

## Running tests

```bash
pytest tests/ -v
```

## Adding a new check

Checks live in `checks.py`. Each check function:

1. Takes an `HttpClient` and either crawled `forms` or a target `url`
2. Returns a `list[Finding]`
3. Should not mutate shared state outside of issuing HTTP requests

Add a corresponding test in `tests/` — ideally against the included
`test_target/vulnerable_app.py`, or extend that app with a new seeded
vulnerability if your check needs one to validate against.

## Code style

- Run `flake8 .` before submitting a PR
- Keep functions focused; prefer composing small checks over one large one

## Reporting issues

Please open a GitHub issue with:
- What you ran (command/flags)
- Expected vs actual behavior
- Python version and OS

## Responsible use

This is an active security testing tool. Contributions that weaken or
remove the authorization gate in `core.py`, or that are clearly intended
to facilitate unauthorized testing, will not be accepted.
