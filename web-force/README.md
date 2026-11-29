# Cybersecurity Workforce Planning

The Workforce application is independent of `../web-annotation/` (ATT&CK–NICE annotation study).

## Launch

From the CISO repository root:

```bash
./web-force/run.sh
```

Open http://127.0.0.1:8503. From this directory, you can also run `./run.sh`.
The launcher uses its own `.venv` environment and port 8503 to avoid conflicts.

## Set up a new environment

From the repository root:

```bash
python3.12 -m venv web-force/.venv
web-force/.venv/bin/python -m pip install -r web-force/requirements.txt
```

## Shared data

`configuration.py` resolves paths relative to its own location, regardless of the
working directory used to launch the application:

- `../data/`: NICE data, costs, `company_state.json`, and mappings under `all_models/`.
- `../scenario/`: analysis data and scripts; the sensitivity scripts import the
  optimizer from `web-force/`.

Data remains in its original directories. Organization state is read from and saved
to `../data/company_state.json`.

## Tests

Tests are grouped under `tests/`. Run the Workforce scoring tests from the repository root:

```bash
web-force/.venv/bin/python -m unittest discover -s web-force/tests -p 'test_scoring_consistency.py'
```

The pipeline tests are in `scenario/tests/` and require the pipeline environment.
See [the pipeline test instructions](../scenario/README.md#pipeline-checks).
