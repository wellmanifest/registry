# Verification: ticket-024

- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_dockuri_manifest.py -v`: `Ran 2 tests in 0.090s OK` (zero skips).
- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -q`: `Ran 48 tests in 0.852s OK`.
- `ruff check tests/test_dockuri_manifest.py`: `All checks passed!`.
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh`: `GOV-PASS: passed (0 errors, 0 warnings)`.
- Authority invariants preserved: zero edits to `operations/dockuri.json` or `src/`.
