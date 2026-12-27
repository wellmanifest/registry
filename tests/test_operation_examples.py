"""Example phrases reach a projection only when the spec records them."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from wellmanifest_registry.cli import main as registry_cli

EXAMPLES = {"pl": ["pokaż wycenę", " pokaż wycenę ", "ile to kosztuje"], "en": ["show the quote"], "de": ["Angebot zeigen"]}
CONTEXT = {"subject": "quote", "domain": "sales", "intent": "show"}
RECORD = "DO RECORD EXAMPLES = ENTRY.EXAMPLES NEGATIVE_EXAMPLES = ENTRY.NEGATIVE_EXAMPLES CONTEXT = ENTRY.CONTEXT"


def build(tmp_path: Path, kind: str, operation: dict, record: str = RECORD) -> tuple[int, dict]:
    adapter = {"uri-function": "dockuri-manifest@v2", "poa-process": "poa-descriptor@v1"}[kind]
    (tmp_path / "source.json").write_text(json.dumps({"operations": [operation]}), encoding="utf-8")
    spec = tmp_path / "operations.registry.policy"
    spec.write_text("\n".join([
        "DOCUMENT OPERATIONS", "VERSION 1", "LANGUAGE EN", "MODE STRICT", 'PURPOSE "Examples"',
        'POLICY "wellmanifest.registry/policy/v1"', "",
        "SOURCE OPERATIONS", f'  KIND = "{kind}"', f'  ADAPTER = "{adapter}"', '  ROOTS = ["source.json"]', "END", "",
        "PROJECTION OPERATIONS_V1", '  SCHEMA = "wellmanifest.registry/operations/v1"', '  FORMAT = "repo-json@1"',
        '  OUTPUT = "out.json"', "END", "",
        "RULE REG-OP-001 TYPE REQUIRED", 'WHEN ENTRY.ID != ""', "DO INCLUDE TARGET = OPERATIONS_V1", record, "",
    ]), encoding="utf-8")
    code = registry_cli(["build", "--root", str(tmp_path), str(spec)])
    out = tmp_path / "out.json"
    return code, json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}


def operation(**extra: object) -> dict:
    return {"id": "quote.show", "uri": "proc://shop/quote.show/v1", "effects": ["read"], **extra}


@pytest.mark.parametrize("kind", ["uri-function", "poa-process"])
def test_recorded_fields_keep_language_and_order(tmp_path: Path, kind: str) -> None:
    code, projection = build(tmp_path, kind, operation(
        examples=EXAMPLES, negative_examples=["pay the invoice"], context=CONTEXT))
    assert code == 0
    recorded = {item["key"]: item["value"] for item in projection["entries"][0]["recorded"]}
    assert recorded["examples"] == {"de": ["Angebot zeigen"], "en": ["show the quote"], "pl": ["pokaż wycenę", "ile to kosztuje"]}
    assert recorded["negative_examples"] == {"und": ["pay the invoice"]}
    assert recorded["context"] == CONTEXT
    assert projection["grants_execution_authority"] is False


def test_examples_stay_out_unless_the_spec_records_them(tmp_path: Path) -> None:
    code, projection = build(tmp_path, "uri-function", operation(examples=EXAMPLES), record="")
    assert code == 0 and "ile to kosztuje" not in json.dumps(projection, ensure_ascii=False)


@pytest.mark.parametrize("wrong", [
    {"examples": {"polski język": ["x"]}}, {"examples": {"pl": "pokaż"}}, {"examples": {"pl": [""]}},
    {"negative_examples": "x"},
])
def test_wrong_shape_is_an_error(tmp_path: Path, wrong: dict) -> None:
    assert build(tmp_path, "uri-function", operation(**wrong))[0] != 0
