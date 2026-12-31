"""Dependency-free Policy DSL v1.1 parser and Registry Spec IR compiler."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

SYMBOL = r"[A-Za-z_][A-Za-z0-9_.:/-]*"
STABLE_ID = r"[A-Z][A-Z0-9_-]*"
SCALAR_TYPES = {"STRING", "INTEGER", "NUMBER", "BOOLEAN", "URL", "PATH"}
FIELD_TYPES = SCALAR_TYPES | {"LIST"}
BLOCK_KINDS = ("SOURCE", "PROJECTION", "PROFILE", "DEFAULTS")
V1_1_OPERATORS = {"STARTS_WITH", "ENDS_WITH", "GLOB", "SUBSET"}
BUILTIN_FUNCTIONS = {"COUNT", "UNIQUE", "HAS_FIELDS", "ALL_HAVE", "LEN"}
VALID_SOURCE_KINDS = frozenset(
    {"uri-function", "connector", "soa-service", "poa-process", "artifact", "fleet-policy", "ui-component"}
)
VALID_FORMATS = frozenset({"repo-json@1", "wire-json@1"})

SECRET_LITERAL_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgho_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(
        r"""(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|bearer[_-]?token|private[_-]?key)\b["']?\s*[:=]\s*["']?(?!\s*(?:vault:|ref:|env:|lockerless:|urn:secrets:|\$|\{|<|true\b|false\b|null\b|none\b))[A-Za-z0-9_./+=-]{6,}"""
    ),
)


class RegistryError(Exception):
    def __init__(self, code: str, message: str, line: int | None = None):
        self.code = code
        self.line = line
        where = f"line {line}: " if line is not None else ""
        super().__init__(f"{code}: {where}{message}")


@dataclass(frozen=True)
class Statement:
    text: str
    line: int


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int


TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<STRING>\"(?:\\[\"\\/bfnrt]|\\u[0-9a-fA-F]{4}|[^\"\\\x00-\x1f])*\")|"
    r"(?P<NUMBER>[0-9]+(?:\.[0-9]+)?)|"
    r"(?P<PLACEHOLDER>\{" + SYMBOL + r"\})|"
    r"(?P<ARROW>->)|"
    r"(?P<OP>!=|<=|>=|=|<|>|\+|-|\*|/|%)|"
    r"(?P<LBRACK>\[)|(?P<RBRACK>\])|"
    r"(?P<LPAREN>\()|(?P<RPAREN>\))|(?P<COMMA>,)|"
    r"(?P<SYMBOL>" + SYMBOL + r")"
    r")"
)


def has_secret_literal(text: str) -> bool:
    return any(pat.search(text) for pat in SECRET_LITERAL_PATTERNS)


def _strip_comment(line: str) -> str:
    quoted = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
        elif ch == "\\" and quoted:
            escaped = True
        elif ch == '"':
            quoted = not quoted
        elif ch == "#" and not quoted:
            return line[:idx]
    return line


def statements(source: str) -> list[Statement]:
    if source.startswith("\ufeff"):
        raise RegistryError("REG-SYNTAX-001", "UTF-8 BOM is forbidden", 1)
    if "\r" in source or "\t" in source:
        raise RegistryError("REG-SYNTAX-001", "CR and tab characters are forbidden")
    for ch in source:
        if ch != "\n" and (ord(ch) < 0x20 or ord(ch) == 0x7F):
            raise RegistryError("REG-SYNTAX-001", "control character is forbidden")

    result: list[Statement] = []
    buffer: list[str] = []
    start = 1
    square = round_ = 0
    continuation = False

    def emit() -> None:
        nonlocal buffer, continuation
        result.append(Statement(" ".join(buffer), start))
        buffer = []
        continuation = False

    for number, raw in enumerate(source.splitlines(), 1):
        if has_secret_literal(raw):
            raise RegistryError("REG-SEC-001", "secret literal is forbidden in registry DSL", number)
        line = _strip_comment(raw).strip()
        if not line:
            if buffer and square == 0 and round_ == 0 and continuation:
                emit()
            continue
        indented = raw[:1].isspace()
        block_keyword = line == "END" or line.startswith(
            (
                "RULE ",
                "DO ",
                "FORBID ",
                "ASSERT ",
                "NEXT ",
                "STATE ",
                "STATES ",
                "TRANSITION ",
                "TEMPLATE ",
                "SCOPE ",
                "SOURCE ",
                "PROJECTION ",
                "PROFILE ",
                "DEFAULTS ",
            )
        )
        if buffer and square == 0 and round_ == 0 and continuation and (not indented or block_keyword):
            emit()
        unquoted = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        if "$(" in unquoted or "`" in unquoted or re.search(r"(^|\s)(?:;|&&|\|\|)(\s|$)", unquoted):
            raise RegistryError("REG-SEC-001", "shell syntax is forbidden in registry DSL", number)
        if not buffer:
            start = number
        buffer.append(line)
        quoted = escaped = False
        for ch in line:
            if escaped:
                escaped = False
            elif ch == "\\" and quoted:
                escaped = True
            elif ch == '"':
                quoted = not quoted
            elif not quoted:
                square += (ch == "[") - (ch == "]")
                round_ += (ch == "(") - (ch == ")")
        if square < 0 or round_ < 0:
            raise RegistryError("REG-SYNTAX-001", "unbalanced delimiter", number)
        if square == 0 and round_ == 0:
            if line.endswith(" WHEN") or (continuation and indented):
                continuation = True
            else:
                emit()
    if buffer and square == 0 and round_ == 0:
        emit()
    if buffer or square or round_:
        raise RegistryError("REG-SYNTAX-001", "unterminated multiline statement", start)
    return result


def tokenize(text: str, line: int) -> list[Token]:
    result: list[Token] = []
    pos = 0
    while pos < len(text):
        match = TOKEN_RE.match(text, pos)
        if not match:
            raise RegistryError("REG-SYNTAX-001", f"unexpected token near {text[pos:pos + 16]!r}", line)
        kind = match.lastgroup or ""
        value = match.group(kind)
        if kind == "SYMBOL" and value in {"AND", "OR", "NOT", "IN", "STARTS_WITH", "ENDS_WITH", "GLOB", "SUBSET"}:
            kind = "OP"
        result.append(Token(kind, value, line))
        pos = match.end()
    result.append(Token("EOF", "", line))
    return result


class ExpressionParser:
    PRECEDENCE = {
        "OR": 10,
        "AND": 20,
        "IN": 30,
        "STARTS_WITH": 30,
        "ENDS_WITH": 30,
        "GLOB": 30,
        "SUBSET": 30,
        "=": 40,
        "!=": 40,
        "<": 50,
        "<=": 50,
        ">": 50,
        ">=": 50,
        "+": 60,
        "-": 60,
        "*": 70,
        "/": 70,
        "%": 70,
    }

    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.index = 0

    @property
    def current(self) -> Token:
        return self.tokens[self.index]

    def take(self, kind: str | None = None, value: str | None = None) -> Token:
        cur = self.current
        if kind is not None and cur.kind != kind:
            raise RegistryError("REG-SYNTAX-001", f"expected {kind}, found {cur.value!r}", cur.line)
        if value is not None and cur.value != value:
            raise RegistryError("REG-SYNTAX-001", f"expected {value!r}, found {cur.value!r}", cur.line)
        self.index += 1
        return cur

    def expression(self, minimum: int = 0) -> dict[str, Any]:
        cur = self.current
        if cur.kind == "OP" and cur.value in {"NOT", "-"}:
            self.take()
            left: dict[str, Any] = {"node": "unary", "operator": cur.value, "operand": self.expression(80)}
        else:
            left = self.primary()
        while self.current.kind == "OP" and self.current.value in self.PRECEDENCE:
            op = self.current.value
            prec = self.PRECEDENCE[op]
            if prec < minimum:
                break
            self.take()
            right = self.expression(prec + 1)
            left = {"node": "binary", "operator": op, "left": left, "right": right}
        return left

    def primary(self) -> dict[str, Any]:
        cur = self.current
        if cur.kind == "STRING":
            self.take()
            return {"node": "literal", "value": json.loads(cur.value)}
        if cur.kind == "NUMBER":
            self.take()
            val: int | float = float(cur.value) if "." in cur.value else int(cur.value)
            return {"node": "literal", "value": val}
        if cur.kind == "SYMBOL":
            self.take()
            if cur.value in {"TRUE", "FALSE", "true", "false"}:
                return {"node": "literal", "value": cur.value in {"TRUE", "true"}}
            if cur.value in {"NULL", "null"}:
                return {"node": "null"}
            if self.current.kind == "LPAREN":
                if cur.value not in BUILTIN_FUNCTIONS:
                    raise RegistryError("REG-SYNTAX-001", f"unknown function call {cur.value!r}", cur.line)
                return self.call(cur.value, cur.line)
            return {"node": "symbol", "name": cur.value}
        if cur.kind == "PLACEHOLDER":
            self.take()
            return {"node": "symbol", "name": cur.value}
        if cur.kind == "LBRACK":
            return self.collection("RBRACK", "list")
        if cur.kind == "LPAREN":
            return self.collection("RPAREN", "group")
        raise RegistryError("REG-SYNTAX-001", f"expected expression, found {cur.value!r}", cur.line)

    def call(self, fn_name: str, line: int) -> dict[str, Any]:
        self.take("LPAREN")
        args: list[dict[str, Any]] = []
        while self.current.kind != "RPAREN":
            if self.current.kind == "EOF":
                raise RegistryError("REG-SYNTAX-001", f"unterminated call to {fn_name}", self.current.line)
            args.append(self.expression())
            if self.current.kind == "COMMA":
                self.take()
                if self.current.kind == "RPAREN":
                    raise RegistryError("REG-SYNTAX-001", f"trailing comma in {fn_name}", self.current.line)
            elif self.current.kind != "RPAREN":
                raise RegistryError("REG-SYNTAX-001", f"call arguments to {fn_name} require commas", self.current.line)
        self.take("RPAREN")
        if not 1 <= len(args) <= 8:
            raise RegistryError("REG-SYNTAX-001", f"{fn_name} requires 1..8 arguments", line)
        return {"node": "call", "function": fn_name, "args": args}

    def collection(self, closing: str, kind: str) -> dict[str, Any]:
        self.take()
        items: list[dict[str, Any]] = []
        while self.current.kind != closing:
            if self.current.kind == "EOF":
                raise RegistryError("REG-SYNTAX-001", "unterminated collection", self.current.line)
            items.append(self.expression())
            if self.current.kind == "COMMA":
                self.take()
            elif self.current.kind != closing:
                if kind != "group":
                    raise RegistryError("REG-SYNTAX-001", "list items require commas", self.current.line)
        self.take(closing)
        if kind == "group" and len(items) == 1:
            return items[0]
        node = "list" if kind == "list" else "sequence"
        if node == "sequence" and len(items) < 2:
            raise RegistryError("REG-SYNTAX-001", "empty grouping is forbidden", self.current.line)
        return {"node": node, "items": items}

    def complete(self) -> dict[str, Any]:
        value = self.expression()
        self.take("EOF")
        return value

    def sequence(self) -> dict[str, Any] | None:
        items: list[dict[str, Any]] = []
        while self.current.kind != "EOF":
            if self.current.kind == "COMMA":
                self.take()
                continue
            if self.current.kind == "OP" and self.current.value not in {"NOT", "-"}:
                items.append({"node": "symbol", "name": self.take().value})
                continue
            items.append(self.expression())
        if not items:
            return None
        return items[0] if len(items) == 1 else {"node": "sequence", "items": items}


def parse_expression(text: str, line: int) -> dict[str, Any]:
    return ExpressionParser(tokenize(text, line)).complete()


def parse_condition(text: str, line: int) -> dict[str, Any]:
    value = ExpressionParser(tokenize(text, line)).sequence()
    if value is None:
        raise RegistryError("REG-SYNTAX-001", "condition must not be empty", line)
    return value


def extract_named_args(action: dict[str, Any]) -> dict[str, Any]:
    payload = action.get("payload")
    if payload is None:
        return {}
    items = payload["items"] if payload.get("node") == "sequence" else [payload]
    named: dict[str, Any] = {}
    for item in items:
        if (
            isinstance(item, dict)
            and item.get("node") == "binary"
            and item.get("operator") == "="
            and isinstance(item.get("left"), dict)
            and item["left"].get("node") == "symbol"
        ):
            key = item["left"]["name"]
            if re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
                if key in named:
                    raise RegistryError("REG-SPEC-002", f"duplicate named argument {key} in {action['opcode']}")
                named[key] = item["right"]
                continue
        return {}
    return named


def parse_action(text: str, line: int) -> dict[str, Any]:
    tokens = tokenize(text, line)
    if tokens[0].kind != "SYMBOL" or not re.fullmatch(r"[A-Z][A-Z0-9_]*", tokens[0].value):
        raise RegistryError("REG-SYNTAX-001", "action requires an uppercase opcode", line)
    opcode = tokens[0].value
    body = tokens[1:-1]
    depth = 0
    guard_at: int | None = None
    for idx, tok in enumerate(body):
        if tok.kind in {"LPAREN", "LBRACK"}:
            depth += 1
        elif tok.kind in {"RPAREN", "RBRACK"}:
            depth -= 1
        elif depth == 0 and tok.kind == "SYMBOL" and tok.value == "WHEN":
            guard_at = idx
            break
    payload_tokens = body if guard_at is None else body[:guard_at]
    guard_tokens = [] if guard_at is None else body[guard_at + 1:]
    payload = ExpressionParser(payload_tokens + [Token("EOF", "", line)]).sequence()
    guard = None
    if guard_at is not None:
        if not guard_tokens:
            raise RegistryError("REG-SYNTAX-001", "action WHEN requires a condition", line)
        guard = ExpressionParser(guard_tokens + [Token("EOF", "", line)]).sequence()
    action = {"kind": "action", "opcode": opcode, "payload": payload, "guard": guard}
    extract_named_args(action)
    return action


def _quoted(value: str, line: int) -> str:
    parsed = json.loads(value)
    if not isinstance(parsed, str):
        raise RegistryError("REG-SYNTAX-001", "expected string", line)
    return parsed


def _validate_typed_field(block_id: str, fname: str, ftype: str | None, expr: dict[str, Any], val: Any) -> None:
    if ftype is None or expr.get("node") == "null":
        return
    if expr.get("node") == "symbol" and val == expr.get("name"):
        return
    if ftype == "BOOLEAN" and not isinstance(val, bool):
        raise RegistryError("REG-SPEC-002", f"{block_id}.{fname} requires BOOLEAN")
    if ftype == "INTEGER" and (isinstance(val, bool) or not isinstance(val, int)):
        raise RegistryError("REG-SPEC-002", f"{block_id}.{fname} requires INTEGER")
    if ftype == "NUMBER" and (isinstance(val, bool) or not isinstance(val, (int, float))):
        raise RegistryError("REG-SPEC-002", f"{block_id}.{fname} requires NUMBER")
    if ftype in {"STRING", "URL", "PATH"} and not isinstance(val, str):
        raise RegistryError("REG-SPEC-002", f"{block_id}.{fname} requires {ftype}")
    if ftype == "LIST" and not isinstance(val, list):
        raise RegistryError("REG-SPEC-002", f"{block_id}.{fname} requires LIST")


def _eval_static_expr(node: dict[str, Any], bindings: dict[str, Any]) -> Any:
    kind = node.get("node")
    if kind == "null":
        return None
    if kind == "literal":
        return node["value"]
    if kind == "symbol":
        return bindings.get(node["name"], node["name"])
    if kind == "list":
        return [_eval_static_expr(item, bindings) for item in node["items"]]
    raise RegistryError("REG-SPEC-002", f"unsupported static field expression {kind!r}")


class RegistryPolicyParser:
    def __init__(self, source: str):
        self.source = source
        self.items = statements(source)
        self.index = 0
        self.templates: dict[str, dict[str, Any]] = {}

    @property
    def current(self) -> Statement | None:
        return self.items[self.index] if self.index < len(self.items) else None

    def take(self) -> Statement:
        item = self.current
        if item is None:
            raise RegistryError("REG-SYNTAX-001", "unexpected end of document")
        self.index += 1
        return item

    def required_match(self, pattern: str, label: str) -> re.Match[str]:
        item = self.take()
        match = re.fullmatch(pattern, item.text)
        if not match:
            raise RegistryError("REG-SYNTAX-001", f"expected {label}", item.line)
        return match

    def parse_block(self) -> dict[str, Any]:
        header = self.take()
        match = re.fullmatch(r"(SOURCE|PROJECTION|PROFILE|DEFAULTS) (" + STABLE_ID + r")", header.text)
        if not match:
            raise RegistryError("REG-SYNTAX-001", "invalid block header", header.line)
        kind, block_id = match.group(1), match.group(2)
        fields: list[dict[str, Any]] = []
        seen: set[str] = set()
        field_re = re.compile(r"(" + SYMBOL + r")(?:\s+:\s+(\w+))?\s*=\s*(.+)")
        while self.current is not None and self.current.text != "END":
            item = self.take()
            fmatch = field_re.fullmatch(item.text)
            if not fmatch:
                raise RegistryError("REG-SYNTAX-001", f"invalid field in {kind} {block_id}", item.line)
            fname, ftype, raw_expr = fmatch.group(1), fmatch.group(2), fmatch.group(3)
            if ftype is not None and ftype not in FIELD_TYPES:
                raise RegistryError("REG-SPEC-002", f"unknown field type {ftype}", item.line)
            if fname in seen:
                raise RegistryError("REG-SPEC-002", f"duplicate field {fname} in {kind} {block_id}", item.line)
            seen.add(fname)
            fields.append({"name": fname, "value_type": ftype, "value": parse_expression(raw_expr, item.line)})
        if self.current is None or self.current.text != "END":
            raise RegistryError("REG-SYNTAX-001", f"{kind} {block_id} missing END", header.line)
        self.take()
        if not fields:
            raise RegistryError("REG-SPEC-002", f"empty {kind} block {block_id}", header.line)
        return {"kind": kind, "id": block_id, "fields": fields}

    def _collect_directives(self, target: dict[str, Any]) -> None:
        while self.current is not None:
            item = self.current
            if item.text.startswith("DO "):
                self.take()
                action = parse_action(item.text[3:], item.line)
                if action["opcode"] == "APPLY_TEMPLATE":
                    payload = action.get("payload")
                    if action.get("guard") is not None or not isinstance(payload, dict) or payload.get("node") != "symbol":
                        raise RegistryError("REG-SYNTAX-001", "APPLY_TEMPLATE requires template ID", item.line)
                    tpl = self.templates.get(payload["name"])
                    if tpl is None:
                        raise RegistryError("REG-SPEC-002", f"unknown template {payload['name']}", item.line)
                    target["actions"].extend(dict(a) for a in tpl["actions"])
                    target["forbidden"].extend(dict(f) for f in tpl["forbidden"])
                    target["assertions"].extend(dict(a) for a in tpl["assertions"])
                else:
                    target["actions"].append(action)
            elif item.text.startswith("FORBID "):
                self.take()
                target["forbidden"].append(parse_action(item.text[7:], item.line))
            elif item.text.startswith("ASSERT "):
                expr_text = item.text[7:].strip()
                if any(fn + "(" in expr_text for fn in ("COUNT", "UNIQUE", "ALL_HAVE")):
                    break
                self.take()
                target["assertions"].append(parse_expression(expr_text, item.line))
            elif item.text.startswith("NEXT "):
                self.take()
                target["next"].append({"target": item.text[5:].strip(), "condition": None})
                break
            else:
                break

    def parse_template(self) -> None:
        header = self.take()
        match = re.fullmatch(r"TEMPLATE (" + STABLE_ID + r")", header.text)
        if not match:
            raise RegistryError("REG-SYNTAX-001", "invalid TEMPLATE header", header.line)
        tid = match.group(1)
        if tid in self.templates:
            raise RegistryError("REG-SPEC-002", f"duplicate template {tid}", header.line)
        bundle: dict[str, Any] = {"actions": [], "forbidden": [], "assertions": [], "next": []}
        self._collect_directives(bundle)
        if self.current is None or self.current.text != "END":
            raise RegistryError("REG-SYNTAX-001", f"TEMPLATE {tid} missing END", header.line)
        self.take()
        if not (bundle["actions"] or bundle["forbidden"] or bundle["assertions"]):
            raise RegistryError("REG-SPEC-002", f"empty template {tid}", header.line)
        self.templates[tid] = bundle

    def parse_rule(self, scope_guard: dict[str, Any] | None = None) -> dict[str, Any]:
        header = self.take()
        match = re.fullmatch(r"RULE (" + STABLE_ID + r")(?: TYPE (REQUIRED|FORBIDDEN))?", header.text)
        if not match:
            raise RegistryError("REG-SYNTAX-001", "invalid RULE header", header.line)
        if not self.current or not self.current.text.startswith("WHEN "):
            raise RegistryError("REG-SYNTAX-001", "RULE requires WHEN", header.line)
        cond_item = self.take()
        cond = parse_condition(cond_item.text[5:], cond_item.line)
        if scope_guard is not None:
            cond = {"node": "binary", "operator": "AND", "left": scope_guard, "right": cond}
        rule: dict[str, Any] = {
            "id": match.group(1),
            "type": match.group(2) or "REQUIRED",
            "condition": cond,
            "actions": [],
            "forbidden": [],
            "assertions": [],
            "next": [],
        }
        self._collect_directives(rule)
        return rule

    def parse_scope(self, rules_out: list[dict[str, Any]], outer_guard: dict[str, Any] | None = None) -> None:
        header = self.take()
        match = re.fullmatch(r"SCOPE WHEN (.+)", header.text)
        if not match:
            raise RegistryError("REG-SYNTAX-001", "invalid SCOPE WHEN", header.line)
        guard = parse_condition(match.group(1), header.line)
        if outer_guard is not None:
            guard = {"node": "binary", "operator": "AND", "left": outer_guard, "right": guard}
        count = 0
        while self.current is not None and self.current.text != "END":
            text = self.current.text
            if text.startswith("RULE "):
                rules_out.append(self.parse_rule(scope_guard=guard))
                count += 1
            elif text.startswith("SCOPE "):
                self.parse_scope(rules_out, outer_guard=guard)
                count += 1
            else:
                raise RegistryError("REG-SYNTAX-001", "SCOPE block accepts RULE or nested SCOPE", self.current.line)
        if self.current is None or self.current.text != "END":
            raise RegistryError("REG-SYNTAX-001", "SCOPE missing END", header.line)
        self.take()
        if count == 0:
            raise RegistryError("REG-SPEC-002", "empty SCOPE block", header.line)

    def compile_spec(self) -> dict[str, Any]:
        name = self.required_match(r"DOCUMENT (" + SYMBOL + r")", "DOCUMENT").group(1)
        version = int(self.required_match(r"VERSION ([1-9][0-9]*)", "VERSION").group(1))
        language: str | None = None
        if self.current and self.current.text.startswith("LANGUAGE "):
            language = self.required_match(r"LANGUAGE (" + SYMBOL + r")", "LANGUAGE").group(1)
        mode = self.required_match(r"MODE (STRICT|PROCEDURAL)", "MODE").group(1)
        purpose = policy = None
        if self.current and self.current.text.startswith("PURPOSE "):
            item = self.take()
            match = re.fullmatch(r"PURPOSE (\".*\")", item.text)
            if not match:
                raise RegistryError("REG-SYNTAX-001", "invalid PURPOSE", item.line)
            purpose = _quoted(match.group(1), item.line)
        if self.current and self.current.text.startswith("POLICY "):
            item = self.take()
            match = re.fullmatch(r"POLICY (\".*\")", item.text)
            if not match:
                raise RegistryError("REG-SYNTAX-001", "invalid POLICY", item.line)
            policy = _quoted(match.group(1), item.line)

        bindings_list: list[dict[str, Any]] = []
        bindings_map: dict[str, Any] = {}
        blocks: list[dict[str, Any]] = []
        rules: list[dict[str, Any]] = []
        assertions: list[dict[str, Any]] = []

        while self.current is not None:
            text = self.current.text
            if text.startswith(("SOURCE ", "PROJECTION ", "PROFILE ", "DEFAULTS ")):
                blocks.append(self.parse_block())
            elif text.startswith("TEMPLATE "):
                self.parse_template()
            elif text.startswith("SCOPE "):
                self.parse_scope(rules)
            elif text.startswith("RULE "):
                rules.append(self.parse_rule())
            elif text.startswith("ASSERT "):
                item = self.take()
                assertions.append(parse_expression(item.text[7:], item.line))
            else:
                item = self.take()
                match = re.fullmatch(r"(" + SYMBOL + r")\s+=\s+(.+)", item.text)
                if not match:
                    raise RegistryError("REG-SYNTAX-001", "unknown top-level statement", item.line)
                bname, bexpr = match.group(1), parse_expression(match.group(2), item.line)
                if bname in bindings_map:
                    raise RegistryError("REG-SPEC-002", f"duplicate binding {bname}", item.line)
                val = _eval_static_expr(bexpr, bindings_map)
                bindings_map[bname] = val
                bindings_list.append({"name": bname, "value": val})

        seen_blocks: set[tuple[str, str]] = set()
        sources: list[dict[str, Any]] = []
        projections: list[dict[str, Any]] = []
        profiles: list[dict[str, Any]] = []
        defaults: list[dict[str, Any]] = []

        for block in blocks:
            key = (block["kind"], block["id"])
            if key in seen_blocks:
                raise RegistryError("REG-SPEC-002", f"duplicate {block['kind']} block {block['id']}")
            seen_blocks.add(key)

            resolved_fields: list[dict[str, Any]] = []
            field_dict: dict[str, Any] = {}
            for fld in block["fields"]:
                val = _eval_static_expr(fld["value"], bindings_map)
                _validate_typed_field(block["id"], fld["name"], fld["value_type"], fld["value"], val)
                resolved_fields.append({"name": fld["name"], "value_type": fld["value_type"], "value": val})
                field_dict[fld["name"]] = val

            if block["kind"] == "SOURCE":
                kind_val = field_dict.get("KIND")
                adapter_val = field_dict.get("ADAPTER")
                if kind_val not in VALID_SOURCE_KINDS:
                    raise RegistryError("REG-SPEC-002", f"SOURCE {block['id']} has invalid KIND {kind_val!r}")
                if not isinstance(adapter_val, str) or not adapter_val:
                    raise RegistryError("REG-SPEC-002", f"SOURCE {block['id']} requires ADAPTER")
                sources.append(
                    {
                        "id": block["id"],
                        "kind": kind_val,
                        "adapter": adapter_val,
                        "fields": resolved_fields,
                    }
                )
            elif block["kind"] == "PROJECTION":
                schema_val = field_dict.get("SCHEMA")
                output_val = field_dict.get("OUTPUT")
                format_val = field_dict.get("FORMAT", "repo-json@1")
                if not isinstance(schema_val, str) or not schema_val:
                    raise RegistryError("REG-SPEC-002", f"PROJECTION {block['id']} requires SCHEMA")
                if not isinstance(output_val, str) or not output_val:
                    raise RegistryError("REG-SPEC-002", f"PROJECTION {block['id']} requires OUTPUT")
                if format_val not in VALID_FORMATS:
                    raise RegistryError("REG-SPEC-002", f"PROJECTION {block['id']} has unsupported FORMAT {format_val!r}")
                projections.append(
                    {
                        "id": block["id"],
                        "schema": schema_val,
                        "format": format_val,
                        "output": output_val,
                        "fields": resolved_fields,
                    }
                )
            elif block["kind"] == "PROFILE":
                profiles.append({"id": block["id"], "fields": resolved_fields})
            elif block["kind"] == "DEFAULTS":
                defaults.append({"id": block["id"], "fields": resolved_fields})

        if not sources:
            raise RegistryError("REG-SPEC-001", "registry policy requires at least one SOURCE block")
        if not projections:
            raise RegistryError("REG-SPEC-001", "registry policy requires at least one PROJECTION block")

        profile_ids = {p["id"] for p in profiles}
        for rule in rules:
            for action in rule["actions"]:
                if action["opcode"] == "APPLY_PROFILE":
                    named = extract_named_args(action)
                    target_node = named.get("PROFILE") if named else action.get("payload")
                    if (
                        not isinstance(target_node, dict)
                        or target_node.get("node") != "symbol"
                        or not target_node.get("name")
                    ):
                        raise RegistryError(
                            "REG-SYNTAX-001",
                            f"APPLY_PROFILE in {rule['id']} requires a PROFILE identifier",
                        )
                    if target_node["name"] not in profile_ids:
                        raise RegistryError(
                            "REG-SPEC-002",
                            f"APPLY_PROFILE in {rule['id']} references unknown profile {target_node['name']!r}",
                        )

        rule_ids = [r["id"] for r in rules]
        if len(rule_ids) != len(set(rule_ids)):
            raise RegistryError("REG-SPEC-002", "duplicate rule identifier")

        spec_sha = "sha256:" + hashlib.sha256(self.source.encode("utf-8")).hexdigest()
        spec_ir: dict[str, Any] = {
            "schema": "wellmanifest.registry/spec/v1",
            "spec_sha256": spec_sha,
            "document": {
                "name": name,
                "version": version,
                "language": language,
                "mode": mode,
                "purpose": purpose,
                "policy": policy,
            },
            "bindings": bindings_list,
            "sources": sources,
            "projections": projections,
            "rules": rules,
            "assertions": assertions,
        }
        if profiles:
            spec_ir["profiles"] = profiles
        if defaults:
            spec_ir["defaults"] = defaults
        return spec_ir


def compile_registry_spec(source: str) -> dict[str, Any]:
    return RegistryPolicyParser(source).compile_spec()
