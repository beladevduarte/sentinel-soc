"""Regras de detecção em YAML, num subconjunto do formato Sigma.

Suportado:
- blocos de seleção com campos e modificadores `|contains`, `|startswith`,
  `|endswith`, `|re`, `|cidr`, `|gte`, `|lte` e `|all`;
- lista de valores = qualquer um deles (OU), como no Sigma;
- campos aninhados com ponto (`extra.command`);
- condição booleana com `and`, `or`, `not` e parênteses.

Exemplo em `sentinel/rules/`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SEVERITY_SCORE = {"low": 20, "medium": 45, "high": 70, "critical": 90}
MODIFIERS = {"contains", "startswith", "endswith", "re", "cidr", "gte", "lte", "all"}


class RuleError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    detection: dict[str, Any]
    condition: str
    description: str = ""
    mitre: list[str] = field(default_factory=list)
    tactic: str = ""
    enabled: bool = True
    _ast: Any = None

    @property
    def score(self) -> int:
        return SEVERITY_SCORE[self.severity]

    def matches(self, event: dict[str, Any]) -> bool:
        if self._ast is None:
            self._ast = parse_condition(self.condition, set(self.detection))
        return _eval(self._ast, lambda name: _match_selection(self.detection[name], event))


def _get(event: dict[str, Any], path: str) -> Any:
    value: Any = event
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _match_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    if actual is None:
        return expected is None
    if isinstance(actual, list):
        return any(_match_value(item, expected, modifier) for item in actual)
    if modifier in ("gte", "lte"):
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return a >= e if modifier == "gte" else a <= e
    if modifier == "cidr":
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
    if isinstance(expected, bool):
        return bool(actual) == expected
    a = str(actual).lower()
    e = str(expected).lower()
    if modifier == "contains":
        return e in a
    if modifier == "startswith":
        return a.startswith(e)
    if modifier == "endswith":
        return a.endswith(e)
    if modifier == "re":
        return re.search(str(expected), str(actual), re.IGNORECASE) is not None
    return a == e


def _match_selection(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    for key, expected in selection.items():
        name, *mods = key.split("|")
        unknown = set(mods) - MODIFIERS
        if unknown:
            raise RuleError(f"modificador desconhecido: {unknown}")
        match_all = "all" in mods
        modifier = next((m for m in mods if m != "all"), None)
        actual = _get(event, name)
        values = expected if isinstance(expected, list) else [expected]
        results = [_match_value(actual, v, modifier) for v in values]
        if not (all(results) if match_all else any(results)):
            return False
    return True


# --- condição: and / or / not / parênteses -------------------------------------

TOKEN = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z_][\w]*)")


def _tokenize(text: str) -> list[str]:
    tokens, pos = [], 0
    text = text.strip()
    while pos < len(text):
        match = TOKEN.match(text, pos)
        if not match:
            raise RuleError(f"condição inválida perto de: {text[pos:]!r}")
        tokens.append(match.group(1))
        pos = match.end()
    return tokens


def parse_condition(text: str, names: set[str]) -> Any:
    tokens = _tokenize(text)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise RuleError("condição terminou cedo")
        pos += 1
        return tokens[pos - 1]

    def expr() -> Any:
        node = term()
        while peek() == "or":
            take()
            node = ("or", node, term())
        return node

    def term() -> Any:
        node = factor()
        while peek() == "and":
            take()
            node = ("and", node, factor())
        return node

    def factor() -> Any:
        token = peek()
        if token is None:
            raise RuleError("condição terminou cedo")
        if token == "not":
            take()
            return ("not", factor())
        if token == "(":
            take()
            node = expr()
            if take() != ")":
                raise RuleError("parêntese sem fechar")
            return node
        name = take()
        if name not in names:
            raise RuleError(f"seleção '{name}' não existe na regra")
        return ("sel", name)

    ast = expr()
    if pos != len(tokens):
        raise RuleError(f"sobrou texto na condição: {tokens[pos:]}")
    return ast


def _eval(node: Any, match) -> bool:
    kind = node[0]
    if kind == "sel":
        return match(node[1])
    if kind == "not":
        return not _eval(node[1], match)
    if kind == "and":
        return _eval(node[1], match) and _eval(node[2], match)
    return _eval(node[1], match) or _eval(node[2], match)


def load_rule(data: dict[str, Any]) -> Rule:
    try:
        detection = dict(data["detection"])
        condition = detection.pop("condition")
        rule = Rule(
            id=str(data["id"]), title=data["title"], severity=data.get("severity", "medium"),
            detection=detection, condition=condition, description=data.get("description", ""),
            mitre=list(data.get("mitre", [])), tactic=data.get("tactic", ""),
            enabled=data.get("enabled", True),
        )
    except KeyError as exc:
        raise RuleError(f"campo obrigatório ausente: {exc}") from exc
    if rule.severity not in SEVERITY_SCORE:
        raise RuleError(f"{rule.id}: severidade inválida {rule.severity}")
    rule._ast = parse_condition(rule.condition, set(rule.detection))
    return rule


def load_rules(directory: Path) -> list[Rule]:
    rules: list[Rule] = []
    for path in sorted(directory.glob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if doc:
                rules.append(load_rule(doc))
    ids = [r.id for r in rules]
    duplicated = {i for i in ids if ids.count(i) > 1}
    if duplicated:
        raise RuleError(f"ids repetidos: {duplicated}")
    return [r for r in rules if r.enabled]
