"""Decide whether a tool call is allowed, denied or needs approval.

Anything the policy cannot judge with certainty is denied.
"""

import math
import operator
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import yaml


class Action(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


RISKS = ("low", "medium", "high")


class PolicyError(ValueError):
    """The policy file is invalid."""


OPERATORS = {
    "<=": operator.le, ">=": operator.ge, "==": operator.eq,
    "<": operator.lt, ">": operator.gt,
}
# Conditions are parsed, never passed to eval().
CONDITION = re.compile(r"\s*(\w+)\s*(<=|>=|==|<|>)\s*(-?\d+(?:\.\d+)?)\s*")


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    limit: float

    def check(self, arguments: dict) -> bool | None:
        """Return True or False, or None if the argument cannot be compared."""
        value = arguments.get(self.field)
        # bool is a subclass of int in Python, so rule it out explicitly.
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return OPERATORS[self.op](value, self.limit)


@dataclass(frozen=True)
class Rule:
    tool: str
    action: Action
    when: Condition | None = None
    expires_minutes: int | None = None
    description: str = ""
    risk: str = "high"  # shown to the approver; high unless the operator says otherwise
    high_when: Condition | None = None


@dataclass(frozen=True)
class Decision:
    action: Action
    reason: str
    rule: int | None = None  # 1-based position in the file
    expires_minutes: int | None = None


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]

    def risk(self, tool: str, arguments: dict) -> str:
        """How risky a call is, from the rules alone. Any doubt means high."""
        decision = self.decide(tool, arguments)
        if decision.action is not Action.REQUIRE_APPROVAL:
            return "high"
        rule = self.rules[decision.rule - 1]
        if rule.high_when and rule.high_when.check(arguments) is not False:
            return "high"
        return rule.risk

    def describe(self, tool: str) -> str:
        """The operator's own words about a tool, never the server's."""
        return next((r.description for r in self.rules if r.tool == tool and r.description), "")

    def decide(self, tool: str, arguments: dict) -> Decision:
        """The first matching rule wins. No match means deny."""
        for number, rule in enumerate(self.rules, start=1):
            if rule.tool != tool:
                continue
            if rule.when is not None:
                matched = rule.when.check(arguments)
                if matched is None:
                    # Skipping could step past a deny rule, so stop here.
                    return Decision(
                        Action.DENY, f"'{rule.when.field}' is missing or not a number", number
                    )
                if not matched:
                    continue
            return Decision(rule.action, f"rule {number}", number, rule.expires_minutes)
        return Decision(Action.DENY, "no rule allows this call")


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects repeated keys instead of keeping the last one."""

    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
        if len(keys) != len(set(map(str, keys))):
            raise PolicyError(f"Repeated key on line {node.start_mark.line + 1}")
        return super().construct_mapping(node, deep=deep)


def parse_rule(number: int, raw: object) -> Rule:
    def fail(message: str):
        raise PolicyError(f"Rule {number}: {message}")

    if not isinstance(raw, dict):
        fail("must be a mapping")
    # A typo such as "wen" would silently drop a condition, so reject it.
    unknown = set(raw) - {"tool", "action", "when", "expires_minutes", "description",
                          "risk", "high_when"}
    if unknown:
        fail(f"unknown keys {sorted(map(str, unknown))}")
    tool = raw.get("tool")
    if not isinstance(tool, str) or not tool:
        fail("'tool' must be a non-empty string")
    try:
        action = Action(raw.get("action"))
    except ValueError:
        fail(f"'action' must be one of {[a.value for a in Action]}")

    def condition(key: str) -> Condition | None:
        if key not in raw:
            return None
        match = CONDITION.fullmatch(str(raw[key]))
        if not match:
            fail(f"'{key}' must look like: amount <= 5000")
        field, op, limit = match.groups()
        return Condition(field, op, float(limit) if "." in limit else int(limit))

    when = condition("when")
    high_when = condition("high_when")
    risk = raw.get("risk", "high")
    if risk not in RISKS:
        fail(f"'risk' must be one of {list(RISKS)}")
    if action is not Action.REQUIRE_APPROVAL and {"risk", "high_when"} & set(raw):
        fail("'risk' and 'high_when' only apply to require_approval")

    expires = raw.get("expires_minutes")
    if "expires_minutes" in raw:
        if action is not Action.REQUIRE_APPROVAL:
            fail("'expires_minutes' only applies to require_approval")
        if type(expires) is not int or expires <= 0:
            fail("'expires_minutes' must be a positive whole number")
    description = raw.get("description", "")
    if not isinstance(description, str):
        fail("'description' must be text")
    return Rule(tool, action, when, expires, description, risk, high_when)


def parse_policy(text: str) -> Policy:
    try:
        data = yaml.load(text, Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise PolicyError(f"Invalid YAML: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"default", "rules"}:
        raise PolicyError("Policy needs exactly two keys: default and rules")
    if data["default"] != "deny":
        raise PolicyError("'default' must be deny")
    if not isinstance(data["rules"], list):
        raise PolicyError("'rules' must be a list")
    return Policy(tuple(parse_rule(n, raw) for n, raw in enumerate(data["rules"], start=1)))


def load_policy(path: str | Path) -> Policy:
    return parse_policy(Path(path).read_text(encoding="utf-8"))
