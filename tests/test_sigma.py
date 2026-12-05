"""Check the Sigma rules in detection/sigma/ against sample proxy events.

pySigma parses each rule into its condition tree; a small evaluator below
walks that tree over hand-written events (campaign traffic that must match,
Telegram and look-alike traffic that must or must not). The events are made
up for the test, not taken from real logs.

    pip install pySigma
    python tests/test_sigma.py
"""
import re
import sys
from pathlib import Path

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaRegularExpression, SigmaString

SIGMA_DIR = Path(__file__).resolve().parent.parent / "detection" / "sigma"

HEX64 = "a" * 64

CASES = {
    "proxy_telegram_vote_phishing.yml": [
        ({"cs-host": "vote-yours.click"}, True),
        ({"cs-host": "pluto.vote-yours.click"}, True),
        ({"cs-host": "vote-new.click"}, True),
        ({"cs-host": "netgo.us"}, True),
        ({"cs-host": "www.netgo.us"}, True),
        ({"cs-host": "notnetgo.us"}, False),
        ({"cs-host": "example.com", "dst_ip": "45.86.153.140"}, True),
        ({"cs-host": "example.com", "dst_ip": "193.148.56.112"}, True),
        ({"cs-host": "web.telegram.org", "dst_ip": "149.154.167.99"}, False),
        ({"cs-host": "vote.example.click"}, False),
    ],
    "proxy_telegram_vote_phishing_kit_paths.yml": [
        ({"cs-host": "vote-new.click", "c-uri": "/aB3dE/settings/xY12zQ"}, True),
        ({"cs-host": "vote-new.click", "c-uri": f"https://vote-new.click/{HEX64}/abc1234/app.js"}, True),
        ({"cs-host": "pluto.vote-new.click", "c-uri": "/apiws"}, True),
        ({"cs-host": "pluto.vote-new.click", "c-uri": "wss://pluto.vote-new.click/apiw1?x=1"}, True),
        ({"cs-host": "other.click", "c-uri": "/pedagogsaratov?ref=1"}, True),
        ({"cs-host": "venus.web.telegram.org", "c-uri": "/apiws"}, False),
        ({"cs-host": "t.me", "c-uri": "/apiws"}, False),
        ({"cs-host": "web-telegram.org", "c-uri": "/apiws"}, True),
        ({"cs-host": "chat.me", "c-uri": "/apiws"}, True),
        ({"cs-host": "example.com", "c-uri": "/apiwsx"}, False),
        ({"cs-host": "example.com", "c-uri": "/user/settings/profile"}, False),
    ],
}


def regex_of(value) -> re.Pattern:
    if isinstance(value, SigmaRegularExpression):
        return re.compile(value.regexp.original)
    if isinstance(value, SigmaString):
        # Sigma strings: wildcards allowed, case-insensitive, whole value
        return re.compile(value.to_regex().regexp.original, re.IGNORECASE)
    return re.compile(re.escape(str(value)))


def evaluate(node, event: dict) -> bool:
    if isinstance(node, ConditionAND):
        return all(evaluate(a, event) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(evaluate(a, event) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        field_value = event.get(node.field)
        if field_value is None:
            return False
        pattern = regex_of(node.value)
        if isinstance(node.value, SigmaRegularExpression):
            return pattern.search(field_value) is not None
        return pattern.fullmatch(field_value) is not None
    raise TypeError(f"unsupported condition node: {type(node).__name__}")


def main() -> int:
    failures = 0
    for name, cases in CASES.items():
        rule = SigmaRule.from_yaml((SIGMA_DIR / name).read_text(encoding="utf-8"))
        tree = rule.detection.parsed_condition[0].parse()
        print(f"{name}: {rule.title}")
        for event, expected in cases:
            got = evaluate(tree, event)
            ok = got == expected
            failures += not ok
            print(f"  {'PASS' if ok else 'FAIL'}  match={got!s:5} {event}")
    print("all passed" if not failures else f"{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
