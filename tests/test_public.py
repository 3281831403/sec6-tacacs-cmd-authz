"""Public smoke tests for the TACACS+ command authorization helpers."""

from __future__ import annotations

from tacacscmd import authorize, tokenize_command


def test_quoted_argument_survives_tokenizing() -> None:
    assert tokenize_command('banner motd "hello world"') == [
        "banner",
        "motd",
        "hello world",
    ]


def test_escaped_space_keeps_one_token() -> None:
    assert tokenize_command(r"set name my\ name") == ["set", "name", "my name"]


def test_star_rule_covers_every_command() -> None:
    assert authorize("reload", [{"command": "*", "action": "deny"}]) == {
        "allowed": False,
        "reason": "deny",
        "args": [],
    }


def test_the_first_matching_rule_decides() -> None:
    rules = [
        {"command": "show", "action": "permit"},
        {"command": "show", "action": "deny"},
    ]
    assert authorize("show version", rules)["allowed"] is True


def test_commands_without_a_rule_are_refused() -> None:
    assert authorize("clear counters", [{"command": "show", "action": "permit"}]) == {
        "allowed": False,
        "reason": "no-match",
        "args": [],
    }