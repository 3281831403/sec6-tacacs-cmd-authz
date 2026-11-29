"""TACACS+ command authorization.

An administrator writes an ordered rule list; the device tokenizes the command
line a client asked for, picks the first rule that matches both the command word
and every argument, and reports whether the command may run and which arguments
may be forwarded to the privileged helper.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

ACTIONS = ("permit", "deny")
ARG_PERMISSIONS = ("permit", "deny")
ANY = "*"


def tokenize_command(line):
    """Split a command line into argv tokens honouring quotes and escapes.

    Tokens are separated by ASCII spaces and tabs. Single or double quotes
    group their contents into one token without contributing the quote
    characters themselves; an empty quoted string yields an empty token. A
    backslash escapes the character that follows it (uniformly for spaces,
    quotes and backslashes). An unclosed quote or a trailing backslash raises
    ``ValueError``. A line made only of whitespace yields no tokens.
    """
    if not isinstance(line, str):
        raise ValueError("command line must be a string")
    tokens = []
    current = []
    quote = None
    started = False
    length = len(line)
    i = 0
    while i < length:
        ch = line[i]
        if ch == "\\":
            if i + 1 >= length:
                raise ValueError("command line ends with a dangling escape")
            current.append(line[i + 1])
            started = True
            i += 2
            continue
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                current.append(ch)
            started = True
            i += 1
            continue
        if ch in (" ", "\t"):
            if started:
                tokens.append("".join(current))
                current = []
                started = False
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            started = True
            i += 1
            continue
        current.append(ch)
        started = True
        i += 1
    if quote is not None:
        raise ValueError("command line has an unclosed quote")
    if started:
        tokens.append("".join(current))
    return tokens


def _matches_args(extra, patterns):
    if not patterns:
        return True
    if len(extra) != len(patterns):
        return False
    for token, pattern in zip(extra, patterns):
        if pattern == ANY:
            continue
        if token != pattern:
            return False
    return True


def _matches_command(name, argv):
    return name == ANY or name == argv[0]


def authorize(command, rules):
    """Return the decision for one command line under an ordered rule list.

    Every rule is validated before the command line is handled: ``command``
    must be a star or a concrete word, ``args`` a list of patterns, and both
    ``action`` and the optional ``arg_perm`` may only be ``permit`` or
    ``deny``. The first rule in table order that matches the command word and
    all argument patterns decides the outcome; no match means denial. Denied
    commands, and permitted commands whose ``arg_perm`` is ``deny``, forward
    no arguments.
    """
    if not isinstance(command, str):
        raise ValueError("command must be a string")
    if isinstance(rules, (str, bytes)) or not isinstance(rules, Sequence):
        raise ValueError("rules must be a sequence")
    normalized = []
    for rule in rules:
        if not isinstance(rule, Mapping):
            raise ValueError("rule must be a mapping")
        name = rule.get("command")
        if not isinstance(name, str) or not name:
            raise ValueError("rule command is missing")
        action = rule.get("action")
        if action not in ACTIONS:
            raise ValueError("unsupported action")
        patterns = rule.get("args")
        if patterns is None:
            patterns = []
        elif isinstance(patterns, (str, bytes)) or not isinstance(
            patterns, Sequence
        ):
            raise ValueError("rule arguments must be a sequence")
        patterns = list(patterns)
        for pattern in patterns:
            if not isinstance(pattern, str):
                raise ValueError("argument pattern must be a string")
        arg_perm = rule.get("arg_perm", "permit")
        if arg_perm not in ARG_PERMISSIONS:
            raise ValueError("unsupported argument permission")
        normalized.append(
            {
                "command": name,
                "action": action,
                "args": patterns,
                "arg_perm": arg_perm,
            }
        )
    argv = tokenize_command(command)
    if not argv:
        raise ValueError("command line is empty")
    for rule in normalized:
        if not _matches_command(rule["command"], argv):
            continue
        if not _matches_args(argv[1:], rule["args"]):
            continue
        allowed = rule["action"] == "permit"
        forward = allowed and rule["arg_perm"] == "permit"
        return {
            "allowed": allowed,
            "reason": rule["action"],
            "args": list(argv[1:]) if forward else [],
        }
    return {"allowed": False, "reason": "no-match", "args": []}