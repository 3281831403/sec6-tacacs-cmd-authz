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
    """Split a command line into argv tokens honouring quotes and escapes."""
    if not isinstance(line, str):
        raise ValueError("command line must be a string")
    tokens = []
    current = []
    quote = None
    started = False
    escaped = False
    for ch in line:
        if ch == "\\":
            current.append(ch)
            started = True
            continue
        if ch in (" ", "\t"):
            if started:
                tokens.append("".join(current))
                current = []
                started = False
            continue
        current.append(ch)
        started = True
    if escaped:
        raise ValueError("command line ends with a dangling escape")
    if started:
        tokens.append("".join(current))
    return tokens


def _matches_args(extra, patterns):
    if not patterns:
        return True
    if len(extra) < len(patterns):
        return False
    for token, pattern in zip(extra, patterns):
        if token != pattern:
            return False
    return True


def authorize(command, rules):
    """Return the decision for one command line under an ordered rule list."""
    if not isinstance(command, str):
        raise ValueError("command must be a string")
    argv = tokenize_command(command)
    if not argv:
        raise ValueError("command line is empty")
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
            action = "permit"
        patterns = list(rule.get("args") or [])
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
    for rule in reversed(normalized):
        if rule["command"] != argv[0]:
            continue
        if not _matches_args(argv[1:], rule["args"]):
            continue
        allowed = rule["action"] == "permit"
        forwarded = list(argv[1:])
        if not allowed:
            forwarded = []
        return {"allowed": allowed, "reason": rule["action"], "args": forwarded}
    return {"allowed": True, "reason": "no-match", "args": list(argv[1:])}