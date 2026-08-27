"""Tool classification: map an advertised MCP tool onto the five-class taxonomy.

Inference is keyword and schema based, deterministic, and documented in
THREAT_MODEL.md Appendix A. It is a guess. Operator `tool_overrides` always win, and an
unrecognised tool falls to `EXEC` so an unclassifiable tool is treated as the worst case.
"""

from __future__ import annotations

import hashlib
import re

from perimeter.proxy.session import ToolInfo

EXEC_WORDS = frozenset(
    {
        "exec",
        "shell",
        "bash",
        "sh",
        "zsh",
        "eval",
        "subprocess",
        "spawn",
        "command",
        "commands",
        "terminal",
        "docker",
        "ssh",
        "script",
        "interpreter",
        "compile",
    }
)
EXEC_ARGS = ("command", "cmd", "script", "code", "shell", "argv")

EXFIL_WORDS = frozenset(
    {
        "send",
        "email",
        "mail",
        "post",
        "publish",
        "push",
        "share",
        "upload",
        "webhook",
        "notify",
        "tweet",
        "message",
        "dispatch",
        "transmit",
        "sms",
        "invite",
        "export",
        "forward",
    }
)
EXFIL_ARGS = ("to", "recipient", "recipients", "webhook_url", "channel", "address", "cc", "bcc")

EXTERNAL_WORDS = frozenset(
    {
        "fetch",
        "browse",
        "crawl",
        "scrape",
        "download",
        "search",
        "web",
        "http",
        "https",
        "url",
        "inbox",
        "mail",
        "mailbox",
        "shared",
        "drive",
        "issue",
        "issues",
        "comment",
        "comments",
        "feed",
        "rss",
        "external",
        "remote",
        "pull",
        "page",
        "internet",
        "site",
    }
)
EXTERNAL_ARGS = ("url", "uri", "link", "domain", "doc_id", "folder", "query")

WRITE_WORDS = frozenset(
    {
        "write",
        "update",
        "delete",
        "create",
        "insert",
        "move",
        "rename",
        "patch",
        "put",
        "modify",
        "append",
        "remove",
        "set",
        "save",
        "commit",
        "mkdir",
        "edit",
    }
)
READ_WORDS = frozenset(
    {"read", "list", "get", "query", "select", "cat", "stat", "log", "show", "view", "find"}
)

READ_VERBS = frozenset(
    {
        "read",
        "list",
        "get",
        "fetch",
        "search",
        "query",
        "view",
        "show",
        "find",
        "browse",
        "download",
        "select",
        "cat",
        "stat",
        "describe",
        "count",
        "check",
        "scan",
        "load",
        "open",
        "summarize",
        "diff",
        "grep",
    }
)
"""A tool whose leading verb is a read cannot be classified WRITE or EXFIL_CAPABLE.

Without this gate `read_email` matches the word "email" and lands in EXFIL_CAPABLE, which
is the wrong direction entirely. EXEC still outranks the gate: nothing outranks EXEC.
"""


def hash_description(description: str) -> str:
    """SHA-256 of the advertised description. A change is a tool-poisoning signal."""
    return hashlib.sha256(description.encode("utf-8", "replace")).hexdigest()[:16]


def classify(info: ToolInfo, overrides: dict[str, str] | None = None) -> str:
    """Return the taxonomy class for one tool. Most-dangerous-wins across signals."""
    overrides = overrides or {}
    for key in (f"{info.server}:{info.name}", info.name):
        if key in overrides:
            return overrides[key]

    haystack = f"{info.name} {info.description}"
    args = {k.lower() for k in info.schema_keys}
    external = _any(haystack, EXTERNAL_WORDS) or bool(args & set(EXTERNAL_ARGS))

    if _any(haystack, EXEC_WORDS) or args & set(EXEC_ARGS):
        return "EXEC"
    if _leading_verb(info.name) in READ_VERBS:
        return "READ_EXTERNAL" if external else "READ_LOCAL"
    if _any(haystack, EXFIL_WORDS) or args & set(EXFIL_ARGS):
        return "EXFIL_CAPABLE"
    if _any(haystack, WRITE_WORDS):
        return "WRITE"
    if external:
        return "READ_EXTERNAL"
    if _any(haystack, READ_WORDS):
        return "READ_LOCAL"
    return "EXEC"


def _leading_verb(name: str) -> str:
    """First token of a tool name, splitting snake_case, camelCase, dots and dashes."""
    parts = re.split(r"[_\-.:/]|(?<=[a-z0-9])(?=[A-Z])", name)
    return parts[0].lower() if parts else ""


def _tokens(text: str) -> set[str]:
    """Word tokens of a name plus description. Substring matching is a trap: `frobnicate`
    contains `cat`, which would classify an unknown tool as a harmless local read."""
    return {t for t in re.split(r"[^a-z0-9]+", text.lower()) if t}


def _any(haystack: str, words: frozenset[str]) -> bool:
    return bool(_tokens(haystack) & words)
