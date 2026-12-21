"""Shell-quoting helpers shared by CLI alias emission and export generation.

Kept strictly stdlib-only so alias-mode startup in ``main.py`` does not pull in
``pydantic`` or ``yaml``.
"""


def sh_single_quote(s: str) -> str:
    """POSIX single-quote ``s`` unconditionally.

    Inside single quotes the shell performs no expansion, so this is the only
    quoting mode that safely carries arbitrary secret values (passwords with
    ``"``, ``$``, `` ` ``, ``\\``, newlines, ...) into the user's shell without
    corruption or command injection. A literal single quote is escaped by
    closing the quote, emitting an escaped ``\\'``, and reopening.
    """
    return "'" + s.replace("'", "'\\''") + "'"


def fish_single_quote(s: str) -> str:
    """Fish shell single-quote ``s`` unconditionally.

    Inside Fish single quotes only ``\\`` and ``'`` are interpreted as escapes;
    everything else (``$``, ``"``, `` ` ``, ``;``, newlines, ...) is literal.
    """
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"
