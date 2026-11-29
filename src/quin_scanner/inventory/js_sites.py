"""Agent sites in JavaScript/TypeScript: ``new Agent({...})`` object literals (AgentInstanceScanner's evidence)."""
from __future__ import annotations

import re

from quin_scanner.inventory.evidence import NO_INSTRUCTIONS, AgentSite, InstructionsRef, clean_site

_AGENT_CALL = re.compile(r"\b(?:new\s+)?(?:Agent|AssistantAgent|UserProxyAgent|ConversableAgent)\s*\(\s*\{")
# A name, dotted name or quoted string; every item of a tools list must be one for the list to be known.
_TOOL_REF = re.compile(r"^\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*|'[^']+'|\"[^\"]+\")\s*$")
_EXPR = re.compile(r"[A-Za-z_$][\w$.]*(?:\([^)]*\))?")
_OPENERS = frozenset("{[(")
# A key starts the object body or follows a top-level comma (so ``x ? name : y`` inside a value is not a key).
_KEY_START = r"(?:^|,)\s*"
_TOOLS_SHORTHAND = re.compile(rf"{_KEY_START}tools\s*(?:,|$)")
_SPREAD = re.compile(rf"{_KEY_START}\.\.\.")
_CLOSERS = frozenset("}])")


# A ``/`` after one of these (or at the start of the text) begins a regex literal; after anything else, such as ``)``,
# ``]``, a name, a number or a string, it is division.
_REGEX_AFTER_CHARS = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_AFTER_WORDS = frozenset((
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await",
))
_EXPRESSION_END = ")"   # what a string, template or regex literal counts as when deciding the next ``/``


def _is_ident(char: str) -> bool:
    return char.isalnum() or char in "_$"


def _regex_end(text: str, start: int) -> tuple[bool, int]:
    """Scan the regex literal whose ``/`` is at ``start``: (True, offset after its flags), or (False, end of the line)
    when it does not close on its line (a regex literal cannot span lines)."""
    in_class = False
    i = start + 1
    while i < len(text):
        char = text[i]
        if char in "\r\n":
            return False, i
        if char == "\\":
            if i + 1 < len(text) and text[i + 1] in "\r\n":
                return False, i + 1
            i += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "/":
            i += 1
            while i < len(text) and "a" <= text[i] <= "z":
                i += 1
            return True, i
        i += 1
    return False, i


def _matching_brace(view: str, opening: int) -> int | None:
    """The ``}`` closing the ``{`` at ``opening``, counted in :func:`code_view` (strings, regexes and comments are blank)."""
    depth = 0
    for i in range(opening, len(view)):
        char = view[i]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def _blanked_view(text: str, *, top_level: bool) -> str:
    """``text`` with strings (template literals whole, ``${...}`` included), regex literals and comments blanked; with
    ``top_level`` also the contents of nested ``{}``/``[]``/``()``. Same length, so offsets agree; newlines are kept.
    One pass.

    With ``top_level`` the delimiters of each depth-1 bracket are kept, so a bracketed value's closing position can be
    found in the view.

    A ``/`` that is not a comment starts a regex literal when the code before it cannot end an expression (see
    ``_REGEX_AFTER_CHARS`` and ``_REGEX_AFTER_WORDS``), else it is division. A regex that does not close on its line is
    taken as division, and so is every later ``/`` on that line, which keeps one bad guess local and the pass linear.
    """
    view = list(text)
    depth = 0
    quote = ""
    escaped = False
    line_comment = block_comment = False
    prev = ""            # the last significant code character; "" at the start of the text
    word_start = ident_end = -1   # the span of the last identifier or number character run in the code
    no_regex_until = 0   # no regex literal starts before this offset (the end of a line where one failed to close)
    i = 0
    while i < len(text):
        char = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        keep = False
        if line_comment:
            line_comment = char != "\n"
        elif block_comment:
            if char == "*" and nxt == "/":
                block_comment = False
                view[i] = view[i + 1] = " "
                i += 2
                continue
        elif quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
                prev = _EXPRESSION_END
        elif char in "'\"`":
            quote = char
        elif char == "/" and nxt and nxt in "/*":   # ``nxt`` is "" at the end of the text
            line_comment, block_comment = nxt == "/", nxt == "*"
            view[i] = view[i + 1] = " "
            i += 2
            continue
        else:
            if char == "/" and i >= no_regex_until and (
                prev == "" or prev in _REGEX_AFTER_CHARS
                or (_is_ident(prev) and text[word_start:ident_end + 1] in _REGEX_AFTER_WORDS)
            ):
                closed, end = _regex_end(text, i)
                if closed:
                    view[i:end] = " " * (end - i)
                    prev = _EXPRESSION_END
                    i = end
                    continue
                no_regex_until = end
            if not char.isspace():
                if _is_ident(char):
                    if ident_end != i - 1:
                        word_start = i
                    ident_end = i
                prev = char
            if char in _OPENERS:
                keep = depth == 0 or not top_level
                depth += 1
            elif char in _CLOSERS:
                depth = max(depth - 1, 0)
                keep = depth == 0 or not top_level
            else:
                keep = depth == 0 or not top_level
        if not keep and char != "\n":
            view[i] = " "
        i += 1
    return "".join(view)


def _top_level_view(text: str) -> str:
    """``text`` with nested ``{}``/``[]``/``()`` contents, strings and comments blanked (same length, so offsets agree)."""
    return _blanked_view(text, top_level=True)


def code_view(text: str) -> str:
    """``text`` with only strings and comments blanked (same length): an offset whose character survives is code."""
    return _blanked_view(text, top_level=False)


def _string_at(text: str, start: int) -> str | None:
    """The contents of the string literal opening at ``start`` (escapes left as written), or None if it is unterminated."""
    quote = text[start]
    i = start + 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == quote:
            return text[start + 1:i]
        i += 1
    return None


def _value(body: str, view: str, key: str) -> tuple[str, str] | None:
    """The value of a top-level ``key:`` in the object body.

    ("literal", text) for a quoted string, ("template", text) for a backtick string, ("list", items) for ``[...]``,
    ("expr", text) for an identifier or call, ("other", "") for anything else; None when the key is absent.
    """
    match = re.search(rf"{_KEY_START}{key}\s*:", view)
    if match is None:
        return None
    start = match.end()
    while start < len(body) and body[start].isspace():
        start += 1
    if start >= len(body):
        return "other", ""
    char = body[start]
    if char in "'\"`":
        text = _string_at(body, start)
        if text is None:
            return "other", ""
        return ("template" if char == "`" else "literal"), text
    if char == "[":
        closing = view.find("]", start)
        return ("list", body[start + 1:closing]) if closing != -1 else ("other", "")
    expr = _EXPR.match(body, start)
    return ("expr", expr.group(0)) if expr else ("other", "")


def _top_level_items(text: str) -> list[str]:
    """``text`` split at commas that are not inside brackets, strings or comments."""
    view = _top_level_view(text)
    items, start = [], 0
    for i, char in enumerate(view):
        if char == ",":
            items.append(text[start:i])
            start = i + 1
    items.append(text[start:])
    if items and not items[-1].strip():
        items.pop()   # trailing comma, or an empty list
    return items


def _tool_refs(body: str, view: str) -> tuple[str, ...] | None:
    """() when there is no ``tools`` (or it is ``[]``/null/undefined); None for shorthand/spread or unless every item is a plain name."""
    found = _value(body, view, "tools")
    if found is None:
        # ``{ tools }`` shorthand or ``{ ...base }`` may pass tools implicitly.
        return None if _TOOLS_SHORTHAND.search(view) or _SPREAD.search(view) else ()
    kind, text = found
    if kind == "expr" and text in ("null", "undefined"):
        return ()
    if kind != "list":
        return None
    refs = []
    for item in _top_level_items(text):
        match = _TOOL_REF.match(item)
        if match is None:
            return None
        refs.append(match.group(1).strip("'\""))
    return tuple(refs)


def _name(body: str, view: str) -> str | None:
    found = _value(body, view, "name")
    if found is None or found[0] not in ("literal", "template") or (found[0] == "template" and "${" in found[1]):
        return None
    return found[1].strip() or None


def _instructions(body: str, view: str) -> InstructionsRef:
    found = _value(body, view, "instructions")
    if found is None:
        return NO_INSTRUCTIONS
    kind, text = found
    if kind in ("literal", "template"):
        return InstructionsRef.literal(text)
    return InstructionsRef("var", text) if kind == "expr" else NO_INSTRUCTIONS


def _model(body: str, view: str) -> str | None:
    found = _value(body, view, "model")
    if found is None:
        return None
    kind, text = found
    if kind in ("literal", "template"):
        return text
    if kind == "expr":
        return text if "(" in text else f"var:{text}"
    return None


def _calls(content: str):
    """(call match, opening brace offset, closing brace offset) of every ``Agent({...})`` call with a balanced body.

    A call written inside a comment or a string (template literals included) is not one.
    """
    view = code_view(content)
    for call in _AGENT_CALL.finditer(content):
        if view[call.start():call.end()] != call.group(0):
            continue
        opening = call.end() - 1
        closing = _matching_brace(view, opening)
        if closing is not None:
            yield call, opening, closing


def call_spans(content: str) -> list[tuple[int, int]]:
    """(start, closing brace) character offsets of every ``Agent({...})`` call that :func:`agent_sites` parses."""
    return [(call.start(), closing) for call, _, closing in _calls(content)]


def agent_sites(content: str, path: str) -> list[AgentSite]:
    sites: list[AgentSite] = []
    for call, opening, closing in _calls(content):
        body = content[opening + 1:closing]
        view = _top_level_view(body)   # keys are read only at the object's top level, never in nested values
        sites.append(clean_site(AgentSite(
            role="both", kind="constructor", name=_name(body, view),
            file_path=path, line=content.count("\n", 0, call.start()) + 1,
            instructions=_instructions(body, view), model_expr=_model(body, view), tool_refs=_tool_refs(body, view),
            tools_given=_value(body, view, "tools") is not None or _TOOLS_SHORTHAND.search(view) is not None,
        )))
    return sites
