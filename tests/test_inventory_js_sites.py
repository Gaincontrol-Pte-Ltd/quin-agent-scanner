"""Agent sites from new Agent({...}) object literals in JavaScript and TypeScript."""
from __future__ import annotations

import pytest

from quin_scanner.inventory.evidence import NO_INSTRUCTIONS, InstructionsRef
from quin_scanner.inventory.js_sites import agent_sites


def test_agent_object_literal():
    source = (
        "const r = new Agent({\n"
        '  name: "researcher",\n'
        '  instructions: "Find facts.",\n'
        '  model: openai("gpt-4o"),\n'
        '  tools: [lookup, "fetch"],\n'
        "});\n"
    )
    (site,) = agent_sites(source, "a.ts")
    assert (site.role, site.name, site.line, site.tool_refs) == ("both", "researcher", 1, ("lookup", "fetch"))
    assert site.instructions == InstructionsRef.literal("Find facts.")
    assert site.model_expr == 'openai("gpt-4o")'


def test_tools_missing_or_not_a_literal_list():
    a, b = agent_sites('new Agent({ name: "a" });\nnew Agent({ name: "b", tools: myTools });\n', "a.ts")
    assert a.tool_refs == ()
    assert b.tool_refs is None


def test_instructions_and_model_by_reference():
    (site,) = agent_sites('new Agent({ name: "a", instructions: PROMPT, model: cfg.model });\n', "a.js")
    assert site.instructions == InstructionsRef("var", "PROMPT")
    assert site.model_expr == "var:cfg.model"


def test_braces_inside_strings_do_not_end_the_object():
    (site,) = agent_sites('new Agent({ instructions: "use {braces}", name: "b", tools: [x] });\n', "a.ts")
    assert (site.name, site.tool_refs) == ("b", ("x",))


def test_agent_without_a_name_is_a_weak_site():
    (site,) = agent_sites('new Agent({ instructions: "x" });\n', "a.ts")
    assert site.name is None


# ── Review fixes ─────────────────────────────────────────────────────────────


def test_keys_of_nested_objects_do_not_describe_the_agent():
    (site,) = agent_sites(
        'new Agent({ tools: [createTool({ name: "search", instructions: "tool-level" })], name: "outer" });\n', "a.ts"
    )
    assert (site.name, site.instructions, site.tool_refs) == ("outer", NO_INSTRUCTIONS, None)


def test_a_nested_constructor_argument_does_not_name_the_agent():
    (site,) = agent_sites('new Agent({ memory: new Memory({ name: "mem" }), name: "outer" });\n', "a.ts")
    assert site.name == "outer"


def test_keys_in_comments_and_strings_are_ignored():
    a, b = agent_sites(
        'new Agent({\n  // name: "commented",\n  /* model: "x" */\n  name: "real",\n});\n'
        "new Agent({ description: \"set instructions: 'foo' later\" });\n",
        "a.ts",
    )
    assert (a.name, a.model_expr) == ("real", None)
    assert (b.name, b.instructions) == (None, NO_INSTRUCTIONS)


def test_tools_of_a_nested_object_are_not_the_agents_tools():
    (site,) = agent_sites('new Agent({ name: "a", workflow: { tools: [x] } });\n', "a.ts")
    assert site.tool_refs == ()


@pytest.mark.parametrize(
    ("tools", "expected"),
    [
        ("[...base, x]", None),
        ("[x, makeTool()]", None),
        ("[toolA, [toolB]]", None),
        ("[x, { name: 'y' }]", None),
        ("[]", ()),
        ("[a, 'b', search.run]", ("a", "b", "search.run")),
        ('["a,b", c]', ("a,b", "c")),
    ],
)
def test_tool_lists_are_known_only_when_every_item_is_a_name(tools, expected):
    (site,) = agent_sites(f'new Agent({{ name: "n", tools: {tools} }});\n', "a.ts")
    assert site.tool_refs == expected


def test_template_literal_name_without_interpolation_is_a_literal_name():
    a, b = agent_sites("new Agent({ name: `researcher` });\nnew Agent({ name: `r-${id}` });\n", "a.ts")
    assert (a.name, b.name) == ("researcher", None)


def test_user_content_in_sites_is_redacted():
    key = "sk-abcdefghijklmnopqrstuvwxyz123456"
    (site,) = agent_sites(f'new Agent({{ name: "{key}", tools: ["{key}", x], model: "{key}" }});\n', "a.ts")
    assert (site.name, site.tool_refs, site.model_expr) == ("[REDACTED]", ("[REDACTED]", "x"), "[REDACTED]")


def test_shorthand_tools_or_an_object_spread_means_tools_are_unknown():
    a, b, c = agent_sites(
        'new Agent({ name: "a", tools });\nnew Agent({ ...base, name: "b" });\nnew Agent({\n  name: "c",\n  tools\n});\n',
        "a.ts",
    )
    assert (a.tool_refs, b.tool_refs, c.tool_refs) == (None, None, None)
    assert b.name == "b"


def test_key_like_text_inside_an_expression_is_not_a_key():
    (site,) = agent_sites('new Agent({ description: x ? name : "y", name: "real" });\n', "a.ts")
    assert site.name == "real"


def test_null_or_undefined_tools_means_no_tools():
    a, b = agent_sites('new Agent({ name: "a", tools: null });\nnew Agent({ name: "b", tools: undefined });\n', "a.ts")
    assert (a.tool_refs, b.tool_refs) == ((), ())


def test_instructions_variable_is_redacted():
    (site,) = agent_sites('new Agent({ name: "a", instructions: AKIAABCDEFGHIJKLMNOP });\n', "a.ts")
    assert site.instructions == InstructionsRef("var", "[REDACTED]")


def test_comments_are_fully_blanked_in_the_top_level_view():
    from quin_scanner.inventory.js_sites import _top_level_view

    text = 'a, // x\n/* y */ b'
    view = _top_level_view(text)
    assert len(view) == len(text)
    assert view.split() == ["a,", "b"]


def test_call_spans_are_character_offsets_of_each_parsed_call():
    from quin_scanner.inventory.js_sites import call_spans

    text = 'new\n  Agent({ name: "a" })\nAgent({ name: "b" })\n'
    spans = call_spans(text)
    assert [text[a:b + 1] for a, b in spans] == ['new\n  Agent({ name: "a" }', 'Agent({ name: "b" }']


@pytest.mark.parametrize(
    ("body", "given"),
    [('name: "a"', False), ('name: "a", tools', True), ('name: "a", tools: TOOLS', True), ('name: "a", tools: [x]', True)],
)
def test_tools_given_records_a_tools_key(body, given):
    (site,) = agent_sites(f"const a = new Agent({{ {body} }});\n", "a.ts")
    assert site.tools_given is given


# ── Final review: calls in comments and strings are not agents ───────────────


def test_agent_calls_in_comments_and_strings_are_not_sites():
    from quin_scanner.inventory.js_sites import call_spans

    source = (
        '// const a = new Agent({ name: "ghost", tools: [x] });\n'
        "const s = `new Agent({ name: \"inStr\" })`;\n"
        "/* new Agent({ name: \"blockGhost\" }) */ const q = 'new Agent({ name: \"q\" })';\n"
        'const real = new Agent({ name: "real", instructions: "// not a comment" });\n'
    )
    assert [s.name for s in agent_sites(source, "c.ts")] == ["real"]
    assert len(call_spans(source)) == 1


def test_code_view_blanks_only_comments_and_strings():
    from quin_scanner.inventory.js_sites import code_view

    text = 'f({a: "x{"}) // c\n`t ${y}` /* z */ g[1]'
    view = code_view(text)
    assert len(view) == len(text)
    assert view.split() == ["f({a:", "})", "g[1]"]


# ── Regex literals (#119) ────────────────────────────────────────────────────


def _names(source: str) -> list[str | None]:
    return [site.name for site in agent_sites(source, "r.ts")]


def test_a_quote_inside_a_regex_does_not_open_a_string():
    source = (
        'const unquote = s => s.replace(/\'/g, "");\n'
        'const agent = new Agent({ name: "planner", tools: [search] });\n'
    )
    (site,) = agent_sites(source, "r.ts")
    assert (site.name, site.tool_refs) == ("planner", ("search",))


def test_division_is_not_a_regex():
    assert _names('const r = a / b / c;\nconst x = new Agent({ name: "after" });\n') == ["after"]


def test_a_slash_inside_a_character_class_does_not_close_the_regex():
    # Closing at the ``/`` inside the class would leave the backtick to open a template swallowing the rest.
    assert _names('const re = /[/]/, b = /[/]`/;\nnew Agent({ name: "cls" });\n') == ["cls"]


def test_an_escaped_slash_does_not_close_the_regex():
    assert _names('const re = /\\//g, b = /\\/`/;\nnew Agent({ name: "esc" });\n') == ["esc"]


def test_a_string_after_division_is_still_skipped():
    assert _names("x = y / 2; const s = \"new Agent({name: 'fake'})\";\n") == []


def test_a_regex_right_before_a_template_literal():
    source = 'const m = s.match(/`/) ? `new Agent({ name: "ghost" })` : "";\nnew Agent({ name: "real" });\n'
    assert _names(source) == ["real"]


def test_a_regex_after_return():
    source = 'function q(s) { return /"/.test(s); }\nconst a = new Agent({ name: "ret" });\n'
    assert _names(source) == ["ret"]


def test_braces_in_a_regex_do_not_end_the_agent_object():
    source = (
        "const a = new Agent({\n"
        '  name: "braces",\n'
        '  parse: (s) => s.replace(/}/g, "").replace(/\\{/g, ""),\n'
        "  tools: [x],\n"
        "});\n"
    )
    (site,) = agent_sites(source, "r.ts")
    assert (site.name, site.tool_refs) == ("braces", ("x",))


def test_an_unterminated_slash_is_division_and_cannot_swallow_the_next_line():
    source = 'const half = (total) / 2, ratio = (a, /b;\nconst real = new Agent({ name: "next" });\n'
    assert _names(source) == ["next"]


def test_a_slash_as_the_last_character_is_not_an_error():
    assert _names('const a = new Agent({ name: "x" });\nconst r = a /') == ["x"]


def test_code_view_blanks_regex_literals_but_not_division():
    from quin_scanner.inventory.js_sites import code_view

    text = 'a = b / c; d = /x"y/gi; e = f(/[/]/, g) / h'
    view = code_view(text)
    assert len(view) == len(text)
    assert view.split() == ["a", "=", "b", "/", "c;", "d", "=", ";", "e", "=", "f(", ",", "g)", "/", "h"]
