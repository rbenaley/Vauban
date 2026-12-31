"""Which uncovered lines the two MCP coverage gates do not ask for.

The gates measure lines. Since Rust 1.100 the compiler also reports, on a
line of its own, code that belongs to a statement that did run:

  * a closing brace: the missing `else` of an `if` that was always taken;
  * `.map_err(|e| ...)` on one line: the error of a call that never failed;
  * the fields and the text of a log macro: read only with a subscriber.

Such a line is left out only when the code it hangs on ran. In a block that
never ran, everything stays uncovered. Any other closure (`ok_or_else`,
`unwrap_or_else(|| ...)`), statement or branch is asked for.
"""

import re

CLOSING = re.compile(r"[)\]}]+[;,?]*$")
ERROR_ONLY = re.compile(
    r"\.(?:map_err|inspect_err)\(\|[^|]*\| .*\)[?;,)]*$"
    r"|\.unwrap_or_else\(\|e\| e\.into_inner\(\)\)[;,)]*$"
)
LOG_OPEN = re.compile(r"(?:tracing::)?(?:trace|debug|info|warn|error)!\($")


def _balanced(text):
    return text.count("(") <= text.count(")")


def _ran_before(n, da):
    """The nearest measured line above ran."""
    above = [m for m in da if m < n]
    return bool(above) and da[max(above)] > 0


STRING = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)\'')


def _still_open(lines, first, n):
    """The parenthesis line `first` ends with is not closed before line `n`."""
    depth = 0
    for text in lines[first - 1 : n - 1]:
        bare = STRING.sub("", text)
        depth += bare.count("(") - bare.count(")")
        if depth <= 0:
            return False
    return True


def _in_a_log_that_ran(lines, n, da):
    for m in range(n - 1, max(n - 40, 0), -1):
        text = lines[m - 1].strip()
        if LOG_OPEN.search(text):
            return da.get(m, 0) > 0 and _still_open(lines, m, n)
        if text.endswith((";", "{", "}")):
            return False
    return False


def counted_apart(lines, n, da):
    """`True`: line `n`, uncovered, hangs on code that ran."""
    if da.get(n, 0) > 0 or not 0 < n <= len(lines):
        return False
    text = lines[n - 1].strip()
    if _in_a_log_that_ran(lines, n, da):
        return True
    if CLOSING.match(text) or (ERROR_ONLY.match(text) and _balanced(text)):
        return _ran_before(n, da)
    return False


FN = re.compile(r"^\s*(pub(\([^)]*\))? )?((const|async|unsafe) )*fn \w+")


def _has_body(src, at):
    """The function at line index `at` has a body: a `{` comes before the `;`
    that ends the signature of a trait."""
    depth = 0
    for line in src[at:]:
        for c in STRING.sub("", line.split("//", 1)[0]):
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif c == "{" and depth == 0:
                return True
            elif c == ";" and depth == 0:
                return False
    return False


def never_measured(measured, src, cutoff):
    """A file with functions that the report does not name was not built, or
    not with coverage: its 0 lines are no 100 %."""
    return not measured and any(
        FN.match(line) and _has_body(src, i) for i, line in enumerate(src[: cutoff - 1])
    )
