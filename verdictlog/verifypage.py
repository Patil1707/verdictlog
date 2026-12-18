"""`verdictlog verify-page`: write a standalone verify page, one self-contained HTML file.

Auditors open it from their own computer. Its code ships in the verdictlog package (from
PyPI or GitHub, not from the ledger being checked), so a compromised ledger can't change
what the checks do. It runs the same checks as the console's verify-core.js, plus witness
cosignatures, the witness's copy of the log, witness-confirmed keys and signed key changes.

A Content-Security-Policy pins the page's own script and style by hash, so nothing else
can run in it; it may only fetch data.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from importlib import resources

from . import __version__


def _read(package: str, name: str) -> str:
    return resources.files(package).joinpath(name).read_text(encoding="utf-8")


def build() -> str:
    script = _read("verdictlog.console", "verify-core.js") + "\n" + _read("verdictlog.standalone", "ui.js")
    style = _read("verdictlog.standalone", "style.css")
    for marker in ("</script", "</style"):
        if marker in script.lower() or marker in style.lower():
            raise ValueError(f"page source contains {marker}")
    digest = lambda text: (
        "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"
    )
    csp = (
        f"default-src 'none'; script-src {digest(script)}; style-src {digest(style)}; connect-src *; "
        "img-src data:; base-uri 'none'; form-action 'none'"
    )
    html = _read("verdictlog.standalone", "template.html")
    return (
        html.replace("__CSP__", csp)
        .replace("__VERSION__", __version__)
        .replace("__STYLE__", style)
        .replace("__SCRIPT__", script)
    )


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="verdictlog verify-page",
        description="Write a standalone verify page to open on your own computer.",
    )
    p.add_argument(
        "--out", default="verdictlog-verify.html", help="file to write (default: verdictlog-verify.html)"
    )
    a = p.parse_args(argv)
    html = build()
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    print(
        f"Wrote {a.out} ({len(html) // 1024} KB). Open it in a browser; it checks a ledger from your computer.\n"
        "The ledger must allow it to read: set VL_CORS_ORIGINS on the ledger ('*' for a page opened from a file)."
    )
    return 0
