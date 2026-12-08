"""report/ (T20): main.tex pulls in every section file, and each one exists.

CI does not run LaTeX, so this catches the usual breakages of a split report:
a renamed or missing section file, or a section that nothing includes.
"""

import re
from pathlib import Path

REPORT = Path(__file__).resolve().parents[1] / "report"
MAIN = REPORT / "main.tex"
SECTIONS = REPORT / "sections"


def inputs() -> list[str]:
    text = MAIN.read_text(encoding="utf-8")
    code = "\n".join(line.split("%", 1)[0] for line in text.splitlines())
    return re.findall(r"\\input\{([^}]+)\}", code)


def test_main_is_a_complete_document():
    text = MAIN.read_text(encoding="utf-8")
    assert text.count(r"\begin{document}") == 1
    assert text.count(r"\end{document}") == 1


def test_every_input_exists():
    for name in inputs():
        assert (REPORT / f"{name}.tex").is_file(), name


def test_every_section_file_is_included_once():
    included = [name.removeprefix("sections/") for name in inputs()]
    files = sorted(p.stem for p in SECTIONS.glob("*.tex"))
    assert sorted(included) == files


def test_each_section_has_a_chapter_and_a_label():
    for path in SECTIONS.glob("*.tex"):
        text = path.read_text(encoding="utf-8")
        assert text.count(r"\chapter{") == 1, path.name
        assert rf"\label{{chap:{path.stem}}}" in text, path.name
