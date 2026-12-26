"""docs/security/SECURITY-AI.md's Bash guard subsections, held to the refusal corpus.

tests/fixtures/gate-refusal-corpus.json sorts the commands a Bash guard has to
refuse into classes. The guard and the page that explains it are separate files,
so a corpus sync or a new refusal could leave the page silent about a whole
class with every check green. These tests read the `class` of every `refuse`
row, look it up in CLASS_KEYWORDS, and fail naming each class that has no
keywords declared or whose keywords the two guard subsections do not carry.

Every refuse class counts, including those whose rows do not run here or that
the guard lets through: the page then has to say so.

A keyword is not proof that the page explains a class well, or that what it says
is true. It only stops the page going silent; a reviewer still reads the text.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "tests" / "fixtures" / "gate-refusal-corpus.json"
PAGE = ROOT / "docs" / "security" / "SECURITY-AI.md"
HEADINGS = ("### What the Bash guard refuses", "### What the Bash guard does not refuse")

# Per refusal class, the words the subsections must carry. Every word listed
# must appear (any case, line wraps ignored).
CLASS_KEYWORDS = {
    "comment": ("comment", "apostrophe"),
    "compound command": ("compound",),
    "configuration override": ("safe.bareRepository", "--config-env"),
    "configuration reach": ("XDG_CONFIG_HOME", "printf -v", "mapfile", "arithmetic", "getopts"),
    "configuration removal": (
        "unset", "export -n", "+x", "env -u", "env -i", "--ignore-environment", "exec -c", "GIT_CONFIG",
    ),
    "directory change": ("pushd", "env -C", "unshare", "-execdir", "systemd-run"),
    "environment": ("GIT_EXTERNAL_DIFF",),
    "gh --jq environment": ("--jq",),
    "here-document": ("here-document", "<<'EOF'"),
    "local ref": ("git branch -D",),
    "name spelling": ("extglob",),
    "named repository": ("--git-dir",),
    "option that reads a file": ("--shallow-file", "--contents", "--registries-conf"),
    "plain-file read": ("plain file", "--no-index"),
    "push": ("git push", "--prune"),
    "redirection": ("redirection",),
    "shell expansion": ("substitution", "brace expansion", "tilde", "$'...'"),
    "shell standard input": ("printf's format string", "here-string", "here-document"),
    "test runner file option": ("bats", "--setup-suite-file", "--gather-test-outputs-in"),
    "unlisted program": ("setarch",),
    "wrapper": ("wrapper",),
    "write through git": ("--output=",),
}


def refusal_classes(corpus):
    """The distinct class of every refuse row, sorted."""
    return sorted({row["class"] for row in corpus["rows"] if row["verdict"] == "refuse"})


def guard_text(page):
    """The text of the HEADINGS subsections, each up to the next `##` or `###` heading."""
    parts = []
    for heading in HEADINGS:
        match = re.search(rf"^{re.escape(heading)}\n(.*?)(?=^###? |\Z)", page, flags=re.MULTILINE | re.DOTALL)
        assert match, f"SECURITY-AI.md has no {heading!r} subsection"
        parts.append(match.group(1))
    return "".join(parts)


def undocumented(classes, text, keywords):
    """One message, naming the class, per class that text does not cover."""
    flowed = " ".join(text.split()).lower()
    problems = []
    for name in classes:
        if name not in keywords:
            problems.append(f"{name!r}: no keywords declared in CLASS_KEYWORDS")
            continue
        missing = [word for word in keywords[name] if word.lower() not in flowed]
        if missing:
            problems.append(f"{name!r}: SECURITY-AI.md does not mention {missing}")
    return problems


def corpus_classes():
    return refusal_classes(json.loads(CORPUS.read_text(encoding="utf-8")))


def test_every_refusal_class_is_explained():
    text = guard_text(PAGE.read_text(encoding="utf-8"))
    assert undocumented(corpus_classes(), text, CLASS_KEYWORDS) == []


def test_keywords_name_no_class_the_corpus_has_dropped():
    assert sorted(set(CLASS_KEYWORDS) - set(corpus_classes())) == []


SAMPLE_CORPUS = {
    "rows": [
        {"class": "wrapper", "verdict": "refuse"},
        {"class": "configuration removal", "verdict": "refuse"},
        {"class": "ordinary use", "verdict": "allow"},
    ]
}
SAMPLE_KEYWORDS = {"configuration removal": ("env -i", "exec -c"), "wrapper": ("wrapper",)}
SAMPLE_CLASSES = ["configuration removal", "wrapper"]


def test_only_refuse_rows_need_a_mention():
    assert refusal_classes(SAMPLE_CORPUS) == SAMPLE_CLASSES


def test_a_page_with_every_keyword_passes_across_line_wraps():
    assert undocumented(SAMPLE_CLASSES, "A Wrapper, env\n-i and exec -c.", SAMPLE_KEYWORDS) == []


def test_a_missing_keyword_names_its_class():
    [problem] = undocumented(SAMPLE_CLASSES, "A wrapper. Also env -i.", SAMPLE_KEYWORDS)
    assert problem.startswith("'configuration removal'")
    assert "['exec -c']" in problem


def test_a_class_with_no_declared_keywords_is_named():
    [problem] = undocumented(SAMPLE_CLASSES, "env -i, exec -c", {"configuration removal": ("env -i",)})
    assert problem == "'wrapper': no keywords declared in CLASS_KEYWORDS"


def test_words_outside_the_guard_subsections_do_not_count():
    refuses, allows = HEADINGS
    page = f"wrapper\n{refuses}\nfirst\n{allows}\nsecond\n### Another\nenv -i\n## Next\nsetarch\n"
    assert guard_text(page) == "first\nsecond\n"
