"""Tests for the texts of the window: every one of them has its translation."""

from __future__ import annotations

import ast
import string
from pathlib import Path

import pytest

pytest.importorskip("tkinter")

import memocypher  # noqa: E402
from memocypher import errors  # noqa: E402
from memocypher.gui import language  # noqa: E402
from memocypher.gui.language import tr  # noqa: E402
from memocypher.gui.portuguese import TEXTS  # noqa: E402
from memocypher.messages import Message  # noqa: E402

TAKES_A_TEXT = {"tr", "Message", "__init__"} | {
    name for name, value in vars(errors).items() if isinstance(value, type)
}


def _texts_in_the_code() -> set[str]:
    """Every text that the package hands on to be shown in the window."""

    found = set()
    for path in Path(memocypher.__file__).parent.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        constants = {
            node.targets[0].id: node.value
            for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            if getattr(node.func, "id", getattr(node.func, "attr", "")) not in TAKES_A_TEXT:
                continue
            text = constants.get(getattr(node.args[0], "id", ""), node.args[0])
            assert not isinstance(text, ast.JoinedStr), f"{path}, line {node.lineno}"
            found |= {
                part.value
                for part in ast.walk(text)
                if isinstance(part, ast.Constant) and isinstance(part.value, str)
            }
    return found


def _values(text: str) -> set[tuple]:
    return {
        (name, conversion)
        for _, name, _, conversion in string.Formatter().parse(text)
        if name is not None
    }


def test_every_text_has_a_translation_and_every_translation_a_text():
    assert _texts_in_the_code() == set(TEXTS)


def test_a_translation_takes_the_values_of_the_text():
    assert [text for text in TEXTS if _values(text) != _values(TEXTS[text])] == []


def test_a_reason_is_translated_and_a_name_is_not(monkeypatch):
    monkeypatch.setattr(language, "_translations", TEXTS)
    reason = Message("The file holds no key.")
    assert tr("Invalid: {reason}", reason=reason) == (
        "Inv\u00e1lido: O arquivo n\u00e3o cont\u00e9m nenhuma chave."
    )
    assert tr("Working on {name}", name="folder") == "Processando folder"
    assert tr("a text from the system") == "a text from the system"


@pytest.mark.parametrize(
    ("system", "language_of_the_window"),
    [("pt_BR", "pt"), ("pt_br", "pt"), ("pt", "pt"), ("en_US", "en"), ("de_DE", "en"), ("c", "en")],
)
def test_the_window_starts_in_the_language_of_the_system(
    monkeypatch, tmp_path, system, language_of_the_window
):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(language, "_of_the_system", lambda _root: system)
    assert language.preferred(None) == language_of_the_window


@pytest.mark.parametrize(
    "settings", [b"", b"\xff", b"[]", b"{}", b'{"language": "de"}', b'{"language": []}']
)
def test_settings_that_make_no_sense_are_ignored(monkeypatch, tmp_path, settings):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(language, "_of_the_system", lambda _root: "pt_BR")
    (tmp_path / ".memocypher").mkdir()
    (tmp_path / ".memocypher" / "settings.json").write_bytes(settings)
    assert language.preferred(None) == "pt"


def test_a_choice_that_cannot_be_kept_is_no_error(monkeypatch, tmp_path):
    (tmp_path / "home").write_text("a file")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    language.remember("pt")


def test_the_system_names_its_language():
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"no usable Tk display: {exc}")
    try:
        assert language._of_the_system(root)
    finally:
        root.destroy()
