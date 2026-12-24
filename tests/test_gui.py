"""Lightweight GUI checks.

These build the real Tk application and drive it without ``mainloop`` by
pumping the event loop by hand. They skip cleanly where no display is
available (headless CI on Linux without Xvfb).
"""

from __future__ import annotations

import contextlib
import os
import time

import pytest

tk = pytest.importorskip("tkinter")
ttk = pytest.importorskip("tkinter.ttk")

from memocypher import crypto, keys  # noqa: E402
from memocypher.gui import dialogs, icons  # noqa: E402
from memocypher.gui import theme as theme_mod  # noqa: E402


@pytest.fixture
def app():
    from memocypher.gui.app import MemocypherApp

    instance = None
    last_exc: tk.TclError | None = None
    for _ in range(4):
        try:
            instance = MemocypherApp()
            break
        except tk.TclError as exc:  # pragma: no cover - environment dependent
            last_exc = exc
            time.sleep(0.2)
    if instance is None:
        pytest.skip(f"no usable Tk display: {last_exc}")
    instance.withdraw()
    yield instance
    with contextlib.suppress(tk.TclError):
        instance.destroy()
    with contextlib.suppress(tk.TclError):
        instance.update()
    time.sleep(0.05)


def _pump(app, predicate, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        app.update_idletasks()
        app.update()
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_theme_tokens_present():
    for palette in (theme_mod.DARK, theme_mod.LIGHT):
        for token in ("bg", "surface", "text", "accent", "danger", "encrypted"):
            assert palette[token].startswith("#")


def test_app_builds_and_toggles_theme(app):
    assert app.title() == "MemoCypher"
    app.toggle_mode()
    assert app.mode == "light"
    app.toggle_mode()
    assert app.mode == "dark"


def _labels_showing(widget, image) -> list:
    found = []
    for child in widget.winfo_children():
        if isinstance(child, ttk.Label) and str(image) in child.cget("image"):
            found.append(child)
        found.extend(_labels_showing(child, image))
    return found


def test_window_icon_and_brand_glyph(app):
    assert [p.width() for p in app.window_icons] == list(icons.WINDOW_SIZES)
    assert app.brand_glyph is not None

    (glyph_label,) = _labels_showing(app, app.brand_glyph)
    siblings = glyph_label.master.pack_slaves()
    title = siblings[siblings.index(glyph_label) + 1]
    assert title.cget("text") == "MemoCypher"
    assert str(title.cget("style")) == "H1.TLabel"

    app.toggle_mode()
    assert _labels_showing(app, app.brand_glyph) == [glyph_label]
    assert app.brand_glyph.width() in icons.GLYPH_SIZES


def test_gui_encrypt_then_decrypt_roundtrip(app, tmp_path):
    (tmp_path / "one.txt").write_text("hello gui")
    (tmp_path / "two.bin").write_bytes(os.urandom(9000))
    ref = keys.generate_keyfile(tmp_path / "k")

    app.workspace_dir = tmp_path
    app.collision_choice.set("rename")
    app.cred_segments._select("keyfile")
    app.keyfile_path.set(str(ref.path))
    app.refresh()

    plain_rows = [i for i in app.tree.get_children() if i.startswith("plaintext::")]
    assert len(plain_rows) == 2
    app.tree.selection_set(plain_rows)
    app.encrypt_selection()
    assert _pump(app, lambda: app.runner is None)
    assert sorted(p.name for p in tmp_path.glob("*.mcz")) == ["one.txt.mcz", "two.bin.mcz"]

    app.refresh()
    enc_rows = [i for i in app.tree.get_children() if i.startswith("encrypted::")]
    app.tree.selection_set(enc_rows)
    app.decrypt_selection()
    assert _pump(app, lambda: app.runner is None)

    assert (tmp_path / "one (2).txt").read_text() == "hello gui"
    assert (tmp_path / "two (2).bin").read_bytes() == (tmp_path / "two.bin").read_bytes()


def test_gui_asks_again_after_a_wrong_passphrase(app, tmp_path, monkeypatch, fast_scrypt):
    (tmp_path / "note.txt").write_text("hello again")
    container = tmp_path / "note.txt.mcz"
    credential = crypto.PassphraseCredential("right", fast_scrypt)
    crypto.encrypt_file(tmp_path / "note.txt", container, credential)
    (tmp_path / "note.txt").unlink()
    typed = iter(["wrong", "right"])
    monkeypatch.setattr(dialogs, "ask_passphrase", lambda *a, **k: next(typed))

    app.workspace_dir = tmp_path
    app.refresh()
    for status in ("Not set", "Passphrase set"):
        app.tree.selection_set(f"encrypted::{container}")
        app.decrypt_selection()
        assert _pump(app, lambda: app.runner is None)
        assert app.cred_status.cget("text") == status
    assert (tmp_path / "note.txt").read_text() == "hello again"

    (tmp_path / "more.txt").write_text("sealed with the passphrase that worked")
    app.refresh()
    app.tree.selection_set(f"plaintext::{tmp_path / 'more.txt'}")
    app.encrypt_selection()
    assert _pump(app, lambda: app.runner is None)
    assert (tmp_path / "more.txt.mcz").is_file()


def test_gui_encrypts_only_with_a_passphrase_it_can_trust(
    app, tmp_path, monkeypatch, fast_scrypt
):
    right = crypto.PassphraseCredential("right", fast_scrypt)
    for name in ("note.txt", "diary.txt"):
        (tmp_path / name).write_text(name)
    container = tmp_path / "note.txt.mcz"
    crypto.encrypt_file(tmp_path / "note.txt", container, right)
    monkeypatch.setattr(
        dialogs, "ask_passphrase", lambda *a, confirm, **k: "right" if confirm else "mistyped"
    )
    monkeypatch.setattr(dialogs, "ask_collision_policy", lambda *a, **k: None)

    app.workspace_dir = tmp_path
    app.refresh()
    app.tree.selection_set(f"encrypted::{container}")
    app.decrypt_selection()
    app.tree.selection_set(f"plaintext::{tmp_path / 'diary.txt'}")
    app.encrypt_selection()
    assert _pump(app, lambda: app.runner is None)
    crypto.decrypt_file(tmp_path / "diary.txt.mcz", tmp_path / "back.txt", right)
    assert (tmp_path / "back.txt").read_text() == "diary.txt"


def test_gui_encrypt_folder_as_archive(app, tmp_path, monkeypatch):
    import zipfile

    monkeypatch.setattr("memocypher.gui.app.messagebox.askyesno", lambda *a, **k: True)

    proj = tmp_path / "proj"
    (proj / "docs").mkdir(parents=True)
    (proj / "docs" / "note.txt").write_text("folder content")
    (proj / "run.sh").write_text("echo hi")
    ref = keys.generate_keyfile(tmp_path / "k")

    app.workspace_dir = tmp_path
    app.collision_choice.set("rename")
    app.cred_segments._select("keyfile")
    app.keyfile_path.set(str(ref.path))
    app.refresh()

    folder_rows = [i for i in app.tree.get_children() if i.startswith("folder::")]
    assert folder_rows, "workspace folder should be listed"
    app.tree.selection_set(folder_rows)
    app.encrypt_selection()
    assert _pump(app, lambda: app.runner is None)

    container = tmp_path / "proj.zip.mcz"
    assert container.is_file()
    assert not list(tmp_path.glob("*.zip"))

    app.refresh()
    enc_rows = [i for i in app.tree.get_children() if i.startswith("encrypted::")]
    app.tree.selection_set(enc_rows)
    app.decrypt_selection()
    assert _pump(app, lambda: app.runner is None)
    with zipfile.ZipFile(tmp_path / "proj.zip") as zf:
        zf.extractall(tmp_path / "x")
    assert (tmp_path / "x" / "docs" / "note.txt").read_text() == "folder content"


def test_gui_lists_the_other_files_beside_a_damaged_container(app, tmp_path):
    (tmp_path / "budget.csv").write_text("a,b")
    (tmp_path / "damaged.mcz").write_bytes(b"MCYPHER1\x00\x02{\xff")
    app.workspace_dir = tmp_path
    app.refresh()
    details = {
        app.tree.item(i, "text").strip(): app.tree.set(i, "detail") for i in app.tree.get_children()
    }
    assert details == {"budget.csv": "", "damaged.mcz": "unreadable"}


def test_gui_search_and_filter(app, tmp_path):
    (tmp_path / "budget.csv").write_text("a,b")
    (tmp_path / "photo.jpg").write_bytes(b"\xff\xd8\xff")
    app.workspace_dir = tmp_path
    app.refresh()

    app.search_var.set("budget")
    app.update()
    names = {app.tree.item(i, "text").strip() for i in app.tree.get_children()}
    assert names == {"budget.csv"}

    app.search_var.set("")
    app.segments._select("encrypted")
    app.update()
    assert not app.tree.get_children()
