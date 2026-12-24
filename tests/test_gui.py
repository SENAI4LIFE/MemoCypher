"""Lightweight GUI checks.

These build the real Tk application and drive it without ``mainloop`` by
pumping the event loop by hand. They skip cleanly where no display is
available (headless CI on Linux without Xvfb).
"""

from __future__ import annotations

import contextlib
import os
import sys
import threading
import time
from pathlib import Path

import pytest

tk = pytest.importorskip("tkinter")
tkfont = pytest.importorskip("tkinter.font")
ttk = pytest.importorskip("tkinter.ttk")

from cryptography.fernet import Fernet  # noqa: E402

from memocypher import agefile, batch, cli, containers, crypto, keys, stream  # noqa: E402
from memocypher.gui import dialogs, icons, language  # noqa: E402
from memocypher.gui import theme as theme_mod  # noqa: E402


@pytest.fixture
def app(monkeypatch, tmp_path_factory):
    """The window as on an English system, for a user who has no settings yet."""

    from memocypher.gui.app import MemocypherApp

    home = tmp_path_factory.mktemp("home")
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(language, "_of_the_system", lambda _root: "en_US")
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


def _inside(widget):
    """Every widget inside ``widget``, at any depth."""

    for child in widget.winfo_children():
        yield child
        yield from _inside(child)


def _rows(tree) -> list[tuple]:
    return [(tree.item(i, "text"), *tree.item(i, "values")) for i in tree.get_children()]


def test_every_part_of_the_window_takes_the_light_colours(app):
    app.toggle_mode()
    used = {
        str(widget.cget(option))
        for widget in _inside(app)
        for option in ("background", "foreground")
        if option in widget.configure()
    }
    assert used & set(theme_mod.LIGHT.values())
    assert not used & (set(theme_mod.DARK.values()) - set(theme_mod.LIGHT.values()))


@pytest.mark.parametrize("name", ["TButton", "Accent.TButton"])
def test_a_disabled_button_looks_disabled_under_the_pointer(app, name):
    disabled, pointed_at = (
        ttk.Style(app).lookup(name, "background", state)
        for state in (["disabled"], ["disabled", "active"])
    )
    assert pointed_at == disabled


def test_the_menus_take_the_colours_of_the_theme(app):
    if app._windowingsystem != "x11":
        pytest.skip("the system draws the menus")
    for _ in range(2):
        menus = [part for part in _inside(app) if isinstance(part, tk.Menu)]
        assert len(menus) > 4
        assert {str(menu.cget("background")) for menu in menus} == {app.theme.c("surface_alt")}
        assert {str(menu.cget("foreground")) for menu in menus} == {app.theme.c("text")}
        app.toggle_mode()


def test_the_window_keeps_its_state_when_its_colours_change(app, tmp_path):
    (tmp_path / "damaged.mcz").write_bytes(b"MCYPHER1\x00\x02{\xff")
    ref = keys.generate_keyfile(tmp_path / "k")
    app.workspace_dir = tmp_path
    app.refresh()
    app.segments._select("encrypted")
    app.cred_segments._select("keyfile")
    app.keyfile_path.set(str(ref.path))
    app._stage_paths([tmp_path / "damaged.mcz"])
    app.decrypt_selection()

    def state():
        return (
            _rows(app.tree), _rows(app.results), app.results_wrap.winfo_manager(),
            app.segments.value, app.cred_segments.value, app.key_info.cget("text"),
            app.key_frame.winfo_manager(), app.pass_frame.winfo_manager(),
        )

    before = state()
    assert len(before[0]) == 2 and len(before[1]) == 1 and before[2] == "grid"
    app.toggle_mode()
    assert state() == before


def _entries(menu) -> dict[str, int]:
    """The entries of a menu that can be chosen, by their label."""

    indices = range(menu.index("end") + 1)
    chosen = [i for i in indices if menu.type(i) not in ("separator", "tearoff")]
    return {menu.entrycget(i, "label"): i for i in chosen}


def _texts(widget) -> set[str]:
    """What there is to read on the window and in its menus, apart from the rows."""

    found = set()
    for part in _inside(widget):
        if isinstance(part, tk.Menu):
            found |= set(_entries(part))
        elif isinstance(part, ttk.Treeview):
            found |= {part.heading(c, "text") for c in ("#0", *part.cget("columns"))}
        elif isinstance(part, ttk.Entry):
            found |= {part.get(), *(part.cget("values") if "values" in part.configure() else ())}
        elif "text" in part.configure():
            found.add(str(part.cget("text")))
    return found


def _choose(app, *labels) -> None:
    """Click through the menus of the window."""

    *path, entry = labels
    menu = app.nametowidget(app.cget("menu"))
    for label in path:
        menu = app.nametowidget(menu.entrycget(_entries(menu)[label], "menu"))
    menu.invoke(_entries(menu)[entry])


@pytest.mark.parametrize("code", language.LANGUAGES)
def test_everything_is_in_view_in_the_smallest_window(app, tmp_path, code):
    (tmp_path / "large.bin").write_bytes(bytes(1023 * 1024))
    (tmp_path / "damaged.mcz").write_bytes(b"MCYPHER1\x00\x02{\xff")
    ref = keys.generate_keyfile(tmp_path / "k", label="family")
    app.workspace_dir = tmp_path
    app.refresh()
    app.language.set(code)
    app._change_language()
    app.cred_segments._select("keyfile")
    app.keyfile_path.set(str(ref.path))
    app._toggle_results()
    app.geometry("{}x{}".format(*app.minsize()))
    app.deiconify()
    app.update()

    bottom = app.winfo_rooty() + app.winfo_height()
    assert app.actions.winfo_height() >= app.actions.winfo_reqheight()
    assert app.results_toggle.winfo_rooty() + app.results_toggle.winfo_reqheight() <= bottom
    font = tkfont.Font(app, app.theme.font())
    columns = ("type", "size", "modified")
    for row in app.tree.get_children():
        for column in columns:
            assert font.measure(app.tree.set(row, column)) < app.tree.column(column, "width")
    widths = [app.tree.column(c, "width") for c in ("#0", *app.tree.cget("columns"))]
    assert sum(widths) <= app.tree.winfo_width()
    style = ttk.Style(app)
    font = tkfont.Font(app, style.lookup("Treeview.Heading", "font"))
    padding = app.tk.splitlist(style.lookup("Treeview.Heading", "padding"))
    edges = 2 * (int(str(padding[0])) + 2)
    for tree in (app.tree, app.results):
        for column in ("#0", *tree.cget("columns")):
            needed = font.measure(tree.heading(column, "text")) + edges
            assert needed <= tree.column(column, "width")


@pytest.mark.parametrize(
    "ask",
    [dialogs.ask_passphrase, lambda *args: dialogs.generate_key_dialog(*args, Path())],
    ids=["passphrase", "key file"],
)
def test_a_dialog_opens_ready_for_typing(app, monkeypatch, ask):
    focused = []

    def look(dialog):
        dialog.update()
        focused.append(dialog.focus_lastfor().winfo_class())
        dialog._cancel()

    monkeypatch.setattr(dialogs._Modal, "wait_window", look)
    app.deiconify()
    app.update()
    ask(app, app.theme)
    assert focused == ["TEntry"]


@pytest.mark.parametrize("chosen", [True, False], ids=["encrypt", "decrypt"])
def test_only_a_new_passphrase_gets_advice(app, monkeypatch, chosen):
    shown = []

    def type_a_short_one(dialog):
        dialog.update()
        dialog.focus_lastfor().insert(0, "short")
        shown.extend(text for text in _texts(dialog) if text.startswith("Short"))
        dialog._cancel()

    monkeypatch.setattr(dialogs._Modal, "wait_window", type_a_short_one)
    app.deiconify()
    app.update()
    dialogs.ask_passphrase(app, app.theme, confirm=chosen)
    assert len(shown) == chosen


def test_the_status_bar_shows_the_whole_reason_of_a_result(app, tmp_path):
    app._report_skipped([batch.Skipped(tmp_path / "a.txt", "a long reason")])
    app.results.selection_set(app.results.get_children())
    app.update()
    assert app.status_var.get() == "a long reason"


def test_every_text_of_the_window_passes_through_the_translation(app, monkeypatch):
    marked = {text: f"<{text}>" for text in language.TEXTS}
    monkeypatch.setattr(language, "TEXTS", marked)
    app.keyfile_path.set("missing.mckey")
    _choose(app, "View", "Language", "Portugu\u00eas (Brasil)")
    names = {"", "...", "MemoCypher", *language.LANGUAGES.values()}
    names |= {str(app.workspace_dir), "missing.mckey"}
    left = {text for text in _texts(app) - names if not text.startswith("<")}
    assert left == set()


def test_the_language_chosen_in_the_menu_is_kept(app):
    assert language.preferred(app) == "en"
    assert app.encrypt_btn.cget("text") == "Encrypt selection"
    _choose(app, "View", "Language", "Portugu\u00eas (Brasil)")
    assert language.preferred(app) == "pt"
    assert app.encrypt_btn.cget("text") == "Criptografar sele\u00e7\u00e3o"
    _choose(app, "Exibir", "Idioma", "English")
    assert language.preferred(app) == "en"
    assert app.encrypt_btn.cget("text") == "Encrypt selection"


def test_the_rows_are_worded_in_the_language_of_the_window(app, tmp_path):
    (tmp_path / "damaged.mcz").write_bytes(b"MCYPHER1\x00\x02{\xff")
    (tmp_path / "large.bin").write_bytes(bytes(1536))
    app.workspace_dir = tmp_path
    app.refresh()
    app._passphrase_cache = "secret"
    app.tree.selection_set(f"encrypted::{tmp_path / 'damaged.mcz'}")
    app.decrypt_selection()
    _choose(app, "View", "Language", "Portugu\u00eas (Brasil)")
    assert [row[:4] for row in _rows(app.tree)] == [
        ("  large.bin", "n\u00e3o criptografado", "1,5 KB", ""),
        ("  damaged.mcz", "criptografado", "12 B", "ileg\u00edvel"),
    ]
    reason = "arquivo criptografado ileg\u00edvel: O cabe\u00e7alho n\u00e3o \u00e9 um JSON v\u00e1lido."
    assert _rows(app.results) == [("  damaged.mcz", "ignorado", reason)]


def test_the_answer_to_an_existing_output_does_not_depend_on_the_language(app):
    _choose(app, "View", "Language", "Portugu\u00eas (Brasil)")
    (box,) = [w for w in _inside(app) if isinstance(w, ttk.Combobox)]
    assert box.get() == "Perguntar"
    chosen = {}
    for index, label in enumerate(box.cget("values")):
        box.current(index)
        box.event_generate("<<ComboboxSelected>>")
        chosen[label] = app.collision_choice.get()
    assert chosen == {
        "Perguntar": "ask", "Manter os dois": "rename", "Substituir": "overwrite",
        "Ignorar": "skip", "Indicar erro": "error",
    }


def _labels_showing(widget, image) -> list:
    return [w for w in _inside(widget) if isinstance(w, ttk.Label) and str(image) in w.cget("image")]


def test_window_icon_and_brand_glyph(app):
    assert [p.width() for p in app.window_icons] == list(icons.WINDOW_SIZES)
    assert app.brand_glyph is not None

    (glyph_label,) = _labels_showing(app, app.brand_glyph)
    siblings = glyph_label.master.pack_slaves()
    title = siblings[siblings.index(glyph_label) + 1]
    assert title.cget("text") == "MemoCypher"
    assert str(title.cget("style")) == "H1.TLabel"

    app.toggle_mode()
    assert len(_labels_showing(app, app.brand_glyph)) == 1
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
    assert sorted(p.name for p in tmp_path.glob("*.age")) == ["one.txt.age", "two.bin.age"]

    app.refresh()
    enc_rows = [i for i in app.tree.get_children() if i.startswith("encrypted::")]
    app.tree.selection_set(enc_rows)
    app.decrypt_selection()
    assert _pump(app, lambda: app.runner is None)

    assert (tmp_path / "one (2).txt").read_text() == "hello gui"
    assert (tmp_path / "two (2).bin").read_bytes() == (tmp_path / "two.bin").read_bytes()


def test_gui_asks_again_after_a_wrong_passphrase(app, tmp_path, monkeypatch, fast_scrypt):
    (tmp_path / "note.txt").write_text("hello again")
    container = tmp_path / "note.txt.age"
    credential = crypto.PassphraseCredential("right", fast_scrypt)
    containers.encrypt_file(tmp_path / "note.txt", container, credential)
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
    assert (tmp_path / "more.txt.age").is_file()


def test_gui_encrypts_only_with_a_passphrase_it_can_trust(
    app, tmp_path, monkeypatch, fast_scrypt
):
    right = crypto.PassphraseCredential("right", fast_scrypt)
    for name in ("note.txt", "diary.txt"):
        (tmp_path / name).write_text(name)
    container = tmp_path / "note.txt.age"
    containers.encrypt_file(tmp_path / "note.txt", container, right)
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
    containers.decrypt_file(tmp_path / "diary.txt.age", tmp_path / "back.txt", right)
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

    container = tmp_path / "proj.zip.age"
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


@pytest.fixture
def held_run(app, tmp_path, monkeypatch):
    """A run that stands still in the middle of a file until the event is set."""

    go_on = threading.Event()
    write = stream.SealingWriter.write

    def wait_and_write(self, data):
        go_on.wait(20)
        return write(self, data)

    monkeypatch.setattr(stream.SealingWriter, "write", wait_and_write)
    (tmp_path / "one.txt").write_text("held back")
    ref = keys.generate_keyfile(tmp_path / "k")
    app.workspace_dir = tmp_path
    app.cred_segments._select("keyfile")
    app.keyfile_path.set(str(ref.path))
    app.refresh()
    app.tree.selection_set(f"plaintext::{tmp_path / 'one.txt'}")
    app.encrypt_selection()
    runner = app.runner
    assert _pump(app, lambda: list(tmp_path.glob(".one.txt.age.*.part")))
    yield go_on
    go_on.set()
    runner.join(20)


def _is_closed(app) -> bool:
    try:
        return not app.winfo_exists()
    except tk.TclError:
        return True


def _answer(monkeypatch, *answers):
    replies = iter(answers)
    monkeypatch.setattr("memocypher.gui.app.messagebox.askyesno", lambda *a, **k: next(replies))


def test_gui_quits_once_the_run_has_removed_its_unfinished_file(
    app, tmp_path, monkeypatch, held_run
):
    _answer(monkeypatch, False, True)
    app._on_close()
    assert not app.runner.cancelled
    app._on_close()
    assert app.runner.cancelled
    assert not _pump(app, lambda: _is_closed(app), timeout=0.3)
    held_run.set()
    assert _pump(app, lambda: _is_closed(app))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["k.mckey", "one.txt"]


def test_gui_does_not_wait_when_it_is_closed_twice(app, monkeypatch, held_run):
    _answer(monkeypatch, True)
    app._on_close()
    assert not _is_closed(app)
    app._on_close()
    assert _is_closed(app)


def test_the_quit_command_of_macos_closes_the_window_the_same_way(app, monkeypatch, held_run):
    if app._windowingsystem != "aqua":
        pytest.skip("only macOS has this command")
    _answer(monkeypatch, True)
    app.tk.call("::tk::mac::Quit")
    assert app.runner.cancelled


def test_gui_lists_the_other_files_beside_a_damaged_container(app, tmp_path):
    (tmp_path / "budget.csv").write_text("a,b")
    (tmp_path / "damaged.mcz").write_bytes(b"MCYPHER1\x00\x02{\xff")
    app.workspace_dir = tmp_path
    app.refresh()
    details = {
        app.tree.item(i, "text").strip(): app.tree.set(i, "detail") for i in app.tree.get_children()
    }
    assert details == {"budget.csv": "", "damaged.mcz": "unreadable"}


def test_gui_asks_for_the_key_of_a_legacy_container_only(app, tmp_path, monkeypatch):
    key = Fernet.generate_key()
    (tmp_path / "old.key").write_bytes(key)
    (tmp_path / "old.txt.enc").write_bytes(Fernet(key).encrypt(b"payload"))
    (tmp_path / "other.enc").write_bytes(b"Salted__")
    asked = []

    def choose(**options):
        asked.append(options["initialfile"])
        return str(tmp_path / "old.key")

    monkeypatch.setattr("memocypher.gui.app.filedialog.askopenfilename", choose)
    app.workspace_dir = tmp_path
    app.refresh()
    for name in ("other.enc", "old.txt.enc"):
        app.tree.selection_set(f"encrypted::{tmp_path / name}")
        app.decrypt_selection()
        assert _pump(app, lambda: app.runner is None)
    assert len(asked) == 1
    assert (tmp_path / "old.txt").read_bytes() == b"payload"


def test_gui_shows_which_files_have_their_key_at_hand(app, tmp_path, monkeypatch):
    note = tmp_path / "note.txt"
    note.write_text("x")
    ref = keys.generate_keyfile(tmp_path / "k", label="fam\u00edlia")
    lost = crypto.AgeKeyCredential(agefile.HybridKey.generate())
    containers.encrypt_file(note, tmp_path / "ready.age", ref.credential)
    containers.encrypt_file(note, tmp_path / "lost.age", lost)
    app.workspace_dir = tmp_path
    app.refresh()
    rows = {app.tree.item(i, "text").strip(): i for i in app.tree.get_children()}
    assert {name: app.tree.set(i, "detail") for name, i in rows.items()} == {
        "note.txt": "", "ready.age": "key ready", "lost.age": "key missing",
        "k.mckey": f"fam\u00edlia ({ref.key_id[:8]})",
    }

    copied = []
    monkeypatch.setattr(app, "clipboard_append", copied.append)
    for name in ("ready.age", "k.mckey", "lost.age"):
        app.tree.selection_set(rows[name])
        app.copy_key_id()
    assert copied == [ref.key_id] * 2


@pytest.mark.parametrize("start", [lambda: cli.main(["gui", *sys.argv[1:]]), cli.gui_main])
def test_the_window_opens_the_path_on_the_command_line(app, tmp_path, monkeypatch, start):
    def mainloop(window):
        assert _pump(window, lambda: window.ws_var.get() == str(tmp_path.resolve()))
        window.destroy()

    app.destroy()
    monkeypatch.setattr(type(app), "mainloop", mainloop)
    monkeypatch.setattr(sys, "argv", ["memocypher-gui", str(tmp_path)])
    assert start() == 0


def test_gui_selects_the_files_it_is_opened_with(app, tmp_path):
    here, there = tmp_path / "here", tmp_path / "there"
    for folder in (here / "inside", there):
        folder.mkdir(parents=True)
    paths = [here / "one.txt", here / "two.txt", there / "three.txt"]
    for path in paths:
        path.write_text(path.name)

    app.open_paths([*paths, here / "inside", tmp_path / "gone.txt"])
    assert app.ws_var.get() == str(here.resolve())
    assert sorted(path.name for path in app._selected_paths()) == [
        "inside", "one.txt", "three.txt", "two.txt"
    ]
    assert [path.name for path in app.staged] == ["three.txt"]
    assert "gone.txt" in app.toast._label.cget("text")
    assert app.runner is None


def test_gui_decrypts_the_encrypted_file_it_is_opened_with(
    app, tmp_path, monkeypatch, passphrase_credential
):
    note = tmp_path / "note.txt"
    note.write_text("opened with two clicks")
    containers.encrypt_file(note, tmp_path / "note.txt.age", passphrase_credential)
    note.unlink()
    monkeypatch.setattr(dialogs, "ask_passphrase", lambda *a, **k: "correct horse battery staple")

    app.open_paths([tmp_path / "note.txt.age"])
    assert _pump(app, lambda: app.runner is None)
    assert note.read_text() == "opened with two clicks"


def test_gui_decrypts_with_what_the_file_needs(app, tmp_path, monkeypatch, fast_scrypt):
    note = tmp_path / "note.txt"
    note.write_text("opened with two clicks")
    ref = keys.generate_keyfile(tmp_path / "k")
    word = crypto.PassphraseCredential("right", fast_scrypt)
    asked = []
    monkeypatch.setattr(dialogs, "ask_passphrase", lambda *a, **k: asked.append(k) or "right")

    for name, credential, panel, questions in (
        ("by key", ref.credential, "passphrase", 0),
        ("by word", word, "keyfile", 1),
    ):
        containers.encrypt_file(note, tmp_path / f"{name}.txt.age", credential)
        app.cred_segments._select(panel)
        app.open_paths([tmp_path / f"{name}.txt.age"])
        assert _pump(app, lambda: app.runner is None)
        assert (tmp_path / f"{name}.txt").read_text() == "opened with two clicks"
        assert app.cred_segments.value == app.credential_mode == panel
        assert len(asked) == questions


def test_gui_asks_for_the_key_file_that_it_did_not_find(app, tmp_path):
    note = tmp_path / "note.txt"
    note.write_text("x")
    lost = crypto.AgeKeyCredential(agefile.HybridKey.generate())
    containers.encrypt_file(note, tmp_path / "lost.age", lost)
    app.open_paths([tmp_path / "lost.age"])
    assert app.runner is None
    assert app.cred_segments.value == app.credential_mode == "keyfile"
    assert app.toast._label.cget("text") == "Choose a key file first."


def test_gui_asks_for_no_passphrase_when_the_file_cannot_be_read(app, tmp_path, monkeypatch):
    (tmp_path / "text.age").write_text("-----BEGIN AGE ENCRYPTED FILE-----\n")
    monkeypatch.setattr(dialogs, "ask_passphrase", lambda *a, **k: pytest.fail("asked"))
    app.open_paths([tmp_path / "text.age"])
    ((name, status, reason),) = app._outcomes
    assert (name, status) == ("text.age", batch.ItemStatus.SKIPPED)
    assert "armor" in reason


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
