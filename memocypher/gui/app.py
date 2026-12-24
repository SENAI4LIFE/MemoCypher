"""The MemoCypher desktop application."""

from __future__ import annotations

import contextlib
import os
import queue
import sys
import tkinter as tk
import tkinter.font as tkfont
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .. import batch, containers, scanner
from ..batch import (
    BatchFinished,
    BatchRunner,
    ItemFinished,
    ItemProgress,
    ItemStarted,
    ItemStatus,
)
from ..crypto import Credential, PassphraseCredential, format_key_id
from ..errors import KeyFileError, MemocypherError
from ..fsops import CollisionPolicy, is_container_name
from ..keys import (
    KeyStore,
    default_key_roots,
    load_credential,
    load_legacy_fernet_key,
    read_key_ref,
)
from ..scanner import FileEntry, Workspace
from . import dialogs, dnd, icons, language
from .language import tr
from .theme import LG, MD, SM, XL, XS, make_theme
from .widgets import Card, SegmentedControl, Toast

_POLL_MS = 80
_AROUND_THE_WINDOW = 110
"""Height of the title bar, the menu and a taskbar together."""


def launch(paths: Sequence[Path] = ()) -> int:
    """Open the window. ``paths`` is what it opens first: a folder or files."""

    try:
        app = MemocypherApp(paths)
    except tk.TclError as exc:  # pragma: no cover - headless environments
        print(f"memocypher: cannot start the GUI ({exc}).", file=sys.stderr)
        print("Use the command line instead: memocypher --help", file=sys.stderr)
        return 1
    app.mainloop()
    return 0


_BaseRoot = dnd.base_tk_class()


class MemocypherApp(_BaseRoot):  # type: ignore[misc,valid-type]
    def __init__(self, paths: Sequence[Path] = ()) -> None:
        super().__init__()
        self.title("MemoCypher")
        width, height = self.winfo_screenwidth(), self.winfo_screenheight() - _AROUND_THE_WINDOW
        self.minsize(1024, 615)
        self.geometry(
            f"1180x{min(height, 760)}+{max(width - 1180, 0) // 2}+{max(height - 760, 0) // 2}"
        )

        self.language = tk.StringVar(value=language.preferred(self))
        language.use(self, self.language.get())
        self.mode = "dark"
        self.theme = make_theme(self, self.mode)
        self.theme.apply(self)
        self.window_icons = icons.window_icons(self)
        if self.window_icons:
            with contextlib.suppress(tk.TclError):
                self.iconphoto(True, *self.window_icons)

        self.workspace_dir: Path = Path.cwd()
        self.workspace: Workspace | None = None
        self.view_filter = "all"
        self.credential: Credential | None = None
        self.credential_mode = "passphrase"
        self._passphrase_cache: str | None = None
        self._passphrase_proven = False
        self.keyfile_path = tk.StringVar()
        self.keyfile_path.trace_add("write", lambda *_: self._refresh_key_info())
        self.collision_choice = tk.StringVar(value="ask")
        self.delete_after = tk.BooleanVar(value=False)
        self.staged: list[Path] = []
        self.runner: BatchRunner | None = None
        self._row_meta: dict[str, FileEntry | Path] = {}
        self._sort_state: tuple[str, bool] = ("name", False)
        self._outcomes: list[tuple[str, ItemStatus, str]] = []
        self._results_visible = False
        self._batch_total = 1
        self._batch_done_bytes = 0
        self._closing = False

        self._build()
        self._bind_keys()

        self.after(120, self.open_paths, paths)
        self.after(_POLL_MS, self._poll_events)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        if self._windowingsystem == "aqua":
            self.createcommand("::tk::mac::Quit", self._on_close)

    def _build(self) -> None:
        """Fill the window. All of it is made again for other colours or another language."""

        for child in self.winfo_children():
            child.destroy()
        workspace, self.workspace = self.workspace, None
        self.toast = Toast(self, self.theme)
        self._build_menu()
        self._build_toolbar()
        self._build_statusbar()
        self._build_body()
        self.workspace = workspace
        self._populate()

    def _build_menu(self) -> None:
        menubar = tk.Menu(self, borderwidth=0)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label=tr("Open workspace..."), accelerator="Ctrl+O", command=self.choose_workspace)
        file_menu.add_command(label=tr("Add files..."), accelerator="Ctrl+I", command=self.browse_files)
        file_menu.add_command(label=tr("Add folder..."), command=self.browse_folder)
        file_menu.add_command(label=tr("Refresh"), accelerator="F5", command=self.refresh)
        file_menu.add_separator()
        file_menu.add_command(label=tr("Quit"), accelerator="Ctrl+Q", command=self._on_close)
        menubar.add_cascade(label=tr("File"), menu=file_menu)

        keys_menu = tk.Menu(menubar, tearoff=0)
        keys_menu.add_command(label=tr("Generate key file..."), accelerator="Ctrl+G", command=self.generate_key)
        keys_menu.add_command(label=tr("Copy key id of selection"), command=self.copy_key_id)
        keys_menu.add_command(label=tr("Identify key for selection"), command=self.identify_selection)
        menubar.add_cascade(label=tr("Keys"), menu=keys_menu)

        view_menu = tk.Menu(menubar, tearoff=0)
        view_menu.add_command(label=tr("Toggle light / dark"), command=self.toggle_mode)
        language_menu = tk.Menu(view_menu, tearoff=0)
        for code, name in language.LANGUAGES.items():
            language_menu.add_radiobutton(
                label=name, value=code, variable=self.language, command=self._change_language
            )
        view_menu.add_cascade(label=tr("Language"), menu=language_menu)
        menubar.add_cascade(label=tr("View"), menu=view_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label=tr("Project page"), command=lambda: webbrowser.open("https://github.com/SENAI4LIFE/MemoCypher"))
        help_menu.add_command(label=tr("About"), command=lambda: dialogs.show_about(self, self.theme))
        menubar.add_cascade(label=tr("Help"), menu=help_menu)
        self.config(menu=menubar)

    def _change_language(self) -> None:
        """Switch at once, or at the next start if a run is going on."""

        language.remember(self.language.get())
        if not self._busy():
            language.use(self, self.language.get())
            self._build()

    def _build_toolbar(self) -> None:
        bar = ttk.Frame(self, padding=(LG, MD, LG, SM))
        bar.pack(fill="x")
        self.brand_glyph = icons.brand_glyph(self, self.theme.h1)
        if self.brand_glyph is not None:
            ttk.Label(bar, image=self.brand_glyph).pack(side="left", padx=(0, SM))
        ttk.Label(bar, text="MemoCypher", style="H1.TLabel").pack(side="left")

        right = ttk.Frame(bar)
        right.pack(side="right")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._populate())
        search = ttk.Entry(right, textvariable=self.search_var, width=26)
        search.pack(side="left")
        _placeholder(search, tr("Search files..."))
        self.search_entry = search
        ttk.Button(right, text=tr("Clear"), style="Ghost.TButton", command=lambda: self.search_var.set("")).pack(side="left", padx=(XS, 0))

        wsrow = ttk.Frame(self, padding=(LG, 0, LG, SM))
        wsrow.pack(fill="x")
        ttk.Label(wsrow, text=tr("Workspace"), style="Muted.TLabel").pack(side="left", padx=(0, SM))
        self.ws_var = tk.StringVar(value=str(self.workspace_dir))
        entry = ttk.Entry(wsrow, textvariable=self.ws_var)
        entry.pack(side="left", fill="x", expand=True)
        entry.bind("<Return>", lambda _e: self._set_workspace_from_entry())
        ttk.Button(wsrow, text=tr("Open"), style="Ghost.TButton", command=self.choose_workspace).pack(side="left", padx=(SM, 0))
        ttk.Button(wsrow, text=tr("Refresh"), style="Ghost.TButton", command=self.refresh).pack(side="left", padx=(XS, 0))

    def _build_body(self) -> None:
        body = ttk.Frame(self, padding=(LG, 0, LG, 0))
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)

        filters = ttk.Frame(body)
        filters.grid(row=0, column=0, sticky="ew", pady=(0, SM))
        self.segments = SegmentedControl(
            filters,
            self.theme,
            [("all", tr("All")), ("plaintext", tr("Plaintext")), ("encrypted", tr("Encrypted")), ("keyfile", tr("Keys"))],
            command=self._on_filter,
            initial=self.view_filter,
        )
        self.segments.pack(side="left")
        self.count_label = ttk.Label(filters, text="", style="Muted.TLabel")
        self.count_label.pack(side="right")

        list_wrap = ttk.Frame(body, style="Card.TFrame")
        list_wrap.grid(row=1, column=0, sticky="nsew")
        list_wrap.rowconfigure(0, weight=1)
        list_wrap.columnconfigure(0, weight=1)

        columns = ("type", "size", "detail", "modified")
        tree = ttk.Treeview(list_wrap, columns=columns, selectmode="extended")
        tree.heading("#0", text=tr("Name"), command=lambda: self._sort_by("name"))
        tree.heading("type", text=tr("Type"), command=lambda: self._sort_by("type"))
        tree.heading("size", text=tr("Size"), command=lambda: self._sort_by("size"))
        tree.heading("detail", text=tr("Status"))
        tree.heading("modified", text=tr("Modified"), command=lambda: self._sort_by("modified"))
        kinds = (*self._kind_words().values(), tr("staged"), tr("staged folder"))
        tree.column("#0", width=140, minwidth=140, stretch=True)
        tree.column("type", width=self._fitting(tr("Type"), *kinds), anchor="center", stretch=False)
        tree.column("size", width=self._fitting(tr("Size"), "1000.0 KB"), anchor="e", stretch=False)
        tree.column("detail", width=150, minwidth=90, stretch=False)
        date = self._fitting(tr("Modified"), "0000-00-00 00:00")
        tree.column("modified", width=date, anchor="center", stretch=False)
        vsb = ttk.Scrollbar(list_wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        self.tree = tree

        for tag, color in (
            ("plaintext", self.theme.c("plain")),
            ("encrypted", self.theme.c("encrypted")),
            ("keyfile", self.theme.c("key")),
            ("folder", self.theme.c("muted")),
            ("staged", self.theme.c("accent")),
            ("bad", self.theme.c("danger")),
        ):
            tree.tag_configure(tag, foreground=color)

        tree.bind("<Double-1>", self._on_row_activate)
        tree.bind("<Return>", self._on_row_activate)
        tree.bind("<<TreeviewSelect>>", lambda _e: self._sync_action_state())
        tree.bind("<Button-3>", self._show_context_menu)
        if sys.platform == "darwin":
            tree.bind("<Button-2>", self._show_context_menu)
        dnd.register_drop_target(tree, self._on_drop)

        self._build_actions(body)
        self._build_results(body)

    def _fitting(self, heading: str, *texts: str) -> int:
        """The width of a column that shows its heading and each of ``texts`` in full."""

        bold = tkfont.Font(self, self.theme.heading)
        plain = tkfont.Font(self, self.theme.font())
        return max(bold.measure(heading) + XL, max(map(plain.measure, texts)) + MD)

    def _build_actions(self, body: ttk.Frame) -> None:
        col = ttk.Frame(body, padding=(LG, 0, 0, 0))
        col.grid(row=0, column=1, rowspan=3, sticky="ns")
        self.actions = col

        cred = Card(col, self.theme, tr("Credential"), self.theme.c("accent"))
        cred.pack(fill="x", pady=(0, SM))
        self.cred_segments = SegmentedControl(
            cred.body,
            self.theme,
            [("passphrase", tr("Passphrase")), ("keyfile", tr("Key file"))],
            command=self._on_cred_mode,
            initial=self.credential_mode,
        )
        self.cred_segments.pack(anchor="w", pady=(0, SM))

        self.pass_frame = ttk.Frame(cred.body, style="Card.TFrame")
        self.cred_status = ttk.Label(self.pass_frame, style="CardMuted.TLabel")
        self.cred_status.pack(side="left")
        self._show_passphrase_state()
        ttk.Button(self.pass_frame, text=tr("Set..."), style="Ghost.TButton", command=self.set_passphrase).pack(side="right")

        self.key_frame = ttk.Frame(cred.body, style="Card.TFrame")
        krow = ttk.Frame(self.key_frame, style="Card.TFrame")
        krow.pack(fill="x")
        ttk.Entry(krow, textvariable=self.keyfile_path).pack(side="left", fill="x", expand=True)
        ttk.Button(krow, text="...", style="Ghost.TButton", width=3, command=self.browse_keyfile).pack(side="left", padx=(XS, 0))
        info = ttk.Frame(self.key_frame, style="Card.TFrame")
        info.pack(fill="x", pady=(XS, 0))
        ttk.Button(info, text=tr("New..."), style="Ghost.TButton", command=self.generate_key).pack(side="right", anchor="n")
        self.key_info = ttk.Label(info, style="CardMuted.TLabel", wraplength=170)
        self.key_info.pack(side="left")
        self._refresh_key_info()
        self._on_cred_mode(self.credential_mode)

        act = Card(col, self.theme)
        act.pack(fill="x", pady=(0, SM))
        self.encrypt_btn = ttk.Button(act.body, text=tr("Encrypt selection"), style="Accent.TButton", command=self.encrypt_selection)
        self.encrypt_btn.pack(fill="x")
        self.decrypt_btn = ttk.Button(act.body, text=tr("Decrypt selection"), style="Accent.TButton", command=self.decrypt_selection)
        self.decrypt_btn.pack(fill="x", pady=SM)
        ttk.Label(act.body, text=tr("Each file becomes an .age file; a folder becomes one .zip.age file."), style="CardMuted.TLabel", wraplength=250).pack(anchor="w")

        opt = Card(col, self.theme)
        opt.pack(fill="x")
        ttk.Label(opt.body, text=tr("If the output exists"), style="CardMuted.TLabel").pack(anchor="w")
        choices = {
            "ask": tr("Ask"),
            "rename": tr("Keep both"),
            "overwrite": tr("Replace"),
            "skip": tr("Skip"),
            "error": tr("Report an error"),
        }
        box = ttk.Combobox(opt.body, values=list(choices.values()), state="readonly")
        box.set(choices[self.collision_choice.get()])
        box.bind(
            "<<ComboboxSelected>>",
            lambda _e: self.collision_choice.set(list(choices)[box.current()]),
        )
        box.pack(fill="x", pady=(XS, SM))
        ttk.Checkbutton(
            opt.body,
            text=tr("Delete each source after success"),
            variable=self.delete_after,
            style="Card.TCheckbutton",
        ).pack(anchor="w")

    def _build_results(self, body: ttk.Frame) -> None:
        self.results_wrap = ttk.Frame(body, style="Card.TFrame", padding=SM)
        self.results_wrap.grid(row=2, column=0, sticky="ew", pady=(SM, 0))
        head = ttk.Frame(self.results_wrap, style="Card.TFrame")
        head.pack(fill="x")
        ttk.Label(head, text=tr("Results").upper(), style="CardHead.TLabel").pack(side="left")
        ttk.Button(head, text=tr("Hide"), style="Ghost.TButton", command=self._toggle_results).pack(side="right")
        cols = ("result", "detail")
        self.results = ttk.Treeview(self.results_wrap, columns=cols, show="tree headings", height=5)
        self.results.heading("#0", text=tr("File"))
        self.results.heading("result", text=tr("Result"))
        self.results.heading("detail", text=tr("Detail"))
        states = (tr("ok"), tr("failed"), tr("skipped"), tr("cancelled"))
        self.results.column("#0", width=240)
        self.results.column("result", width=self._fitting(tr("Result"), *states), anchor="center", stretch=False)
        self.results.column("detail", width=300)
        self.results.pack(fill="x", pady=(SM, 0))
        self.results.bind("<<TreeviewSelect>>", self._show_whole_reason)
        for tag, color in (("ok", self.theme.c("success")), ("failed", self.theme.c("danger")), ("skipped", self.theme.c("muted"))):
            self.results.tag_configure(tag, foreground=color)
        for outcome in self._outcomes:
            self._show_outcome(*outcome)
        if not self._results_visible:
            self.results_wrap.grid_remove()

    def _build_statusbar(self) -> None:
        bar = ttk.Frame(self, padding=(LG, SM))
        bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value=tr("Ready"))
        ttk.Label(bar, textvariable=self.status_var, style="Muted.TLabel").pack(side="left")
        self.cancel_btn = ttk.Button(bar, text=tr("Cancel"), style="Danger.TButton", command=self._cancel_batch)
        self.progress = ttk.Progressbar(bar, mode="determinate", length=240)
        self.results_toggle = ttk.Button(bar, text=tr("Results"), style="Ghost.TButton", command=self._toggle_results)
        self.results_toggle.pack(side="right")

    def _bind_keys(self) -> None:
        self.bind("<Control-o>", lambda _e: self.choose_workspace())
        self.bind("<Control-i>", lambda _e: self.browse_files())
        self.bind("<Control-q>", lambda _e: self._on_close())
        self.bind("<F5>", lambda _e: self.refresh())
        self.bind("<Control-r>", lambda _e: self.refresh())
        self.bind("<Control-f>", lambda _e: self.search_entry.focus_set())
        self.bind("<Control-e>", lambda _e: self.encrypt_selection())
        self.bind("<Control-d>", lambda _e: self.decrypt_selection())
        self.bind("<Control-g>", lambda _e: self.generate_key())
        self.bind("<Delete>", lambda _e: self._unstage_selection())

    def choose_workspace(self) -> None:
        chosen = filedialog.askdirectory(initialdir=str(self.workspace_dir), parent=self)
        if chosen:
            self.workspace_dir = Path(chosen)
            self.ws_var.set(chosen)
            self.staged.clear()
            self.refresh()

    def _set_workspace_from_entry(self) -> None:
        candidate = Path(self.ws_var.get()).expanduser()
        if candidate.is_dir():
            self.workspace_dir = candidate
            self.refresh()
        else:
            self.toast.show(tr("That path is not a folder."), "error")

    def open_paths(self, paths: Sequence[Path]) -> None:
        """Make a folder the workspace, or select files in the folder of the first one.

        Files that the list does not show there are added to it. Encrypted files
        are decrypted at once, as with a double click on them in the list.
        """

        missing = [path for path in paths if not os.path.exists(path)]
        found = [path.parent.resolve() / path.name for path in paths if path not in missing]
        if len(found) == 1 and found[0].is_dir():
            self.workspace_dir = found.pop()
        elif found:
            self.workspace_dir = found[0].parent
        self.refresh()
        if missing:
            self.toast.show(tr("File does not exist: {path}", path=missing[0]), "error")
        listed = {
            meta.path: iid for iid, meta in self._row_meta.items() if isinstance(meta, FileEntry)
        }
        self.staged += [path for path in found if path not in listed]
        self._populate()
        rows = [listed.get(path, f"staged::{path}") for path in found]
        rows = [row for row in rows if self.tree.exists(row)]
        if not rows:
            return
        self.tree.selection_set(rows)
        self.tree.see(rows[0])
        self.tree.focus(rows[0])
        self.tree.focus_set()
        if all(map(is_container_name, found)):
            self.decrypt_selection()

    def refresh(self) -> None:
        try:
            self.workspace = scanner.scan(
                self.workspace_dir, key_search_roots=default_key_roots()
            )
        except MemocypherError as exc:
            self.toast.show(tr(exc.message), "error")
            return
        self.ws_var.set(str(self.workspace.root))
        self._populate()
        if self.workspace.truncated:
            self.toast.show(tr("Listing truncated - very large folder."), "warning")

    def _on_filter(self, value: str) -> None:
        self.view_filter = value
        self._populate()

    def _sort_by(self, key: str) -> None:
        col, reverse = self._sort_state
        self._sort_state = (key, not reverse if col == key else False)
        self._populate()

    def _populate(self) -> None:
        if self.workspace is None:
            return
        tree = self.tree
        tree.delete(*tree.get_children())
        self._row_meta.clear()

        query = self.search_var.get().strip().lower()
        if query == tr("Search files...").lower():
            query = ""
        ws = self.workspace.filter(query) if query else self.workspace

        buckets: list[tuple[str, list]] = []
        if self.view_filter in ("all", "plaintext"):
            buckets.append(("folder", ws.folders))
            buckets.append(("plaintext", ws.plaintext))
        if self.view_filter in ("all", "encrypted"):
            buckets.append(("encrypted", ws.encrypted))
        if self.view_filter in ("all", "keyfile"):
            buckets.append(("keyfile", ws.keyfiles))

        for path in self.staged:
            if query and query not in path.name.lower():
                continue
            iid = f"staged::{path}"
            is_dir = path.is_dir()
            tree.insert(
                "", "end", iid=iid, text=f"  {path.name}",
                values=(
                    tr("staged folder") if is_dir else tr("staged"),
                    "" if is_dir else _human_size(_safe_size(path)),
                    str(path.parent),
                    "",
                ),
                tags=("staged",),
            )
            self._row_meta[iid] = path

        key, reverse = self._sort_state
        kinds = self._kind_words()
        for kind, entries in buckets:
            for entry in _sorted_entries(entries, key, reverse):
                iid = f"{kind}::{entry.path}"
                is_folder = kind == "folder"
                tree.insert(
                    "", "end", iid=iid, text=f"  {entry.name}",
                    values=(
                        kinds[kind],
                        "" if is_folder else _human_size(entry.size),
                        self._detail_for(entry, kind),
                        entry.modified_str,
                    ),
                    tags=(("bad",) if entry.container_error else (kind,)),
                )
                self._row_meta[iid] = entry

        shown = len(self._row_meta)
        total = len(ws.plaintext) + len(ws.encrypted) + len(ws.keyfiles) + len(ws.folders)
        self.count_label.configure(
            text=tr("{shown} shown / {total} in workspace", shown=shown, total=total)
        )
        self._sync_action_state()

    @staticmethod
    def _kind_words() -> dict[str, str]:
        return {
            "folder": tr("folder"),
            "plaintext": tr("plaintext"),
            "encrypted": tr("encrypted"),
            "keyfile": tr("key"),
        }

    def _detail_for(self, entry: FileEntry, kind: str) -> str:
        if kind == "folder":
            return tr("{count} item(s)", count=entry.child_count)
        if kind == "encrypted":
            if entry.container_error:
                return tr("unreadable")
            if entry.container is None:
                return tr("legacy")
            if entry.container.is_passphrase:
                return tr("passphrase")
            return tr("key ready") if entry.keys else tr("key missing")
        if kind == "keyfile":
            (ref,) = entry.keys
            if ref.error:
                return tr("invalid")
            if ref.key_id:
                short = ref.key_id[:8]
                return f"{ref.label} ({short})" if ref.label else short
            return tr("legacy key")
        return ""

    def _selection(self) -> list[FileEntry | Path]:
        return [self._row_meta[iid] for iid in self.tree.selection() if iid in self._row_meta]

    def _selected_paths(self, *, kinds: tuple[str, ...] | None = None) -> list[Path]:
        out: list[Path] = []
        for iid in self.tree.selection():
            meta = self._row_meta.get(iid)
            if meta is None:
                continue
            if isinstance(meta, Path):
                out.append(meta)
            elif kinds is None or meta.kind in kinds:
                out.append(meta.path)
        return out

    def _sync_action_state(self) -> None:
        paths = self._selected_paths()
        has_enc = any(is_container_name(p) for p in paths)
        self.encrypt_btn.state(["!disabled"] if paths or self.staged else ["disabled"])
        self.decrypt_btn.state(["!disabled"] if has_enc else ["disabled"])

    def _on_cred_mode(self, mode: str) -> None:
        self.credential_mode = mode
        self.credential = None
        if mode == "passphrase":
            self.key_frame.pack_forget()
            self.pass_frame.pack(fill="x")
        else:
            self.pass_frame.pack_forget()
            self.key_frame.pack(fill="x")

    def set_passphrase(self) -> None:
        value = dialogs.ask_passphrase(self, self.theme, confirm=True, title=tr("Set passphrase"))
        if value:
            self._passphrase_cache = value
            self._passphrase_proven = True
            self._show_passphrase_state()

    def _show_passphrase_state(self) -> None:
        if self._passphrase_cache is None:
            self.cred_status.configure(text=tr("Not set"), foreground="")
        else:
            color = self.theme.c("success")
            self.cred_status.configure(text=tr("Passphrase set"), foreground=color)

    def browse_keyfile(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self,
            initialdir=str(self.workspace_dir),
            filetypes=[(tr("MemoCypher key"), "*.mckey"), (tr("Legacy key"), "*.key"), (tr("All files"), "*.*")],
        )
        if chosen:
            self.keyfile_path.set(chosen)

    def _refresh_key_info(self) -> None:
        path = self.keyfile_path.get().strip()
        if not path:
            self.key_info.configure(text=tr("No key file selected"), foreground=self.theme.c("muted"))
            return
        ref = read_key_ref(Path(path))
        if ref.error:
            text = tr("Invalid: {reason}", reason=ref.error)
            self.key_info.configure(text=text, foreground=self.theme.c("danger"))
        elif ref.key_id:
            text = f"id {format_key_id(ref.key_id)}"
            if ref.label:
                text += f"\n{ref.label}"
            self.key_info.configure(text=text, foreground=self.theme.c("muted"))
        else:
            text = tr("Legacy Fernet key (decrypt only)")
            self.key_info.configure(text=text, foreground=self.theme.c("warning"))

    def _credential_that_opens(self, headers: list[containers.Header]) -> Credential | None:
        """Return what the containers need, even if the panel is set to the other kind.

        A key file that was found and fits is used without a question. If there
        is none, the panel changes to key files, for the user to choose one. The
        panel decides when some containers need a passphrase and others a key.
        """

        needed = {header.cred for header in headers}
        mode = needed.pop() if len(needed) == 1 else self.credential_mode
        if mode == "keyfile":
            refs = [read_key_ref(Path(self.keyfile_path.get().strip()))]
            refs += self.workspace.key_refs if self.workspace else []
            for ref in refs:
                if any(map(ref.opens, headers)):
                    return ref.credential
            self.cred_segments.set(mode)
            self._on_cred_mode(mode)
        return self._resolve_credential(mode, for_encrypt=False)

    def _resolve_credential(self, mode: str, *, for_encrypt: bool) -> Credential | None:
        """Return the credential of the panel, asking for a passphrase when needed.

        A passphrase typed once, to decrypt, may be mistyped. Until a file has
        accepted it, nothing is encrypted with it: it is asked for again, twice.
        """

        if mode == "keyfile":
            path = self.keyfile_path.get().strip()
            if not path:
                self.toast.show(tr("Choose a key file first."), "error")
                return None
            try:
                return load_credential(Path(path))
            except KeyFileError as exc:
                self.toast.show(tr(exc.message), "error")
                return None
        if self._passphrase_cache is None or (for_encrypt and not self._passphrase_proven):
            value = dialogs.ask_passphrase(self, self.theme, confirm=for_encrypt)
            if not value:
                return None
            self._passphrase_cache = value
            self._passphrase_proven = for_encrypt
            self._show_passphrase_state()
        return PassphraseCredential(self._passphrase_cache)

    def _gather_encrypt_targets(self) -> list[Path]:
        targets: list[Path] = list(self.staged)
        for meta in self._selection():
            path = meta if isinstance(meta, Path) else meta.path
            kind = None if isinstance(meta, Path) else meta.kind
            if kind in (None, "plaintext", "folder") and path not in targets:
                targets.append(path)
        return [p for p in targets if not is_container_name(p)]

    def encrypt_selection(self) -> None:
        if self._busy():
            return
        targets = self._gather_encrypt_targets()
        if not targets:
            self.toast.show(tr("Select one or more plaintext files or folders."), "warning")
            return
        folders = [p for p in targets if p.is_dir()]
        if folders and not messagebox.askyesno(
            tr("Encrypt folders"),
            tr(
                "{count} folder(s) will each be packed into a single "
                "encrypted zip file. The original folders are kept.\n\nContinue?",
                count=len(folders),
            ),
            parent=self,
        ):
            return
        credential = self._resolve_credential(self.credential_mode, for_encrypt=True)
        if credential is None:
            return

        def planner(policy):
            return batch.plan_encrypt(
                targets, credential, collision=policy, delete_source=self.delete_after.get()
            )

        policy = self._decide_policy(planner)
        if policy is None:
            return
        jobs, skipped = planner(policy)
        self._start_batch(jobs, skipped, tr("Encrypting {count} file(s)...", count=len(jobs)))

    def decrypt_selection(self) -> None:
        if self._busy():
            return
        targets = [p for p in self._selected_paths() if is_container_name(p)]
        targets += [p for p in self.staged if is_container_name(p)]
        targets = list(dict.fromkeys(targets))
        if not targets:
            self.toast.show(tr("Select one or more encrypted files."), "warning")
            return

        legacy_targets = [p for p in targets if containers.is_legacy(p)]
        headers = []
        for path in targets:
            with contextlib.suppress(MemocypherError, OSError):
                headers.append(containers.read_header(path))

        credential = None
        if headers:
            credential = self._credential_that_opens(headers)
            if credential is None:
                return

        legacy_key = None
        if legacy_targets:
            legacy_key = self._ask_legacy_key(legacy_targets[0])
            if legacy_key is None:
                return

        def planner(p):
            return batch.plan_decrypt(
                targets, credential, collision=p,
                delete_source=self.delete_after.get(), legacy_key=legacy_key,
            )

        policy = self._decide_policy(planner)
        if policy is None:
            return
        jobs, skipped = planner(policy)
        self._start_batch(jobs, skipped, tr("Decrypting {count} file(s)...", count=len(jobs)))

    def _ask_legacy_key(self, sample: Path) -> bytes | None:
        sibling = sample.with_suffix(".key")
        chosen = filedialog.askopenfilename(
            parent=self, title=tr("Select the legacy .key file"),
            initialdir=str(sample.parent),
            initialfile=sibling.name if sibling.exists() else "",
            filetypes=[(tr("Legacy key"), "*.key"), (tr("All files"), "*.*")],
        )
        if not chosen:
            return None
        try:
            return load_legacy_fernet_key(Path(chosen))
        except OSError as exc:
            self.toast.show(tr("Could not read key: {error}", error=exc), "error")
            return None

    def _decide_policy(self, planner) -> CollisionPolicy | None:
        choice = self.collision_choice.get()
        if choice != "ask":
            return CollisionPolicy(choice)
        _, skipped = planner(CollisionPolicy.ERROR)
        clashes = [s.path.name for s in skipped if s.collision]
        if not clashes:
            return CollisionPolicy.ERROR
        return dialogs.ask_collision_policy(self, self.theme, clashes)

    def _busy(self) -> bool:
        if self.runner and self.runner.is_alive():
            self.toast.show(tr("An operation is already running."), "warning")
            return True
        return False

    def _start_batch(self, jobs, skipped, status: str) -> None:
        if not jobs:
            if skipped:
                self._clear_results()
                self._report_skipped(skipped)
                text = tr("Nothing to do - {count} skipped.", count=len(skipped))
                self.toast.show(text, "warning")
            else:
                self.toast.show(tr("Nothing to do."), "info")
            return
        self._batch_total = max(sum(j.total_bytes for j in jobs), 1)
        self._batch_done_bytes = 0
        self._clear_results()
        self.progress.configure(value=0, maximum=100)
        self.progress.pack(side="right", padx=(SM, SM))
        self.cancel_btn.pack(side="right", padx=(SM, 0))
        self.status_var.set(status)
        self.encrypt_btn.state(["disabled"])
        self.decrypt_btn.state(["disabled"])
        self.runner = BatchRunner(jobs, skipped=skipped)
        self.runner.start()

    def _cancel_batch(self) -> None:
        if self.runner:
            self.runner.cancel()
            self.status_var.set(tr("Cancelling..."))

    def _poll_events(self) -> None:
        runner = self.runner
        if self._closing and not (runner and runner.is_alive()):
            self.destroy()
            return
        if runner is not None:
            try:
                while True:
                    event = runner.events.get_nowait()
                    self._handle_event(event)
            except queue.Empty:
                pass
        self.after(_POLL_MS, self._poll_events)

    def _handle_event(self, event) -> None:
        if isinstance(event, ItemStarted):
            self.status_var.set(tr("Working on {name}", name=event.job.src.name))
        elif isinstance(event, ItemProgress):
            done = self._batch_done_bytes + min(event.done_bytes, event.total_bytes or event.done_bytes)
            self.progress.configure(value=min(100.0, done / self._batch_total * 100))
        elif isinstance(event, ItemFinished):
            self._batch_done_bytes += event.job.total_bytes
            name = f"{event.job.src.name}  ->  {event.job.dst.name}"
            self._report(name, event.result.status, event.result.message)
        elif isinstance(event, BatchFinished):
            self._finish_batch(event.summary)

    def _finish_batch(self, summary) -> None:
        self.progress.pack_forget()
        self.cancel_btn.pack_forget()
        self._report_skipped(summary.skipped)
        msg = tr(
            "{done} done, {failed} failed, {skipped} skipped",
            done=summary.ok_count, failed=summary.failed_count, skipped=summary.skipped_count,
        )
        self.status_var.set(msg)
        kind = "success" if summary.success and not summary.skipped else ("error" if summary.failed_count else "warning")
        self.toast.show(msg, kind)
        tried = [r for r in summary.results if isinstance(r.job.credential, PassphraseCredential)]
        if any(r.ok for r in tried):
            self._passphrase_proven = True
        if any(r.wrong_credential for r in tried):
            self._passphrase_cache = None
            self._show_passphrase_state()
        self.staged.clear()
        self.runner = None
        self.refresh()

    def _report(self, name: str, status: ItemStatus, reason: str) -> None:
        """Add a line to the results, and keep it for a window that is made again."""

        self._outcomes.append((name, status, reason))
        self._show_outcome(name, status, reason)

    def _report_skipped(self, skipped) -> None:
        for skip in skipped:
            self._report(skip.path.name, ItemStatus.SKIPPED, skip.reason)

    def _show_outcome(self, name: str, status: ItemStatus, reason: str) -> None:
        word, tag = {
            ItemStatus.OK: (tr("ok"), "ok"),
            ItemStatus.FAILED: (tr("failed"), "failed"),
            ItemStatus.SKIPPED: (tr("skipped"), "skipped"),
            ItemStatus.CANCELLED: (tr("cancelled"), "skipped"),
        }[status]
        self.results.insert("", "end", text=f"  {name}", values=(word, tr(reason)), tags=(tag,))

    def _show_whole_reason(self, _event=None) -> None:
        """Put the reason of the selected line in the status bar, where it is not cut."""

        for row in self.results.selection():
            self.status_var.set(self.results.set(row, "detail"))

    def _clear_results(self) -> None:
        """Empty the list of results for a new run, and bring it into view."""

        self._outcomes.clear()
        self.results.delete(*self.results.get_children())
        if not self._results_visible:
            self._toggle_results()

    def _toggle_results(self) -> None:
        self._results_visible = not self._results_visible
        if self._results_visible:
            self.results_wrap.grid()
        else:
            self.results_wrap.grid_remove()

    def generate_key(self) -> None:
        ref = dialogs.generate_key_dialog(self, self.theme, self.workspace_dir)
        if ref:
            key_id = format_key_id(ref.key_id or "")
            self.toast.show(tr("Key file created - id {key_id}", key_id=key_id), "success")
            if self.credential_mode == "keyfile":
                self.keyfile_path.set(str(ref.path))
            self.refresh()

    def copy_key_id(self) -> None:
        for meta in self._selection():
            if isinstance(meta, FileEntry) and meta.key_id:
                self.clipboard_clear()
                self.clipboard_append(meta.key_id)
                key_id = format_key_id(meta.key_id)
                self.toast.show(tr("Copied key id {key_id}", key_id=key_id), "success")
                return
        self.toast.show(tr("Select an encrypted file or key with an id."), "warning")

    def identify_selection(self) -> None:
        entries = [m for m in self._selection() if isinstance(m, FileEntry) and m.kind == "encrypted"]
        if not entries:
            self.toast.show(tr("Select an encrypted file."), "warning")
            return
        store = KeyStore()
        store.add_root(self.workspace_dir, recursive=True)
        for extra in default_key_roots():
            store.add_root(extra, recursive=False)
        store.scan()
        lines = [f"{entry.name}: {self._describe_key(entry, store)}" for entry in entries]
        messagebox.showinfo(tr("Identify key"), "\n\n".join(lines), parent=self)

    @staticmethod
    def _describe_key(entry: FileEntry, store: KeyStore) -> str:
        if entry.container_error:
            return tr(entry.container_error)
        if entry.container is None:
            return tr("legacy container, decrypt with its .key")
        if entry.container.is_passphrase:
            return tr("needs its passphrase")
        matches = store.match(entry.container)
        if matches:
            return ", ".join(str(m.path) for m in matches)
        if entry.container.key_id:
            key_id = format_key_id(entry.container.key_id)
            return tr("no key file found for id {key_id}", key_id=key_id)
        return tr("no key file found that opens it")

    def browse_files(self) -> None:
        chosen = filedialog.askopenfilenames(parent=self, initialdir=str(self.workspace_dir))
        self._stage_paths(Path(p) for p in chosen)

    def browse_folder(self) -> None:
        chosen = filedialog.askdirectory(parent=self, initialdir=str(self.workspace_dir))
        if chosen:
            self._stage_paths([Path(chosen)])

    def _stage_paths(self, paths) -> None:
        added = 0
        for path in paths:
            if path not in self.staged:
                self.staged.append(path)
                added += 1
        if added:
            self._populate()
            text = tr("Added {count} item(s) to the working set.", count=added)
            self.toast.show(text, "info")

    def _on_drop(self, paths: list[str]) -> None:
        added = 0
        for raw in paths:
            path = Path(raw)
            if (path.is_file() or path.is_dir()) and path not in self.staged:
                self.staged.append(path)
                added += 1
        if added:
            self._populate()
            text = tr("Added {count} item(s). Folders encrypt as one archive.", count=added)
            self.toast.show(text, "info")

    def _unstage_selection(self) -> None:
        removed = 0
        for iid in self.tree.selection():
            meta = self._row_meta.get(iid)
            if isinstance(meta, Path) and meta in self.staged:
                self.staged.remove(meta)
                removed += 1
        if removed:
            self._populate()

    def _on_row_activate(self, _event=None) -> None:
        paths = self._selected_paths()
        if paths and all(is_container_name(p) for p in paths):
            self.decrypt_selection()
        elif paths:
            self.encrypt_selection()

    def _show_context_menu(self, event) -> None:
        row = self.tree.identify_row(event.y)
        if row and row not in self.tree.selection():
            self.tree.selection_set(row)
        menu = tk.Menu(self, tearoff=0)
        paths = self._selected_paths()
        if paths and all(is_container_name(p) for p in paths):
            menu.add_command(label=tr("Decrypt"), command=self.decrypt_selection)
            menu.add_command(label=tr("Identify key"), command=self.identify_selection)
        elif paths:
            menu.add_command(label=tr("Encrypt"), command=self.encrypt_selection)
        menu.add_command(label=tr("Copy key id"), command=self.copy_key_id)
        menu.add_separator()
        menu.add_command(label=tr("Reveal in file manager"), command=self._reveal_selection)
        if any(isinstance(self._row_meta.get(i), Path) for i in self.tree.selection()):
            menu.add_command(label=tr("Remove from working set"), command=self._unstage_selection)
        menu.add_command(label=tr("Refresh"), command=self.refresh)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _reveal_selection(self) -> None:
        paths = self._selected_paths()
        if not paths:
            return
        target = paths[0].parent
        try:
            if sys.platform.startswith("win"):
                os.startfile(target)  # noqa: S606
            elif sys.platform == "darwin":
                import subprocess
                subprocess.run(["open", str(target)], check=False)
            else:
                import subprocess
                subprocess.run(["xdg-open", str(target)], check=False)
        except OSError as exc:
            self.toast.show(str(exc), "error")

    def toggle_mode(self) -> None:
        if self._busy():
            return
        self.mode = "light" if self.mode == "dark" else "dark"
        self.theme = make_theme(self, self.mode)
        self.theme.apply(self)
        self._build()

    def _on_close(self) -> None:
        """Close the window, after a running batch has removed its unfinished file.

        A cancelled batch stops within a megabyte. Only a drive that does not
        answer can hold it up, so closing the window again does not wait.
        """

        if self._closing or not (self.runner and self.runner.is_alive()):
            self.destroy()
            return
        question = tr("An operation is running. Stop it and quit?")
        if messagebox.askyesno(tr("Quit"), question, parent=self):
            self._closing = True
            self._cancel_batch()


def _sorted_entries(entries: list[FileEntry], key: str, reverse: bool) -> list[FileEntry]:
    keyers = {
        "name": lambda e: e.name.lower(),
        "type": lambda e: e.kind,
        "size": lambda e: e.size,
        "modified": lambda e: e.modified,
    }
    return sorted(entries, key=keyers.get(key, keyers["name"]), reverse=reverse)


def _human_size(size: int) -> str:
    step = 1024.0
    if size < step:
        return f"{size} B"
    for unit in ("KB", "MB", "GB", "TB", "PB"):
        size /= step
        if size < step or unit == "PB":
            break
    return f"{size:.1f} {unit}".replace(".", tr("."))


def _safe_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _placeholder(entry: ttk.Entry, text: str) -> None:
    entry.insert(0, text)

    def clear(_e):
        if entry.get() == text:
            entry.delete(0, "end")

    def restore(_e):
        if not entry.get():
            entry.insert(0, text)

    entry.bind("<FocusIn>", clear)
    entry.bind("<FocusOut>", restore)
