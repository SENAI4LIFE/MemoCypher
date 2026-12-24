"""The language of the window: English or Brazilian Portuguese.

The code words every text in English and passes it through :func:`tr`, which
looks up the translation in :mod:`memocypher.gui.portuguese`. The window starts
in the language of the system, unless the user chose one in the menu.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import locale
import sys
import tkinter as tk
from pathlib import Path

from .. import fsops
from ..messages import Message
from .portuguese import TEXTS

LANGUAGES = {"en": "English", "pt": "Português (Brasil)"}

_translations: dict[str, str] = {}


def tr(text: str, **values: object) -> str:
    """``text`` in the language of the window, with ``values`` for its braces.

    A :class:`Message` brings values of its own. Those that are messages too are
    translated as well.
    """

    if isinstance(text, Message):
        text, values = text.template, text.values
    text = _translations.get(text, text)
    if not values:
        return text
    return text.format(
        **{name: tr(v) if isinstance(v, Message) else v for name, v in values.items()}
    )


def use(root: tk.Misc, language: str) -> None:
    """Switch to ``language``, also in the dialogs that Tk draws by itself."""

    _translations.clear()
    if language == "pt":
        _translations.update(TEXTS)
    with contextlib.suppress(tk.TclError):
        root.tk.call("::msgcat::mclocale", language)
        root.tk.eval("::msgcat::mcload [file join $::tk_library msgs]")


def preferred(root: tk.Misc) -> str:
    """The language that was chosen in the menu, or else that of the system."""

    with contextlib.suppress(OSError, ValueError, LookupError, TypeError, RuntimeError):
        chosen = json.loads(_settings_file().read_text(encoding="utf-8"))["language"]
        if chosen in LANGUAGES:
            return chosen
    return "pt" if _of_the_system(root).startswith("pt") else "en"


def remember(language: str) -> None:
    """Keep the choice for the next start, if the home folder can be written to."""

    content = json.dumps({"language": language}) + "\n"
    with contextlib.suppress(OSError, RuntimeError), fsops.atomic_writer(_settings_file()) as fh:
        fh.write(content.encode("utf-8"))


def _of_the_system(root: tk.Misc) -> str:
    """The name of the system's language, such as ``pt_BR``, or ``c`` if it has none.

    Tk finds it out on every system. On Windows it needs a package for that which
    is missing where Python is not installed, so Windows is asked directly.
    """

    if sys.platform == "win32":
        language_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
        return locale.windows_locale.get(language_id, "c")
    return str(root.tk.call("::msgcat::mclocale"))


def _settings_file() -> Path:
    return Path.home() / ".memocypher" / "settings.json"
