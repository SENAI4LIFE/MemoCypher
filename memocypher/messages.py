"""Texts for the user that can still be translated.

The package words its messages in English, and the command line shows them as
they are. A :class:`Message` also remembers how it was put together, so that the
window can say the same in another language.
"""

from __future__ import annotations


class Message(str):
    """A text made from a ``template`` and the ``values`` for its braces.

    A value that is a text for the user as well, such as a reason, has to be a
    message itself. Any other value, such as a file name, stays as it is.
    """

    template: str
    values: dict[str, object]

    def __new__(cls, template: str, **values: object) -> Message:
        self = super().__new__(cls, template.format(**values) if values else template)
        self.template = template
        self.values = values
        return self
