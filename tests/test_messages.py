"""Tests for the texts that remember how they were put together."""

from __future__ import annotations

from memocypher import batch, crypto
from memocypher.errors import KeyFileError
from memocypher.messages import Message


def test_a_message_is_its_text_and_keeps_its_parts():
    message = Message("File does not exist: {path}", path="a.txt")
    assert message == "File does not exist: a.txt"
    assert message.template == "File does not exist: {path}"
    assert message.values == {"path": "a.txt"}


def test_a_text_without_values_may_contain_braces():
    assert Message("{not a value}") == "{not a value}"


def test_an_error_carries_its_message():
    error = KeyFileError("Cannot read key file: {error}", error="gone")
    assert str(error) == error.message == "Cannot read key file: gone"
    assert error.message.values == {"error": "gone"}


def test_a_reason_inside_a_message_is_a_message_too(tmp_path):
    damaged = tmp_path / "a.mcz"
    damaged.write_bytes(crypto.MAGIC + b"\x00\x02{\xff")
    _, (skip,) = batch.plan_decrypt([damaged], crypto.PassphraseCredential("secret"))
    assert skip.reason == "unreadable container: Container header is not valid JSON."
    assert skip.reason.template == "unreadable container: {reason}"
    assert skip.reason.values["reason"].template == "Container header is not valid JSON."
