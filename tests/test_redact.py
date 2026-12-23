"""The redactor on its own: what it removes, and that its time grows with the text, not faster."""

import time

import pytest

from monaitoring.redact import Redactor

PASSWORD = "correct-horse-battery"
JWT = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12

SLOW_SHAPES = [
    "a-",
    "a.",
    "password ",
    "password=",
    "x://a:",
    "eyJ",
    "eyJ-",
    "Authorization: ",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN ",
    " ",
    "password" + " " * 50,
    "Authorization:" + " " * 500,
    "bearer ",
    "token.",
    "passwordpassword",
    "key=",
    "://a:",
    "QUJDRA-",
]


@pytest.mark.parametrize("shape", SLOW_SHAPES, ids=lambda s: repr(s[:20]))
def test_time_grows_with_the_length_of_the_text(shape: str) -> None:
    text = (shape * (200_000 // len(shape) + 1))[:200_000]
    redact = Redactor()
    started = time.perf_counter()
    redact(text)
    # A few milliseconds on a desktop, minutes if a pattern is quadratic. CI is slow.
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize(
    "text",
    [
        f"password={PASSWORD}",
        f"passwordpassword={PASSWORD}",
        f"password: token={PASSWORD}",
        f"paſsword={PASSWORD}",
        f"my.secret.value = '{PASSWORD}'",
        f"Authorization: Basic {PASSWORD}",
        f"authorİzation={PASSWORD}",
        f"Bearer {PASSWORD}",
        f"postgres://bob:{PASSWORD}@192.0.2.1/db",
        f"x://a:b x://bob:{PASSWORD}@192.0.2.1",
        f"-----BEGIN PRIVATE KEY-----\n{PASSWORD}",
        f"-----BEGIN RSA PRIVATE KEY-----\n{PASSWORD}\n-----END RSA PRIVATE KEY-----",
    ],
)
def test_usual_shapes_are_removed(text: str) -> None:
    assert PASSWORD not in Redactor()(text)


@pytest.mark.parametrize(
    "token",
    [
        "sk-" + "a" * 30,
        "ghp_" + "A" * 36,
        "xoxb-123456789012",
        "AKIA" + "A" * 16,
        "tk_" + "a" * 25,
        JWT,
        f"eyJ-{JWT}",
        # One kind inside another: both ways round, nothing of either may stay.
        "eyJ" + "a" * 12 + "-sk-" + "z" * 25 + "." + "b" * 12 + "." + "c" * 12,
        "sk-" + "z" * 25 + "-" + JWT,
    ],
)
def test_known_tokens_are_removed(token: str) -> None:
    out = Redactor()(f"got {token} back")
    assert out.endswith("«redacted:token» back")
    assert "bbbb" not in out and "zzzz" not in out and token not in out


@pytest.mark.parametrize("before", [0, 4095, 47_000, 199_000])
def test_a_secret_anywhere_in_a_very_long_line_is_found(before: int) -> None:
    filler = "x " * (before // 2)
    for secret in (f"password={PASSWORD}", f"ftp://bob:{PASSWORD}@h", f"Bearer {PASSWORD}"):
        assert PASSWORD not in Redactor()(f"{filler}{secret} {filler}")


def test_text_without_a_secret_is_unchanged() -> None:
    text = "password required; token expired; see http://192.0.2.1/eyJ and sk-short, key = ?"
    assert Redactor()(text) == text
