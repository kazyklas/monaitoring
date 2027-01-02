"""A backup that is watched by its newest file: the config, the looks and the judging."""

import pytest
from pydantic import ValidationError

from monaitoring.config import Config
from monaitoring.short_forms import written_bytes


def test_sizes_are_read_with_1024() -> None:
    assert written_bytes("500K") == 500 * 1024
    assert written_bytes("10MB") == written_bytes("10MiB") == 10 * 1024**2
    assert written_bytes("1.5G") == 1536 * 1024**2
    assert written_bytes("4096") == 4096
    assert written_bytes("10 parsecs") == "10 parsecs"  # left for the error message


def test_files_needs_every() -> None:
    with pytest.raises(ValidationError, match="needs every"):
        Config.model_validate({"jobs": [{"name": "phone", "files": "/srv/backup/phone"}]})


def test_files_cannot_have_a_token() -> None:
    job = {"name": "phone", "files": "/srv/backup/phone", "every": "1d", "token": "t" * 20}
    with pytest.raises(ValidationError, match="cannot be used with token"):
        Config.model_validate({"jobs": [job]})


def test_files_is_an_absolute_path_without_double_star() -> None:
    with pytest.raises(ValidationError, match="absolute path"):
        Config.model_validate({"jobs": [{"name": "a", "files": "srv/x", "every": "1d"}]})
    with pytest.raises(ValidationError, match="no \\*\\*"):
        Config.model_validate({"jobs": [{"name": "a", "files": "/srv/**", "every": "1d"}]})


def test_min_size_needs_files_and_reads_a_size() -> None:
    with pytest.raises(ValidationError, match="min_size needs files"):
        Config.model_validate({"jobs": [{"name": "a", "every": "1d", "min_size": "10M"}]})
    job = {"name": "db", "files": "/srv/db/*.gz", "every": "1d", "min_size": "10M"}
    assert Config.model_validate({"jobs": [job]}).jobs[0].min_size == 10 * 1024**2
