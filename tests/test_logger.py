"""Unit tests for env_alias.lib.logger."""

import logging
from pathlib import Path

import pytest

from env_alias.lib.logger import LoggingFormatterWrapper, logger_get, logger_setlevel


def test_logger_file_handler_and_unwritable_path(tmp_path: Path):
    log_path = tmp_path / "app.log"
    name = "env-alias-test-file-logger"
    logger = logger_get(name=name, loglevel="debug", logfile=str(log_path))
    try:
        logger.debug("hello-file")
        assert "hello-file" in log_path.read_text(encoding="utf-8")
    finally:
        for h in list(logger.handlers):
            logger.removeHandler(h)
            h.close()

    with pytest.raises(PermissionError, match="Unable to write to logfile"):
        logger_get(name="env-alias-test-bad-file", logfile=str(tmp_path / "missing-dir" / "out.log"))


def test_logger_invalid_level_raises():
    with pytest.raises(ValueError, match="Unknown loglevel"):
        logger_setlevel("env-alias-test-invalid-lvl", "NOT_A_LEVEL")


@pytest.mark.parametrize(
    ("level_name", "level_no", "expect_ansi"),
    [
        ("CRITICAL", logging.CRITICAL, True),
        ("ERROR", logging.ERROR, True),
        ("WARNING", logging.WARNING, True),
        ("INFO", logging.INFO, True),
        ("DEBUG", logging.DEBUG, True),
        ("CUSTOM", 25, False),
    ],
)
def test_colorized_levelname_format_all_levels(level_name: str, level_no: int, expect_ansi: bool):
    fmt = LoggingFormatterWrapper(fmt="%(levelname)s | %(message)s", colorize_levelname=True)
    record = logging.LogRecord("env-alias", level_no, __file__, 1, "msg", (), None)
    record.levelname = level_name
    out = fmt.colorized_levelname_format(record)
    assert ("\x1b[" in out) is expect_ansi
    assert record.levelname == level_name
