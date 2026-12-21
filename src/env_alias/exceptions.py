import logging
from typing import Any

from . import LOGGER_LEVEL, LOGGER_NAME
from .lib.logger import logger_get


class EnvAliasBaseException(Exception):
    def __init__(self, *args: str | list[Any], **kwargs: Any) -> None:
        logger = logger_get(name=LOGGER_NAME, loglevel=LOGGER_LEVEL)
        log_message = " ".join([str(x) for x in args]).strip()
        if log_message:
            logger.error(f"{log_message}")
        if "detail" in kwargs and logger.isEnabledFor(logging.DEBUG):
            logger.error(f"{kwargs['detail']}".strip())
        super().__init__(*args)


class EnvAliasException(EnvAliasBaseException):
    pass


class EnvAliasPolicyException(EnvAliasException):
    """Raised when a security policy flag (e.g. ``--no-exec``) forbids an action.

    Kept distinct so ``optional: true`` / ``default:`` never silently swallow it.
    """
