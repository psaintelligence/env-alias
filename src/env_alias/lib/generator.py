import hashlib
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from .. import DEFINITIONS_ROOT, LOGGER_LEVEL, LOGGER_NAME
from ..exceptions import EnvAliasException, EnvAliasPolicyException
from ..lib.definitions import EnvAliasDefinitions
from ..lib.logger import logger_get
from ..lib.quoting import fish_single_quote as _fish_single_quote
from ..lib.quoting import sh_single_quote as _sh_single_quote
from ..lib.selector import PARSER_STRATEGIES, EnvAliasSelector
from ..lib.source import (
    SOURCE_STRATEGIES,
    EnvAliasSource,
    _active_secrets_var,
    _lookup_keepass_entry,
    _redact,
    _secrets_to_redact,
    _sniff_content_type,
)
from ..models.constants import ContentType, ParserType, SelectorType, ShellType, SourceMethod, ValueTo
from ..models.envalias_definition import TEMPLATE_TOKEN_RE, EnvAliasDefinition, extract_template_placeholders
from ..models.sourced_content import SourcedContent

logger = logger_get(name=LOGGER_NAME, loglevel=LOGGER_LEVEL)

_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# Map content types to their corresponding parser types for PARSER_STRATEGIES lookup
_CONTENT_TO_PARSER: dict[ContentType, ParserType] = {
    ContentType.JSON: ParserType.JSON,
    ContentType.INI: ParserType.INI,
    ContentType.YAML: ParserType.YAML,
    ContentType.TOML: ParserType.TOML,
    ContentType.DOTENV: ParserType.DOTENV,
    ContentType.TEXT: ParserType.TEXT,
}

_ENV_REPLACEMENT_ATTRS = (
    "value",
    "default",
    "source",
    "parser",
    "selector",
    "keepass_password",
    "ansible_vault_password",
)


_STRUCTURED_PARSERS = frozenset(
    {
        ParserType.JSON,
        ParserType.YAML,
        ParserType.YML,
        ParserType.TOML,
        ParserType.DOTENV,
        ParserType.INI,
    }
)


def _source_cache_key(
    strategy_name: str,
    definition: EnvAliasDefinition,
    *,
    https_only: bool = False,
    block_private_ips: bool = False,
) -> tuple[str, ...] | None:
    """Return a per-run cache key for repeatable sources, or None to bypass caching."""
    if strategy_name in ("local", "sops"):
        return (strategy_name, str(Path(os.path.expanduser(definition.source or "")).resolve()))
    if strategy_name == "remote":
        return ("remote", definition.source or "", str(https_only), str(block_private_ips))
    if strategy_name == "ansible_vault":
        pw_digest = hashlib.sha256((definition.ansible_vault_password or "").encode("utf-8")).hexdigest()
        return ("ansible_vault", str(Path(os.path.expanduser(definition.source or "")).resolve()), pw_digest)
    return None


def _describe_source(definition: EnvAliasDefinition) -> str:
    """Return a concise source label for a definition without fetching or running anything."""
    if definition.value is not None:
        return "env" if definition.value.startswith("env:") else "value"
    if definition.template is not None:
        return "template"
    for strategy in SOURCE_STRATEGIES:
        if strategy.matches(definition):
            if strategy.name == "local" and definition.source and definition.source.startswith("env:"):
                return "local (env:)"
            if strategy.name == "exec" and isinstance(definition.exec_, list):
                return "exec (argv)"
            return strategy.name
    return "unknown"


class EnvAliasGenerator:
    definitions_files: list[Path]
    values_generated: dict[str, str]
    source_map: dict[str, str]
    shell: ShellType
    allow_exec: bool
    https_only: bool
    block_private_ips: bool
    _source_cache: dict[tuple[str, ...], SourcedContent] | None
    _keepass_cache: dict[tuple[str, str], dict[str, dict[str, str]]] | None
    _keepass_batch_enabled: bool
    _secrets_to_redact: dict[str, str]

    def __init__(
        self,
        config_file: Path | list[Path],
        shell: ShellType = ShellType.BASH,
        *,
        allow_exec: bool = True,
        https_only: bool = False,
        block_private_ips: bool = False,
    ):
        if isinstance(config_file, Path):
            self.definitions_files = [config_file]
        else:
            self.definitions_files = config_file
        self.values_generated = {}
        self.source_map = {}
        self.shell = shell
        self.allow_exec = allow_exec
        self.https_only = https_only
        self.block_private_ips = block_private_ips
        self._source_cache = None
        self._keepass_cache = None
        self._keepass_batch_enabled = False
        self._secrets_to_redact = {}

    def generate(self) -> None:
        logger.debug("EnvAliasGenerator.generate()")
        base_env = os.environ.copy()
        self._secrets_to_redact.clear()
        token = _active_secrets_var.set(self._secrets_to_redact)
        self._source_cache = {}
        self._keepass_cache = {}
        self._keepass_batch_enabled = False

        try:
            # All-or-nothing output across all files: buffer every export line
            # and flush only after every definition in every file succeeds.
            all_exports: list[str] = []
            for config_file in self.definitions_files:
                for env_name, env_value in self._resolve_from_file(config_file):
                    all_exports.append(self.build_export(env_name=env_name, env_value=env_value))

            for line in all_exports:
                print(line, file=sys.stdout)
        finally:
            if self._source_cache is not None:
                self._source_cache.clear()
            self._source_cache = None
            if self._keepass_cache is not None:
                self._keepass_cache.clear()
            self._keepass_cache = None
            self._keepass_batch_enabled = False
            self._secrets_to_redact.clear()
            _active_secrets_var.reset(token)
            os.environ.clear()
            os.environ.update(base_env)
            _secrets_to_redact.clear()

    def run(self, command: list[str]) -> int:
        """Resolve definitions and run *command* with exported vars injected only into the child env."""
        logger.debug(f"EnvAliasGenerator.run(command={command!r})")
        if not command:
            raise EnvAliasException("A command is required after '--'.")

        base_env = os.environ.copy()
        self._secrets_to_redact.clear()
        token = _active_secrets_var.set(self._secrets_to_redact)
        self._source_cache = {}
        self._keepass_cache = {}
        self._keepass_batch_enabled = False
        try:
            exports: list[tuple[str, str]] = []
            for config_file in self.definitions_files:
                exports.extend(self._resolve_from_file(config_file))
        finally:
            if self._source_cache is not None:
                self._source_cache.clear()
            self._source_cache = None
            if self._keepass_cache is not None:
                self._keepass_cache.clear()
            self._keepass_cache = None
            self._keepass_batch_enabled = False
            self._secrets_to_redact.clear()
            _active_secrets_var.reset(token)
            os.environ.clear()
            os.environ.update(base_env)
            _secrets_to_redact.clear()

        child_env = {**base_env, **dict(exports)}
        try:
            result = subprocess.run(command, env=child_env)
        except (FileNotFoundError, PermissionError, OSError) as e:
            raise EnvAliasException(f"Unable to execute command {command[0]!r}: {e}", detail=e) from e
        return result.returncode

    def unset(self) -> None:
        """Emit shell unset statements for all exported variables defined in the files."""
        logger.debug("EnvAliasGenerator.unset()")
        names: list[str] = []
        seen: set[str] = set()
        has_vault_pw_file = False

        for config_file in self.definitions_files:
            definitions = EnvAliasDefinitions(definitions_root=DEFINITIONS_ROOT).load_definitions(config_file)
            if not definitions:
                raise EnvAliasException(f"Empty or malformed {config_file=}")
            for definition in definitions:
                if definition.is_internal_only or definition.selector == SelectorType.NONE:
                    continue
                if definition.ansible_vault_password_file:
                    has_vault_pw_file = True
                if definition.name not in seen:
                    seen.add(definition.name)
                    names.append(definition.name)

        if has_vault_pw_file:
            logger.info(
                "Note: ansible_vault_password_file derives a password-dependent helper variable name "
                "that must be unset manually if needed."
            )

        target_shell = getattr(self, "shell", ShellType.BASH)
        for name in names:
            if not _ENV_NAME_RE.fullmatch(name):
                raise EnvAliasException(
                    f"Invalid environment variable name {name!r}: must match ^[A-Za-z_][A-Za-z0-9_]*$"
                )
            if target_shell == ShellType.FISH:
                print(f" set -e {name}", file=sys.stdout)
            else:
                print(f' unset "{name}"', file=sys.stdout)

    def check(self) -> bool:
        """Statically validate definition files without fetching secrets or running commands.

        Writes diagnostics and a summary to stderr. Returns True if all files
        passed with zero errors, False otherwise.
        """
        logger.debug("EnvAliasGenerator.check()")
        all_ok = True
        seen_across_files: set[str] = set()

        for config_file in self.definitions_files:
            try:
                definitions = EnvAliasDefinitions(definitions_root=DEFINITIONS_ROOT).load_definitions(config_file)
            except EnvAliasException:
                all_ok = False
                continue

            if not definitions:
                logger.error(f"{config_file}: Empty or malformed definitions file.")
                all_ok = False
                continue

            file_errors = 0
            file_warnings = 0
            all_file_names = {d.name for d in definitions}
            seen_in_file: set[str] = set()
            defined_so_far = set(seen_across_files)

            for definition in definitions:
                if definition.name in seen_in_file:
                    logger.warning(f"{config_file}: Duplicate definition name {definition.name!r}.")
                    file_warnings += 1
                seen_in_file.add(definition.name)

                for attr_name in _ENV_REPLACEMENT_ATTRS:
                    attr_value = getattr(definition, attr_name)
                    if isinstance(attr_value, str) and attr_value.startswith("env:"):
                        ref_name = attr_value[4:]
                        if not ref_name:
                            logger.error(f"{config_file}: {definition.name!r} has empty 'env:' in {attr_name!r}.")
                            file_errors += 1
                        elif ref_name == definition.name and ref_name in os.environ:
                            pass
                        elif ref_name not in defined_so_far and ref_name in all_file_names:
                            logger.error(
                                f"{config_file}: {definition.name!r} references 'env:{ref_name}' in {attr_name!r} "
                                "before it is defined."
                            )
                            file_errors += 1
                        elif ref_name not in defined_so_far and ref_name not in os.environ:
                            logger.warning(
                                f"{config_file}: {definition.name!r} references 'env:{ref_name}' in {attr_name!r}, "
                                "which is not defined earlier or currently set in the environment."
                            )
                            file_warnings += 1

                if not self.allow_exec and definition.exec_:
                    logger.error(f"{config_file}: {definition.name!r} uses 'exec', which is disabled by '--no-exec'.")
                    file_errors += 1

                if self.https_only and definition.source and definition.source.lower().startswith("http://"):
                    logger.error(f"{config_file}: {definition.name!r} uses non-HTTPS URL rejected by '--https-only'.")
                    file_errors += 1

                if definition.template is not None:
                    for ref_name in extract_template_placeholders(definition.template):
                        if ref_name == definition.name and ref_name in os.environ:
                            pass
                        elif ref_name not in defined_so_far and ref_name in all_file_names:
                            logger.error(
                                f"{config_file}: {definition.name!r} template references '{{{ref_name}}}' "
                                "before it is defined."
                            )
                            file_errors += 1
                        elif ref_name not in defined_so_far and ref_name not in os.environ:
                            logger.warning(
                                f"{config_file}: {definition.name!r} template references '{{{ref_name}}}', "
                                "which is not defined earlier or currently set in the environment."
                            )
                            file_warnings += 1

                if (
                    definition.source
                    and definition.keepass_password is not None
                    and shutil.which("keepassxc-cli") is None
                ):
                    logger.warning(
                        f"{config_file}: {definition.name!r} requires 'keepassxc-cli', which is not on PATH."
                    )
                    file_warnings += 1

                if (
                    definition.source
                    and definition.ansible_vault_password is not None
                    and shutil.which("ansible-vault") is None
                ):
                    logger.warning(
                        f"{config_file}: {definition.name!r} requires 'ansible-vault', which is not on PATH."
                    )
                    file_warnings += 1

                if definition.sops and shutil.which("sops") is None:
                    logger.warning(f"{config_file}: {definition.name!r} requires 'sops', which is not on PATH.")
                    file_warnings += 1

                # Static parser/selector validation (offline; no secret reads or exec)
                if definition.keepass_password is not None:
                    sel = definition.selector
                    if not isinstance(sel, str) or (
                        not sel.startswith("env:") and (":" not in sel or not all(sel.rsplit(":", 1)))
                    ):
                        logger.error(
                            f"{config_file}: {definition.name!r} has malformed keepass selector {sel!r}: "
                            "expected '<entry-path>:<attribute>'."
                        )
                        file_errors += 1
                elif (
                    definition.value is None
                    and definition.template is None
                    and not definition.ansible_vault_password_file
                    and definition.source not in ("<stdin>", "<getpass>")
                    and not (definition.parser and definition.parser.startswith("env:"))
                    and not (isinstance(definition.selector, str) and definition.selector.startswith("env:"))
                ):
                    explicit_parser = ParserType(definition.parser.lower()) if definition.parser else None
                    if explicit_parser != ParserType.NONE:
                        is_remote = bool(
                            definition.source
                            and not definition.source.startswith("env:")
                            and definition.source.lower().startswith(("http://", "https://"))
                        )
                        effective_parser: ParserType | None = explicit_parser
                        if effective_parser is None:
                            if definition.ansible_vault_password is not None:
                                effective_parser = ParserType.YAML
                            elif definition.sops and definition.source and not definition.source.startswith("env:"):
                                sniff_name = re.sub(r"\.(enc|sops)$", "", definition.source, flags=re.IGNORECASE)
                                mapped = _CONTENT_TO_PARSER.get(_sniff_content_type(sniff_name))
                                effective_parser = mapped if mapped in _STRUCTURED_PARSERS else None
                            elif is_remote and definition.source:
                                url_path = urllib.parse.urlparse(definition.source).path
                                mapped = _CONTENT_TO_PARSER.get(_sniff_content_type(url_path))
                                effective_parser = mapped if mapped in _STRUCTURED_PARSERS else None
                            elif definition.source and not definition.source.startswith("env:"):
                                mapped = _CONTENT_TO_PARSER.get(_sniff_content_type(definition.source))
                                effective_parser = mapped if mapped in _STRUCTURED_PARSERS else None

                        if effective_parser is not None and effective_parser in _STRUCTURED_PARSERS:
                            if definition.selector is None:
                                logger.error(
                                    f"{config_file}: {definition.name!r} requires a 'selector' for "
                                    f"{effective_parser.value!r} parsing."
                                )
                                file_errors += 1
                            elif effective_parser == ParserType.INI and definition.selector != SelectorType.NONE:
                                ini_parts = EnvAliasSelector._split_selector_path(definition.selector)
                                if len(ini_parts) != 2:
                                    logger.error(
                                        f"{config_file}: {definition.name!r} INI selector {definition.selector!r} "
                                        "must be in the form '<section>.<option>'."
                                    )
                                    file_errors += 1
                            elif (
                                effective_parser == ParserType.DOTENV
                                and isinstance(definition.selector, list)
                                and len(definition.selector) != 1
                            ):
                                logger.error(
                                    f"{config_file}: {definition.name!r} list selector for 'dotenv' "
                                    "must contain exactly one key."
                                )
                                file_errors += 1
                        elif (
                            definition.selector is not None
                            and definition.selector != SelectorType.NONE
                            and not (definition.source and definition.source.startswith("env:"))
                            and not (is_remote and explicit_parser is None)
                        ):
                            if isinstance(definition.selector, list):
                                logger.error(
                                    f"{config_file}: {definition.name!r} list selector is not supported for plaintext."
                                )
                                file_errors += 1
                            else:
                                sel_str = str(definition.selector)
                                if not (sel_str.isascii() and sel_str.isdigit() and int(sel_str) >= 1):
                                    logger.error(
                                        f"{config_file}: {definition.name!r} plaintext selector {sel_str!r} "
                                        "must be a positive integer line number."
                                    )
                                    file_errors += 1

                if (
                    definition.source
                    and not definition.source.startswith("env:")
                    and definition.source not in ("<stdin>", "<getpass>")
                    and not definition.source.lower().startswith(("http://", "https://"))
                ):
                    src_path = Path(os.path.expanduser(definition.source))
                    if not os.path.isfile(src_path):
                        logger.warning(
                            f"{config_file}: {definition.name!r} local source file not found: {definition.source!r}."
                        )
                        file_warnings += 1

                defined_so_far.add(definition.name)

            seen_across_files.update(defined_so_far)

            exported_count = sum(1 for d in definitions if not d.is_internal_only)
            internal_count = len(definitions) - exported_count
            if file_errors:
                all_ok = False
                print(
                    f"FAIL: {config_file} ({file_errors} error(s), {file_warnings} warning(s))",
                    file=sys.stderr,
                )
            else:
                warn_suffix = f", {file_warnings} warning(s)" if file_warnings else ""
                print(
                    f"OK: {config_file} ({len(definitions)} definitions: "
                    f"{exported_count} exported, {internal_count} internal{warn_suffix})",
                    file=sys.stderr,
                )

        return all_ok

    def list_definitions(self) -> None:
        """Print defined variable names and metadata to stderr without fetching secrets."""
        logger.debug("EnvAliasGenerator.list_definitions()")
        for idx, config_file in enumerate(self.definitions_files):
            definitions = EnvAliasDefinitions(definitions_root=DEFINITIONS_ROOT).load_definitions(config_file)
            if not definitions:
                raise EnvAliasException(f"Empty or malformed {config_file=}")

            if idx > 0:
                print(file=sys.stderr)
            print(f"# {config_file}", file=sys.stderr)
            width = max(len(d.name) + (11 if d.is_internal_only else 0) for d in definitions)
            for definition in definitions:
                label = f"{definition.name} (internal)" if definition.is_internal_only else definition.name
                parts = [f"source={_describe_source(definition)}"]
                if definition.parser:
                    parts.append(f"parser={definition.parser}")
                if definition.override is False:
                    parts.append("override=false")
                if definition.optional:
                    parts.append("optional=true")
                if definition.default is not None:
                    parts.append("default=<set>")
                if definition.value_to:
                    parts.append(f"value_to={definition.value_to}")
                print(f"  {label:<{width}}  {'  '.join(parts)}", file=sys.stderr)

    def _resolve_from_file(self, config_file: Path) -> list[tuple[str, str]]:
        definitions = EnvAliasDefinitions(definitions_root=DEFINITIONS_ROOT).load_definitions(config_file)
        if not definitions:
            raise EnvAliasException(f"Empty or malformed {config_file=}")

        # Enable single-unlock KeePass export batching when >=2 entries use KeePass.
        if sum(1 for d in definitions if d.keepass_password is not None) >= 2:
            self._keepass_batch_enabled = True

        exports: list[tuple[str, str]] = []

        for definition in definitions:
            is_existing_setting = definition.name in os.environ or definition.name in self.values_generated
            if definition.override is False and is_existing_setting:
                logger.debug(f"Skipping {definition.name!r} because already set and definition.override=False.")
                continue

            resolved_definition = definition
            try:
                resolved_definition = self.update_env_replacement_attributes(definition)
                if resolved_definition.keepass_password:
                    self._secrets_to_redact[f"{resolved_definition.name}:keepass_password"] = (
                        resolved_definition.keepass_password
                    )
                if resolved_definition.ansible_vault_password:
                    self._secrets_to_redact[f"{resolved_definition.name}:ansible_vault_password"] = (
                        resolved_definition.ansible_vault_password
                    )
                value = self.get_definition_value(definition=resolved_definition)
            except EnvAliasPolicyException:
                raise
            except EnvAliasException as exc:
                if definition.default is not None:
                    default_val = definition.default
                    if default_val.startswith("env:"):
                        try:
                            default_val = self.get_replacement_env_value(default_val)
                        except EnvAliasException:
                            if definition.optional:
                                logger.warning(f"Skipping optional definition {definition.name!r}: {exc}")
                                continue
                            raise
                    logger.warning(f"Using default value for {definition.name!r}: {exc}")
                    value = default_val
                elif definition.optional:
                    logger.warning(f"Skipping optional definition {definition.name!r}: {exc}")
                    continue
                else:
                    raise

            if value is not None:  # NB: not just "if value" because value could be a valid empty string
                if "\x00" in value:
                    raise EnvAliasException(
                        f"Value for {definition.name!r} contains a NUL byte, which environment variables cannot hold."
                    )
                self.values_generated[definition.name] = value
                self._secrets_to_redact[definition.name] = value
                os.environ[definition.name] = str(value)  # exists at this process and sub-process only

                if definition.value_to:
                    if definition.value_to == ValueTo.STDERR:
                        print(value, file=sys.stderr)
                    else:
                        # '<stdout>' is rejected at the model; this guards any
                        # other invalid value defensively.
                        raise EnvAliasException("Unsupported 'value_to' value encountered.")

                if definition.is_internal_only is True:
                    logger.debug(
                        f"Definition for {definition.name!r} defines a 'null' name for env-alias internal "
                        f"only use, skipping generated output."
                    )
                    continue

                exports.append((definition.name, value))

                if resolved_definition.ansible_vault_password_file:  # special additional output case
                    exports.append((self.source_map[value], resolved_definition.ansible_vault_password or ""))

        return exports

    def build_export(
        self,
        env_name: str,
        env_value: str | None = "",
        output_prefix: str = " ",
        shell: ShellType | None = None,
    ) -> str:
        if not _ENV_NAME_RE.fullmatch(env_name):
            raise EnvAliasException(
                f"Invalid environment variable name {env_name!r}: must match ^[A-Za-z_][A-Za-z0-9_]*$"
            )
        target_shell = shell if shell is not None else getattr(self, "shell", ShellType.BASH)
        value_str = "" if env_value is None else str(env_value)
        if "\x00" in value_str:
            raise EnvAliasException(
                f"Value for {env_name!r} contains a NUL byte, which environment variables cannot hold."
            )
        if target_shell == ShellType.FISH:
            output = f"{output_prefix}set -gx {env_name} {_fish_single_quote(value_str)}"
            redacted_output = f"{output_prefix}set -gx {env_name} <redacted>"
        else:
            # Value is POSIX single-quoted unconditionally: double quotes would let
            # the shell expand $, `, \, and a literal " would terminate the string
            # — both corrupting the value and enabling command injection (P0-2).
            # The name is double-quoted to preserve the documented output shape
            # (asserted by ~15 tests and intentional shell-history suppression);
            # it is validated above so the double quotes carry no injection risk.
            output = f'{output_prefix}export "{env_name}"={_sh_single_quote(value_str)}'
            redacted_output = f'{output_prefix}export "{env_name}"=<redacted>'
        logger.debug(f"output={redacted_output!r}")
        return output

    def render_template(self, template: str) -> str:
        """Render a single-pass ``{VAR}`` template using os.environ and earlier definitions."""

        def _replace(match: re.Match[str]) -> str:
            token = match.group(1)
            var_name = match.group(2)
            if token == "{{":
                return "{"
            if token == "}}":
                return "}"
            if var_name is None:
                raise EnvAliasException(
                    f"Invalid template placeholder {token!r}: use '{{NAME}}' or '{{' / '}}' for literal braces."
                )
            env_value = os.getenv(var_name, None)
            if env_value is None:
                env_value = self.values_generated.get(var_name)
            if env_value is None:
                raise EnvAliasException(f"Template placeholder '{{{var_name}}}' references an unset variable.")
            return env_value

        return TEMPLATE_TOKEN_RE.sub(_replace, template)

    def get_definition_value(self, definition: EnvAliasDefinition) -> str | None:
        logger.debug(f"EnvAliasGenerator.get_definition_value({definition.name=}, ...)")

        if definition.value is not None:
            return definition.value

        if definition.template is not None:
            return self.render_template(definition.template)

        sourced_content = self.get_content_from_source(definition=definition)

        parser = sourced_content.content_type
        if definition.parser:
            try:
                parser = (
                    ParserType(definition.parser.lower()) if isinstance(definition.parser, str) else definition.parser
                )
            except ValueError as e:
                allowed = ", ".join(p.value for p in ParserType)
                raise EnvAliasException(
                    f"Invalid 'parser' value {definition.parser!r}: must be one of {allowed}"
                ) from e

        parser_key = _CONTENT_TO_PARSER.get(parser, ParserType.NONE) if isinstance(parser, ContentType) else parser

        if (
            sourced_content.source_method in (SourceMethod.GETPASS, SourceMethod.STDIN, SourceMethod.KEEPASS)
            or parser == ParserType.NONE
        ):
            return sourced_content.content

        if definition.selector == SelectorType.NONE:
            return None

        parser_fn = PARSER_STRATEGIES.get(parser_key)
        if parser_fn:
            return parser_fn(sourced_content.content, definition.selector)

        selector = definition.selector
        if isinstance(selector, list):
            raise EnvAliasException("List 'selector' is not supported for plaintext content.")
        selector_str = str(selector) if selector is not None else ""
        if selector_str and not (selector_str.isascii() and selector_str.isdigit()):
            raise EnvAliasException(f"Selector for plaintext content must be number {definition.selector=}")
        line_no = 1 if selector is None else int(selector)

        return EnvAliasSelector.text_content(sourced_content.content, selector=line_no)

    def get_content_from_source(self, definition: EnvAliasDefinition) -> SourcedContent:
        cache = getattr(self, "_source_cache", None)
        kp_cache = getattr(self, "_keepass_cache", None)
        kp_batch = bool(getattr(self, "_keepass_batch_enabled", False))
        allow_exec = bool(getattr(self, "allow_exec", True))
        https_only = bool(getattr(self, "https_only", False))
        block_private_ips = bool(getattr(self, "block_private_ips", False))

        for strategy in SOURCE_STRATEGIES:
            if strategy.matches(definition):
                if strategy.name == "exec":
                    if not allow_exec:
                        raise EnvAliasPolicyException(
                            f"Execution of 'exec' is disabled by '--no-exec' (definition {definition.name!r})."
                        )
                    sourced_content = strategy.fetch(definition)
                    # An exec command may mutate files on disk; drop cached sources.
                    if cache is not None:
                        cache.clear()
                    if kp_cache is not None:
                        kp_cache.clear()
                    return sourced_content

                if (
                    strategy.name == "keepass"
                    and kp_cache is not None
                    and kp_batch
                    and isinstance(definition.selector, str)
                    and ":" in definition.selector
                ):
                    kp_path, kp_attr = definition.selector.rsplit(":", 1)
                    if kp_path and kp_attr:
                        db_path = Path(os.path.expanduser(definition.source or ""))
                        pw = definition.keepass_password or ""
                        kp_key = (str(db_path.resolve()), hashlib.sha256(pw.encode("utf-8")).hexdigest())
                        if kp_key not in kp_cache:
                            kp_cache[kp_key] = EnvAliasSource.keepass_export(filename=db_path, password=pw)
                        val = _lookup_keepass_entry(kp_cache[kp_key], kp_path, kp_attr)
                        if val is not None:
                            return SourcedContent(
                                source=str(db_path),
                                source_method=SourceMethod.KEEPASS,
                                content=val,
                                content_type=ContentType.TEXT,
                            )

                cache_key = (
                    _source_cache_key(
                        strategy.name,
                        definition,
                        https_only=https_only,
                        block_private_ips=block_private_ips,
                    )
                    if cache is not None
                    else None
                )
                if cache is not None and cache_key is not None and cache_key in cache:
                    logger.debug(f"EnvAliasGenerator source cache hit for {strategy.name!r} ({definition.name=})")
                    return cache[cache_key]

                if strategy.name == "remote":
                    sourced_content = EnvAliasSource.remote(
                        url=definition.source or "",
                        https_only=https_only,
                        block_private_ips=block_private_ips,
                    )
                else:
                    sourced_content = strategy.fetch(definition)

                if sourced_content.source_method == SourceMethod.ANSIBLE_VAULT_PASSWORD_FILE:
                    self.source_map[sourced_content.content] = sourced_content.source
                elif cache is not None and cache_key is not None:
                    cache[cache_key] = sourced_content

                return sourced_content

        raise EnvAliasException(f"Definition for env-alias {definition.name!r} is malformed.")

    def update_env_replacement_attributes(self, definition: EnvAliasDefinition) -> EnvAliasDefinition:
        updates: dict[str, Any] = {}
        for attr_name in _ENV_REPLACEMENT_ATTRS:
            attr_value = getattr(definition, attr_name)
            if isinstance(attr_value, str) and attr_value.startswith("env:"):
                updates[attr_name] = self.get_replacement_env_value(attr_value)
            elif isinstance(attr_value, list):
                resolved_list = [
                    self.get_replacement_env_value(item) if isinstance(item, str) and item.startswith("env:") else item
                    for item in attr_value
                ]
                if resolved_list != attr_value:
                    updates[attr_name] = resolved_list
        resolved = definition.model_copy(update=updates) if updates else definition
        try:
            resolved.validate_cross_field_constraints()
        except ValueError as e:
            raise EnvAliasException(_redact(str(e))) from e
        return resolved

    def get_replacement_env_value(self, value: str) -> str:
        env_name = value[4:]

        env_value = os.getenv(env_name, None)
        if env_value is None:
            env_value = self.values_generated.get(env_name)

        if env_value is None:
            raise EnvAliasException(f"Definition replacement using {value!r} environment value that is unset.")

        return env_value
