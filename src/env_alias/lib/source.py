import base64
import contextlib
import contextvars
import getpass
import hashlib
import http.client
import ipaddress
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

from .. import LOGGER_LEVEL, LOGGER_NAME, __title__, __version__
from ..exceptions import EnvAliasException
from ..lib.logger import logger_get
from ..models.constants import ContentType, SourceMethod
from ..models.envalias_definition import EnvAliasDefinition
from ..models.sourced_content import SourcedContent

logger = logger_get(name=LOGGER_NAME, loglevel=LOGGER_LEVEL)


_SALT_SHAKE = "env-alias-sha256-salt"  # NB: not required to be secret
_REMOTE_TIMEOUT_SECONDS = 30
_REMOTE_MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB limit
_SUBPROCESS_TIMEOUT_SECONDS: float = 60.0

# Secrets registry: module-level fallback for direct helper callers / tests,
# plus a ContextVar so concurrent EnvAliasGenerator instances isolate redaction.
_secrets_to_redact: dict[str, str] = {}
_active_secrets_var: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "env_alias_secrets", default=None
)


def _redact(text: str, secrets_map: dict[str, str] | None = None) -> str:
    """Replace known secret values in *text* with <redacted>, longest-first."""
    if secrets_map is None:
        active = _active_secrets_var.get()
        mapping = active if active is not None else _secrets_to_redact
    else:
        mapping = secrets_map
    redacted = text
    for value in sorted((v for v in mapping.values() if v and len(v) > 2), key=len, reverse=True):
        redacted = redacted.replace(value, "<redacted>")
    return redacted


def _sanitize_url(url: str) -> str:
    """Mask userinfo, query strings, and fragments in *url* before logging or error reporting."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return _redact(url)

    netloc = parts.netloc
    if parts.username is not None or parts.password is not None:
        hostname = parts.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        try:
            port = parts.port
        except ValueError:
            port = None
        host_port = f"{hostname}:{port}" if port is not None else hostname
        netloc = f"<redacted>@{host_port}"

    query = "<redacted>" if parts.query else ""
    fragment = "<redacted>" if parts.fragment else ""
    return _redact(urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, fragment)))


def _terminate_timed_out_proc(proc: subprocess.Popen[bytes]) -> None:
    """Kill and reap a timed-out subprocess without blocking on inherited pipes."""
    with contextlib.suppress(OSError):
        proc.kill()
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()
    with contextlib.suppress(OSError):
        proc.wait()


# Extension to content-type mapping
_CONTENT_TYPE_EXTENSIONS: dict[str, ContentType] = {
    ".ini": ContentType.INI,
    ".json": ContentType.JSON,
    ".yml": ContentType.YAML,
    ".yaml": ContentType.YAML,
    ".toml": ContentType.TOML,
    ".env": ContentType.DOTENV,
}


def _sniff_content_type(name: str, mime: str | None = None) -> ContentType:
    """Determine content type from MIME type or file extension."""
    if mime:
        mime_lower = mime.lower()
        if "ini" in mime_lower:
            return ContentType.INI
        if "json" in mime_lower:
            return ContentType.JSON
        if "yaml" in mime_lower:
            return ContentType.YAML
        if "toml" in mime_lower:
            return ContentType.TOML

    name_lower = name.lower()
    for ext, content_type in _CONTENT_TYPE_EXTENSIONS.items():
        if name_lower.endswith(ext):
            return content_type

    basename = os.path.basename(name_lower)
    if basename == ".env" or basename.startswith(".env."):
        return ContentType.DOTENV

    return ContentType.TEXT


def _validate_host_not_private(url: str) -> None:
    """Reject *url* if its hostname resolves to any non-public IP address."""
    safe_url = _sanitize_url(url)
    hostname = urllib.parse.urlsplit(url).hostname
    if not hostname:
        raise EnvAliasException(f"Rejected remote URL without a hostname: {safe_url!r}")
    try:
        addrinfo = socket.getaddrinfo(hostname, None)
    except OSError as e:
        raise EnvAliasException(f"Failed to resolve remote host for {safe_url!r}: {e}", detail=e) from e

    for entry in addrinfo:
        ip_raw = str(entry[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(ip_raw)
        except ValueError:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise EnvAliasException(f"Rejected remote source resolving to non-public IP address: {safe_url!r}")


_KEEPASS_STANDARD_ATTRS = {
    "username": "UserName",
    "title": "Title",
    "password": "Password",
    "url": "URL",
    "notes": "Notes",
}


def _parse_keepass_xml(xml_text: str) -> dict[str, dict[str, str]]:
    """Parse ``keepassxc-cli export --format xml`` output into ``{entry_path: {attr: value}}``.

    Excludes the Recycle Bin group and ``<History>`` elements so only live
    entries are returned.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise EnvAliasException("Failed to parse KeePass XML export output.", detail=e) from e

    recycle_uuid_el = root.find("./Meta/RecycleBinUUID")
    recycle_uuid = (recycle_uuid_el.text or "").strip() if recycle_uuid_el is not None else ""
    if recycle_uuid == "AAAAAAAAAAAAAAAAAAAAAA==":
        recycle_uuid = ""

    db_root_group = root.find("./Root/Group")
    if db_root_group is None:
        return {}

    entries: dict[str, dict[str, str]] = {}

    def _walk(group: ET.Element, prefix: list[str], is_root: bool = False) -> None:
        if not is_root and recycle_uuid:
            uuid_el = group.find("UUID")
            if uuid_el is not None and (uuid_el.text or "").strip() == recycle_uuid:
                return

        if is_root:
            current_prefix = prefix
        else:
            name_el = group.find("Name")
            group_name = (name_el.text or "").strip() if name_el is not None else ""
            current_prefix = [*prefix, group_name] if group_name else prefix

        for entry in group.findall("Entry"):
            attrs: dict[str, str] = {}
            for string_el in entry.findall("String"):
                key_el = string_el.find("Key")
                val_el = string_el.find("Value")
                if key_el is not None and key_el.text is not None:
                    attrs[key_el.text] = val_el.text if val_el is not None and val_el.text is not None else ""
            title = attrs.get("Title", "")
            if title:
                entry_path = "/".join([*current_prefix, title]).lstrip("/")
                entries[entry_path] = attrs

        for child_group in group.findall("Group"):
            _walk(child_group, current_prefix)

    _walk(db_root_group, [], is_root=True)
    return entries


def _lookup_keepass_entry(entries: dict[str, dict[str, str]], keepass_path: str, keepass_attribute: str) -> str | None:
    """Return an attribute value from parsed KeePass XML, or None to fall back to ``show``."""
    attrs = entries.get(keepass_path.lstrip("/"))
    if attrs is None:
        return None
    if keepass_attribute in attrs:
        value = attrs[keepass_attribute]
    else:
        canonical = _KEEPASS_STANDARD_ATTRS.get(keepass_attribute.lower())
        if canonical is None or canonical not in attrs:
            return None
        value = attrs[canonical]
    # Let keepassxc-cli show resolve KeePass field references ({REF:...}).
    if "{REF:" in value:
        return None
    return value


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate redirect targets before following them."""

    https_only: bool
    block_private_ips: bool

    def __init__(self, https_only: bool = False, block_private_ips: bool = False) -> None:
        super().__init__()
        self.https_only = https_only
        self.block_private_ips = block_private_ips

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        target = urllib.parse.urljoin(req.full_url, newurl)
        target_lower = target.lower()
        if not target_lower.startswith(("http://", "https://")):
            raise EnvAliasException(f"Rejected redirect to disallowed scheme: {_sanitize_url(target)!r}")
        if self.https_only and not target_lower.startswith("https://"):
            raise EnvAliasException(f"Rejected non-HTTPS redirect under '--https-only': {_sanitize_url(target)!r}")
        if req.full_url.lower().startswith("https://") and target_lower.startswith("http://"):
            raise EnvAliasException(f"Rejected insecure HTTPS-to-HTTP redirect: {_sanitize_url(target)!r}")
        if self.block_private_ips:
            _validate_host_not_private(target)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get_private_vault_dir() -> str:
    """Return a user-owned 0700 directory inside the system temp directory."""
    uid = os.getuid() if hasattr(os, "getuid") else None
    dir_name = f"env-alias-{uid}" if uid is not None else "env-alias"
    vault_dir = os.path.join(tempfile.gettempdir(), dir_name)

    try:
        os.mkdir(vault_dir, 0o700)
    except FileExistsError:
        pass
    except OSError as e:
        raise EnvAliasException(f"Unable to create vault password directory {vault_dir!r}", detail=e) from e

    try:
        st = os.lstat(vault_dir)
    except OSError as e:
        raise EnvAliasException(f"Unable to inspect vault password directory {vault_dir!r}", detail=e) from e

    if not stat.S_ISDIR(st.st_mode):
        raise EnvAliasException(f"Vault password directory {vault_dir!r} is not a directory.")
    if uid is not None and st.st_uid != uid:
        raise EnvAliasException(f"Vault password directory {vault_dir!r} is not owned by the current user.")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(vault_dir, 0o700)

    return vault_dir


class EnvAliasSource:
    @staticmethod
    def local(filename: Path) -> SourcedContent:
        safe_name = _redact(str(filename))
        logger.debug(f"EnvAliasContent.local(filename={safe_name})")

        content_type = _sniff_content_type(str(filename))

        logger.debug(f"EnvAliasContent.local(filename={safe_name}) > {content_type=}")

        filename = Path(os.path.expanduser(filename))
        safe_name = _redact(str(filename))
        if not os.path.isfile(filename):
            raise EnvAliasException(f"Unable to locate filename={safe_name!r}")

        try:
            with open(filename, encoding="utf-8") as f:
                content = f.read()
        except (OSError, UnicodeDecodeError) as e:
            raise EnvAliasException(f"Unable to read filename={safe_name!r}", detail=e) from e

        if not content:
            raise EnvAliasException(f"Empty content received from filename={safe_name!r}")

        return SourcedContent(
            source=str(filename), source_method=SourceMethod.LOCAL, content=content, content_type=content_type
        )

    @staticmethod
    def remote(
        url: str,
        *,
        https_only: bool = False,
        block_private_ips: bool = False,
    ) -> SourcedContent:
        safe_url = _sanitize_url(url)
        logger.debug(f"EnvAliasContent.remote(url={safe_url!r})")

        def _validate_scheme(u: str) -> None:
            u_lower = u.lower()
            if not u_lower.startswith(("http://", "https://")):
                raise EnvAliasException(f"Rejected URL with disallowed scheme: {_sanitize_url(u)!r}")
            if https_only and not u_lower.startswith("https://"):
                raise EnvAliasException(f"Rejected non-HTTPS URL under '--https-only': {_sanitize_url(u)!r}")

        _validate_scheme(url)
        if block_private_ips:
            _validate_host_not_private(url)

        req = urllib.request.Request(url, headers={"User-Agent": f"{__title__.replace(' ', '')}/{__version__}"})
        opener = urllib.request.build_opener(
            _SafeRedirectHandler(https_only=https_only, block_private_ips=block_private_ips)
        )

        try:
            with opener.open(req, timeout=_REMOTE_TIMEOUT_SECONDS) as res:
                final_url = res.url
                _validate_scheme(final_url)
                raw = res.read(_REMOTE_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _REMOTE_MAX_RESPONSE_BYTES:
                    raise EnvAliasException(
                        f"Response from {safe_url!r} exceeds {_REMOTE_MAX_RESPONSE_BYTES} byte limit"
                    )
                content = raw.decode("utf-8")
                info = res.info()
        except EnvAliasException:
            raise
        except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, UnicodeDecodeError) as e:
            redacted_err = _redact(str(e))
            raise EnvAliasException(
                f"Failed to fetch remote source {safe_url!r}: {redacted_err}", detail=redacted_err
            ) from e

        url_path = urllib.parse.urlparse(final_url).path
        content_type = _sniff_content_type(url_path, info.get("content-type"))

        logger.debug(f"EnvAliasContent.remote({safe_url!r}) > {content_type=}")

        if not content:
            raise EnvAliasException(f"Empty content received from url={safe_url!r}")

        return SourcedContent(
            source=str(url), source_method=SourceMethod.REMOTE, content=content, content_type=content_type
        )

    @staticmethod
    def execute(command_line: str | list[str], timeout: float | None = None) -> SourcedContent:
        effective_timeout = _SUBPROCESS_TIMEOUT_SECONDS if timeout is None else timeout
        display_cmd = " ".join(command_line) if isinstance(command_line, list) else command_line
        logger.debug(f"EnvAliasContent.execute(command_line={_redact(display_cmd)!r})")

        try:
            sp = subprocess.Popen(
                command_line,
                shell=not isinstance(command_line, list),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except (FileNotFoundError, PermissionError, OSError) as e:
            raise EnvAliasException(
                f"EnvAliasSource.execute failed to launch command: {_redact(str(e))}",
                detail=_redact(display_cmd),
            ) from e

        try:
            stdout, stderr = sp.communicate(timeout=effective_timeout)
        except subprocess.TimeoutExpired as e:
            _terminate_timed_out_proc(sp)
            raise EnvAliasException(
                f"EnvAliasSource.execute timed out after {effective_timeout}s.",
                detail=_redact(display_cmd),
            ) from e

        if sp.returncode != 0:
            stdout_return = " ".join(stdout.decode("utf-8", errors="replace").split("\n"))[:256].strip()
            if stdout_return:
                logger.error(f"EnvAliasSource.execute stdout: {_redact(stdout_return)!r}")
            stderr_return = " ".join(stderr.decode("utf-8", errors="replace").split("\n"))[:256].strip()
            raise EnvAliasException(
                f"EnvAliasSource.execute stderr: {_redact(stderr_return)!r}", detail=_redact(display_cmd)
            )

        try:
            content = stdout.decode("utf-8").rstrip("\n")
        except UnicodeDecodeError as e:
            raise EnvAliasException(
                "EnvAliasSource.execute produced non-UTF-8 output.", detail=_redact(display_cmd)
            ) from e
        return SourcedContent(
            source=display_cmd, source_method=SourceMethod.EXECUTE, content=content, content_type=ContentType.TEXT
        )

    @staticmethod
    def stdin(prompt: str) -> SourcedContent:
        logger.debug(f"EnvAliasContent.stdin({prompt=})")
        print(prompt, end="", file=sys.stderr)
        try:
            content = input()
        except EOFError as e:
            raise EnvAliasException("Unexpected EOF while reading from <stdin>.") from e
        return SourcedContent(
            source=prompt, source_method=SourceMethod.STDIN, content=content, content_type=ContentType.TEXT
        )

    @staticmethod
    def getpass(prompt: str) -> SourcedContent:
        logger.debug(f"EnvAliasContent.getpass({prompt=})")
        content = getpass.getpass(prompt=prompt)
        return SourcedContent(
            source=prompt, source_method=SourceMethod.GETPASS, content=content, content_type=ContentType.TEXT
        )

    @staticmethod
    def keepass(filename: Path, password: str, selector: str | None) -> SourcedContent:
        safe_selector = _redact(selector) if selector is not None else None
        safe_name = _redact(str(filename))
        logger.debug(f"EnvAliasSource.keepass(filename={safe_name}, password=<password>, selector={safe_selector!r})")

        keepassxc_cli = shutil.which("keepassxc-cli")
        if not keepassxc_cli:
            raise EnvAliasException("Unable to locate required binary 'keepassxc-cli', is it installed?")

        filename = Path(os.path.expanduser(filename))
        if not os.path.isfile(filename):
            raise EnvAliasException(f"Unable to locate file {_redact(str(filename))!r}")

        if not selector or ":" not in selector:
            raise EnvAliasException(
                "Malformed keepass selector; must provide keepass-path to entry -and- "
                "the attribute name using a ':' separator in between."
            )

        keepass_path, keepass_attribute = selector.rsplit(":", 1)
        if not keepass_path or not keepass_attribute:
            raise EnvAliasException(
                "Malformed keepass selector; both keepass-path and attribute name must be non-empty."
            )

        # P1-2: build an argv list (no shell=True) and deliver the password via
        # stdin, instead of interpolating selector/source values into a shell
        # string. This removes the keepass shell-injection surface and keeps the
        # password off the command line and out of the child environment
        # entirely (it never touches os.environ, so there is nothing to clean up
        # on the success or failure path — P1-1 parity is trivially satisfied).
        command = [
            keepassxc_cli,
            "show",
            "--quiet",
            "--show-protected",
            "--attributes",
            keepass_attribute,
            "--",
            str(filename),
            keepass_path,
        ]
        logger.debug(f"EnvAliasSource.keepass(command={_redact(' '.join(command))!r})")

        returncode, stdout, stderr = EnvAliasSource._keepass_run(command=command, password=password)

        if returncode != 0:
            stderr_return = " ".join(stderr.decode("utf-8", errors="replace").split("\n"))[:256].strip()
            raise EnvAliasException(
                f"EnvAliasSource.keepass stderr: {_redact(stderr_return)!r}",
                detail=_redact(" ".join(command)),
            )

        try:
            content = stdout.decode("utf-8").rstrip("\n")
        except UnicodeDecodeError as e:
            raise EnvAliasException(
                "EnvAliasSource.keepass produced non-UTF-8 output.",
                detail=_redact(" ".join(command)),
            ) from e
        return SourcedContent(
            source=str(filename),
            source_method=SourceMethod.KEEPASS,
            content=content,
            content_type=ContentType.TEXT,
        )

    @staticmethod
    def keepass_export(filename: Path, password: str) -> dict[str, dict[str, str]]:
        """Unlock a KeePass database once and export all live entries as a lookup dict."""
        safe_name = _redact(str(filename))
        logger.debug(f"EnvAliasSource.keepass_export(filename={safe_name}, password=<password>)")

        keepassxc_cli = shutil.which("keepassxc-cli")
        if not keepassxc_cli:
            raise EnvAliasException("Unable to locate required binary 'keepassxc-cli', is it installed?")

        filename = Path(os.path.expanduser(filename))
        if not os.path.isfile(filename):
            raise EnvAliasException(f"Unable to locate file {_redact(str(filename))!r}")

        command = [keepassxc_cli, "export", "--quiet", "--format", "xml", "--", str(filename)]
        returncode, stdout, stderr = EnvAliasSource._keepass_run(command=command, password=password)

        if returncode != 0:
            stderr_return = " ".join(stderr.decode("utf-8", errors="replace").split("\n"))[:256].strip()
            raise EnvAliasException(
                f"EnvAliasSource.keepass stderr: {_redact(stderr_return)!r}",
                detail=_redact(" ".join(command)),
            )

        try:
            xml_text = stdout.decode("utf-8")
        except UnicodeDecodeError as e:
            raise EnvAliasException(
                "EnvAliasSource.keepass produced non-UTF-8 output.",
                detail=_redact(" ".join(command)),
            ) from e
        return _parse_keepass_xml(xml_text)

    @staticmethod
    def _keepass_run(command: list[str], password: str) -> tuple[int, bytes, bytes]:
        """Run a keepassxc-cli command, feeding the password via stdin.

        Split out so tests can stub the subprocess without a real database.
        Returns ``(returncode, stdout, stderr)``.
        """
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stdout, stderr = proc.communicate(input=password.encode("utf-8"), timeout=_SUBPROCESS_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as e:
            _terminate_timed_out_proc(proc)
            raise EnvAliasException(
                f"EnvAliasSource.keepass timed out after {_SUBPROCESS_TIMEOUT_SECONDS}s.",
                detail=_redact(" ".join(command)),
            ) from e
        return proc.returncode, stdout, stderr

    @staticmethod
    def ansible_vault(filename: Path, password: str) -> SourcedContent:
        logger.debug(f"EnvAliasSource.ansible_vault(filename={_redact(str(filename))}, password=<password>)")

        ansible_vault = shutil.which("ansible-vault")
        if not ansible_vault:
            raise EnvAliasException("Unable to locate required binary 'ansible-vault', is it installed?")

        filename = Path(os.path.expanduser(filename))
        if not os.path.isfile(filename):
            raise EnvAliasException(f"Unable to locate file {_redact(str(filename))!r}")

        # Use an ephemeral random path inside the user-private 0700 vault dir
        # and pass secrets only via the child process's env dict (never mutating
        # os.environ, and never using shell=True).
        random_envvar = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(16))

        fd, ephemeral_path = tempfile.mkstemp(prefix="env-alias-vault-", dir=_get_private_vault_dir())
        script_content = (
            textwrap.dedent(f"""
            #!/bin/sh
            printf '%s\\n' "${"{" + random_envvar + "}"}"
        """).strip()
            + "\n"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(script_content)
            os.chmod(ephemeral_path, 0o700)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(ephemeral_path)
            raise

        command = [ansible_vault, "decrypt", "--output", "-", "--", str(filename)]
        child_env = {
            **os.environ,
            random_envvar: password,
            "ANSIBLE_VAULT_PASSWORD_FILE": ephemeral_path,
        }
        logger.debug(f"EnvAliasSource.ansible_vault(command={_redact(' '.join(command))!r})")

        try:
            returncode, stdout, stderr = EnvAliasSource._ansible_vault_run(command=command, env=child_env)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(ephemeral_path)

        if returncode != 0:
            stderr_return = " ".join(stderr.decode("utf-8", errors="replace").split("\n"))[:256].strip()
            raise EnvAliasException(
                f"EnvAliasSource.ansible_vault stderr: {_redact(stderr_return)!r}",
                detail=_redact(" ".join(command)),
            )

        try:
            content = stdout.decode("utf-8").rstrip("\n")
        except UnicodeDecodeError as e:
            raise EnvAliasException(
                "EnvAliasSource.ansible_vault produced non-UTF-8 output.",
                detail=_redact(" ".join(command)),
            ) from e

        return SourcedContent(
            source=str(filename),
            source_method=SourceMethod.ANSIBLE_VAULT,
            content=content,
            content_type=ContentType.YAML,
        )

    @staticmethod
    def _ansible_vault_run(command: list[str], env: dict[str, str]) -> tuple[int, bytes, bytes]:
        """Run an ansible-vault command with an explicit argv list and env dict.

        Split out so tests can stub the subprocess without a real vault file.
        Returns ``(returncode, stdout, stderr)``.
        """
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            stdout, stderr = proc.communicate(timeout=_SUBPROCESS_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as e:
            _terminate_timed_out_proc(proc)
            raise EnvAliasException(
                f"EnvAliasSource.ansible_vault timed out after {_SUBPROCESS_TIMEOUT_SECONDS}s.",
                detail=_redact(" ".join(command)),
            ) from e
        return proc.returncode, stdout, stderr

    @staticmethod
    def ansible_vault_password_file(password: str) -> SourcedContent:
        logger.debug("EnvAliasSource.ansible_vault_password_file(password=<password>)")

        password_shake_2rounds = EnvAliasSource.sha256_shaker(value=password, rounds=2)  # produces a consistent value
        # Ensure env-var name starts with a letter (required by POSIX). The hash
        # output contains digits, so map a leading digit to a letter by adding
        # the ASCII offset between '0' and 'A'.
        h = password_shake_2rounds.upper()[:11]
        envvar_name = chr(ord(h[0]) + 17) + h[1:] if h[0].isdigit() else h

        ansible_vault_password_script = (
            textwrap.dedent(
                f"""
                #!/bin/sh
                printf '%s\\n' "${"{" + envvar_name + "}"}"
            """
            ).strip()
            + "\n"
        )

        password_shake_4rounds = EnvAliasSource.sha256_shaker(value=password, rounds=4)  # produces a consistent value
        vault_dir = _get_private_vault_dir()
        vault_password_file = os.path.join(vault_dir, password_shake_4rounds.lower()[0:12])

        uid = os.getuid() if hasattr(os, "getuid") else None
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        try:
            fd = os.open(vault_password_file, flags, 0o700)
        except FileExistsError:
            try:
                st = os.lstat(vault_password_file)
            except OSError as e:
                raise EnvAliasException(
                    f"Unable to inspect vault password file {vault_password_file!r}", detail=e
                ) from e
            if not stat.S_ISREG(st.st_mode) or (uid is not None and st.st_uid != uid):
                raise EnvAliasException(
                    f"Existing vault password file {vault_password_file!r} is not a regular file owned by current user."
                ) from None
            existing_content: str | None = None
            read_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                rfd = os.open(vault_password_file, read_flags)
            except OSError:
                existing_content = None
            else:
                with os.fdopen(rfd, "r", encoding="utf-8") as f:
                    try:
                        existing_content = f.read()
                    except (OSError, UnicodeDecodeError):
                        existing_content = None
            if existing_content != ansible_vault_password_script:
                tmp_fd, tmp_path = tempfile.mkstemp(prefix=".vault-pw-", dir=vault_dir)
                try:
                    with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
                        f.write(ansible_vault_password_script)
                    os.chmod(tmp_path, 0o700)
                    os.replace(tmp_path, vault_password_file)
                except OSError as e:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_path)
                    raise EnvAliasException(
                        f"Unable to rewrite vault password file {vault_password_file!r}", detail=e
                    ) from e
            elif stat.S_IMODE(st.st_mode) != 0o700:
                os.chmod(vault_password_file, 0o700)
        except OSError as e:
            raise EnvAliasException(f"Unable to create vault password file {vault_password_file!r}", detail=e) from e
        else:
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(ansible_vault_password_script)
                os.chmod(vault_password_file, 0o700)
            except OSError as e:
                with contextlib.suppress(OSError):
                    os.unlink(vault_password_file)
                raise EnvAliasException(f"Unable to write vault password file {vault_password_file!r}", detail=e) from e
            except Exception:
                with contextlib.suppress(OSError):
                    os.unlink(vault_password_file)
                raise

        return SourcedContent(
            source=envvar_name,
            source_method=SourceMethod.ANSIBLE_VAULT_PASSWORD_FILE,
            content=vault_password_file,
            content_type=ContentType.TEXT,
        )

    @staticmethod
    def sops(filename: Path) -> SourcedContent:
        """Decrypt a SOPS-encrypted file via argv list (no shell=True)."""
        logger.debug(f"EnvAliasSource.sops(filename={_redact(str(filename))})")

        sops_bin = shutil.which("sops")
        if not sops_bin:
            raise EnvAliasException("Unable to locate required binary 'sops', is it installed?")

        filename = Path(os.path.expanduser(filename))
        safe_name = _redact(str(filename))
        if not os.path.isfile(filename):
            raise EnvAliasException(f"Unable to locate file {safe_name!r}")

        command = [sops_bin, "--decrypt", "--", str(filename)]
        logger.debug(f"EnvAliasSource.sops(command={_redact(' '.join(command))!r})")

        returncode, stdout, stderr = EnvAliasSource._sops_run(command=command)

        if returncode != 0:
            stderr_return = " ".join(stderr.decode("utf-8", errors="replace").split("\n"))[:256].strip()
            raise EnvAliasException(
                f"EnvAliasSource.sops stderr: {_redact(stderr_return)!r}",
                detail=_redact(" ".join(command)),
            )

        try:
            content = stdout.decode("utf-8").rstrip("\n")
        except UnicodeDecodeError as e:
            raise EnvAliasException(
                "EnvAliasSource.sops produced non-UTF-8 output.",
                detail=_redact(" ".join(command)),
            ) from e

        if not content:
            raise EnvAliasException(f"Empty content received from SOPS file {safe_name!r}")

        # Strip common trailing .enc / .sops markers so e.g. secrets.yaml.enc
        # or .env.sops still auto-sniffs its underlying format.
        sniff_name = re.sub(r"\.(enc|sops)$", "", str(filename), flags=re.IGNORECASE)
        content_type = _sniff_content_type(sniff_name)
        logger.debug(f"EnvAliasSource.sops(filename={safe_name}) > {content_type=}")

        return SourcedContent(
            source=str(filename),
            source_method=SourceMethod.SOPS,
            content=content,
            content_type=content_type,
        )

    @staticmethod
    def _sops_run(command: list[str]) -> tuple[int, bytes, bytes]:
        """Run a sops command with an explicit argv list.

        Split out so tests can stub the subprocess without a real sops binary or key.
        """
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stdout, stderr = proc.communicate(timeout=_SUBPROCESS_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as e:
            _terminate_timed_out_proc(proc)
            raise EnvAliasException(
                f"EnvAliasSource.sops timed out after {_SUBPROCESS_TIMEOUT_SECONDS}s.",
                detail=_redact(" ".join(command)),
            ) from e
        return proc.returncode, stdout, stderr

    @staticmethod
    def sha256_shaker(value: str | bytes, rounds: int = 1, salt: str = _SALT_SHAKE, _round_count: int = 0) -> str:
        if _round_count == rounds:
            raw = value.encode("utf-8") if isinstance(value, str) else value
            return base64.b64encode(raw, altchars=b"az").decode()

        h = hashlib.sha256()
        if isinstance(value, str):
            value = value.encode("utf8")
        h.update(salt.encode() + value)

        return EnvAliasSource.sha256_shaker(value=h.digest(), rounds=rounds, salt=salt, _round_count=_round_count + 1)


class SourceStrategy(NamedTuple):
    name: str
    matches: Callable[[EnvAliasDefinition], bool]
    fetch: Callable[[EnvAliasDefinition], SourcedContent]


SOURCE_STRATEGIES: list[SourceStrategy] = [
    SourceStrategy(
        name="keepass",
        matches=lambda d: bool(d.source and d.keepass_password is not None),
        fetch=lambda d: EnvAliasSource.keepass(
            filename=Path(d.source or ""),
            password=d.keepass_password or "",
            selector=d.selector if isinstance(d.selector, str) else None,
        ),
    ),
    SourceStrategy(
        name="ansible_vault",
        matches=lambda d: bool(d.source and d.ansible_vault_password is not None),
        fetch=lambda d: EnvAliasSource.ansible_vault(
            filename=Path(d.source or ""),
            password=d.ansible_vault_password or "",
        ),
    ),
    SourceStrategy(
        name="ansible_vault_password_file",
        matches=lambda d: bool(d.ansible_vault_password and d.ansible_vault_password_file),
        fetch=lambda d: EnvAliasSource.ansible_vault_password_file(
            password=d.ansible_vault_password or "",
        ),
    ),
    SourceStrategy(
        name="sops",
        matches=lambda d: bool(d.source and d.sops),
        fetch=lambda d: EnvAliasSource.sops(filename=Path(d.source or "")),
    ),
    SourceStrategy(
        name="remote",
        matches=lambda d: bool(d.source and d.source.lower().startswith(("http://", "https://"))),
        fetch=lambda d: EnvAliasSource.remote(url=d.source or ""),
    ),
    SourceStrategy(
        name="stdin",
        matches=lambda d: bool(d.source and d.source == "<stdin>"),
        fetch=lambda d: EnvAliasSource.stdin(prompt=f"Enter {d.name!r} value using <stdin>: "),
    ),
    SourceStrategy(
        name="getpass",
        matches=lambda d: bool(d.source and d.source == "<getpass>"),
        fetch=lambda d: EnvAliasSource.getpass(prompt=f"Enter {d.name!r} value using <getpass>: "),
    ),
    SourceStrategy(
        name="local",
        matches=lambda d: bool(d.source),
        fetch=lambda d: EnvAliasSource.local(filename=Path(d.source or "")),
    ),
    SourceStrategy(
        name="exec",
        matches=lambda d: bool(d.exec_),
        fetch=lambda d: EnvAliasSource.execute(command_line=d.exec_ or "", timeout=d.exec_timeout),
    ),
]
