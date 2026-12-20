"""Secret cleanup regression tests.

Secret cleanup was a no-op on the Python side
(``os.unsetenv`` does not update ``os.environ``) and is skipped entirely on
error paths (no ``try/finally``). After a failed keepass/vault fetch, the
password stays in ``os.environ`` and is inherited by every later ``exec:``
step; ``ANSIBLE_VAULT_PASSWORD_FILE`` stays set and the temp password script
is never unlinked.

These tests mock ``EnvAliasSource.execute`` and ``shutil.which`` so they run
without keepassxc-cli or ansible-vault installed.
"""

import base64
import glob
import hashlib
import logging
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from env_alias.exceptions import EnvAliasException
from env_alias.lib import source as source_mod
from env_alias.lib.definitions import EnvAliasDefinitions
from env_alias.lib.generator import EnvAliasGenerator
from env_alias.lib.logger import LoggingFormatterWrapper
from env_alias.lib.source import EnvAliasSource, _redact, _secrets_to_redact
from env_alias.models.constants import ShellType

PASSWORD = "super-secret-password-12345"


def _make_fake_file(tmp_path: Path) -> Path:
    f = tmp_path / "data.kdbx"
    f.write_text("dummy")
    return f


def _environ_has_value(value: str) -> str | None:
    """Return the key in os.environ whose value equals `value`, or None."""
    for k, v in os.environ.items():
        if v == value:
            return k
    return None


# ---------------------------------------------------------------------------
# keepass
# ---------------------------------------------------------------------------


def test_keepass_success_cleans_password_from_environ(tmp_path: Path) -> None:
    f = _make_fake_file(tmp_path)
    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
        patch.object(EnvAliasSource, "_keepass_run", return_value=(0, b"secret-value", b"")),
    ):
        EnvAliasSource.keepass(filename=f, password=PASSWORD, selector="group/entry:Attribute")
    assert _environ_has_value(PASSWORD) is None, "password leaked into os.environ after successful keepass fetch"


def test_keepass_failure_cleans_password_from_environ(tmp_path: Path) -> None:
    f = _make_fake_file(tmp_path)
    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
        patch.object(EnvAliasSource, "_keepass_run", return_value=(1, b"", b"wrong password")),
        pytest.raises(EnvAliasException),
    ):
        EnvAliasSource.keepass(filename=f, password=PASSWORD, selector="group/entry:Attribute")
    assert _environ_has_value(PASSWORD) is None, "password leaked into os.environ after failed keepass fetch"


def test_keepass_hostile_selector_not_executed(tmp_path: Path) -> None:
    """P1-2: a hostile selector is passed as one argv element, never shell-executed."""
    f = _make_fake_file(tmp_path)
    pwn_file = tmp_path / "ea_pwn"
    hostile_attr = f'att"; touch {pwn_file} ; echo "'

    captured: list[list[str]] = []

    def fake_run(command: list[str], password: str) -> tuple[int, bytes, bytes]:
        captured.append(command)
        return (0, b"ok-value", b"")

    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
        patch.object(EnvAliasSource, "_keepass_run", side_effect=fake_run),
    ):
        EnvAliasSource.keepass(filename=f, password=PASSWORD, selector=f"group/entry:{hostile_attr}")

    # The hostile attribute was delivered as a single argv element...
    assert captured and hostile_attr in captured[0]
    # ...and was NOT executed as a shell command (no side-effect file).
    assert not pwn_file.exists()
    # The password must not touch os.environ.
    assert _environ_has_value(PASSWORD) is None


# ---------------------------------------------------------------------------
# ansible_vault
# ---------------------------------------------------------------------------


def test_ansible_vault_success_cleans_password_and_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    f = _make_fake_file(tmp_path)
    captured_env: list[dict[str, str]] = []

    def fake_run(command: list[str], env: dict[str, str]) -> tuple[int, bytes, bytes]:
        captured_env.append(env)
        assert os.path.isfile(env["ANSIBLE_VAULT_PASSWORD_FILE"])
        return (0, b"key: decrypted\n", b"")

    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/ansible-vault"),
        patch.object(EnvAliasSource, "_ansible_vault_run", side_effect=fake_run),
    ):
        result = EnvAliasSource.ansible_vault(filename=f, password=PASSWORD)

    assert result.content == "key: decrypted"
    assert _environ_has_value(PASSWORD) is None, "password leaked into os.environ after successful vault decrypt"
    assert "ANSIBLE_VAULT_PASSWORD_FILE" not in os.environ
    assert not os.path.exists(captured_env[0]["ANSIBLE_VAULT_PASSWORD_FILE"])


def test_ansible_vault_preserves_existing_password_file_env(tmp_path: Path, monkeypatch) -> None:
    """ansible_vault() must not clobber a pre-existing ANSIBLE_VAULT_PASSWORD_FILE in os.environ."""
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setenv("ANSIBLE_VAULT_PASSWORD_FILE", "/custom/vault-pass.sh")
    f = _make_fake_file(tmp_path)

    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/ansible-vault"),
        patch.object(EnvAliasSource, "_ansible_vault_run", return_value=(0, b"ok\n", b"")),
    ):
        EnvAliasSource.ansible_vault(filename=f, password=PASSWORD)

    assert os.environ.get("ANSIBLE_VAULT_PASSWORD_FILE") == "/custom/vault-pass.sh"


def test_ansible_vault_hostile_filename_not_shell_executed(tmp_path: Path, monkeypatch) -> None:
    """Vault filename with shell metacharacters is passed as one argv element, never via shell=True."""
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.chdir(tmp_path)
    pwn_file = tmp_path / "vault_pwn"
    hostile = tmp_path / 'v"; touch vault_pwn; echo "$HOME".vault'
    hostile.write_text("dummy")

    captured_cmds: list[list[str]] = []

    def fake_run(command: list[str], env: dict[str, str]) -> tuple[int, bytes, bytes]:
        captured_cmds.append(command)
        return (0, b"ok\n", b"")

    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/ansible-vault"),
        patch.object(EnvAliasSource, "_ansible_vault_run", side_effect=fake_run),
    ):
        EnvAliasSource.ansible_vault(filename=hostile, password=PASSWORD)

    assert captured_cmds == [["/usr/bin/ansible-vault", "decrypt", "--output", "-", "--", str(hostile)]]
    assert not pwn_file.exists()


def test_ansible_vault_ephemeral_script_preserves_echo_special_password(tmp_path: Path, monkeypatch) -> None:
    """Ephemeral decrypt helper script must use printf so -n and backslashes survive."""
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    f = _make_fake_file(tmp_path)
    tricky_pw = r"-n back\nslash\\end"

    def fake_run(command: list[str], env: dict[str, str]) -> tuple[int, bytes, bytes]:
        proc = subprocess.run(
            [env["ANSIBLE_VAULT_PASSWORD_FILE"]],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc.stdout == f"{tricky_pw}\n"
        return (0, b"ok\n", b"")

    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/ansible-vault"),
        patch.object(EnvAliasSource, "_ansible_vault_run", side_effect=fake_run),
    ):
        EnvAliasSource.ansible_vault(filename=f, password=tricky_pw)


def test_ansible_vault_failure_cleans_password_and_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    f = _make_fake_file(tmp_path)
    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/ansible-vault"),
        patch.object(EnvAliasSource, "_ansible_vault_run", return_value=(1, b"", b"wrong password")),
        pytest.raises(EnvAliasException),
    ):
        EnvAliasSource.ansible_vault(filename=f, password=PASSWORD)

    assert _environ_has_value(PASSWORD) is None, "password leaked into os.environ after failed vault decrypt"
    assert "ANSIBLE_VAULT_PASSWORD_FILE" not in os.environ
    leftover = glob.glob(str(tmp_path / "env-alias-vault-*"))
    assert not leftover, f"temp password script left on disk after failed vault decrypt: {leftover}"


# ---------------------------------------------------------------------------
# Redaction, exception wrapping, and logger hygiene
# ---------------------------------------------------------------------------


def test_execute_failure_redacts_stdout_and_stderr(caplog) -> None:
    secret = "super-secret-exec-token"
    _secrets_to_redact["TOK"] = secret
    try:
        with pytest.raises(EnvAliasException) as exc_info:
            EnvAliasSource.execute(f"printf '{secret}-out'; printf '{secret}-err' >&2; exit 1")
        assert secret not in str(exc_info.value)
        assert "<redacted>-err" in str(exc_info.value)
        assert secret not in caplog.text
        assert "<redacted>-out" in caplog.text
    finally:
        _secrets_to_redact.clear()


def test_secrets_registry_cleared_after_generate(config_file, capsys) -> None:
    f = config_file("    MY_SEC:\n        value: 'top-secret-value'\n")
    EnvAliasGenerator(config_file=f).generate()
    capsys.readouterr()
    assert _secrets_to_redact == {}

    f_fail = config_file("    MY_SEC:\n        value: 'top-secret-value'\n    BAD:\n        exec: 'exit 1'\n")
    with pytest.raises(EnvAliasException):
        EnvAliasGenerator(config_file=f_fail).generate()
    assert _secrets_to_redact == {}


def test_binary_files_and_stdin_eof_wrap_as_envalias_exception(tmp_path: Path, monkeypatch) -> None:
    bad_file = tmp_path / "binary.dat"
    bad_file.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(EnvAliasException):
        EnvAliasSource.local(bad_file)
    with pytest.raises(EnvAliasException):
        EnvAliasDefinitions().load_definitions(bad_file)

    monkeypatch.setattr("builtins.input", lambda: (_ for _ in ()).throw(EOFError()))
    with pytest.raises(EnvAliasException, match="Unexpected EOF"):
        EnvAliasSource.stdin("prompt: ")


def test_logger_formatter_respects_colorize_false_and_preserves_record(monkeypatch) -> None:
    fmt_off = LoggingFormatterWrapper(fmt="%(levelname)s: %(message)s", colorize_levelname=False)
    assert fmt_off.colorize_levelname is False

    fmt_on = LoggingFormatterWrapper(fmt="%(levelname)s: %(message)s", colorize_levelname=True)
    record = logging.LogRecord("env-alias", logging.ERROR, __file__, 1, "boom", (), None)
    monkeypatch.setattr("sys.stderr.isatty", lambda: True)
    monkeypatch.delenv("NO_COLOR", raising=False)
    formatted = fmt_on.format(record)
    assert "\x1b[" in formatted
    assert record.levelname == "ERROR"  # not permanently mutated

    monkeypatch.setattr("sys.stderr.isatty", lambda: False)
    plain = fmt_on.format(record)
    assert "\x1b[" not in plain


def test_build_export_does_not_log_raw_value_under_debug(
    tmp_path: Path, monkeypatch, config_file, caplog, capsys
) -> None:
    """build_export() must never log raw env_value or inline ansible_vault_password under DEBUG."""
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    vault_pw = "inline-super-secret-vault-pw-999"
    f = config_file(
        f"    ANSIBLE_VAULT_PASSWORD_FILE:\n"
        f"        ansible_vault_password: '{vault_pw}'\n"
        f"        ansible_vault_password_file: true\n"
    )
    gen = EnvAliasGenerator(config_file=f)
    with caplog.at_level(logging.DEBUG, logger="env-alias"):
        gen.generate()
        gen.build_export("SHORT_SEC", "xy")
        gen.build_export("FISH_SEC", "fish-secret-value-42", shell=ShellType.FISH)

    capsys.readouterr()
    assert vault_pw not in caplog.text
    assert "fish-secret-value-42" not in caplog.text
    assert "'xy'" not in caplog.text
    assert "<redacted>" in caplog.text


def test_redact_sorts_longest_first() -> None:
    """Shorter secrets must not partially redact longer secrets containing them."""
    secrets_map = {"SHORT": "secret", "LONG": "my-secret-token"}
    assert _redact("url?tok=my-secret-token", secrets_map) == "url?tok=<redacted>"


def test_generate_restores_os_environ_on_success_and_failure(config_file, capsys) -> None:
    """generate() must restore os.environ in finally: so library callers suffer no secret pollution."""
    os.environ["EXISTING_KEEP"] = "original-value"
    try:
        f_ok = config_file(
            "    INTERNAL_SEC:\n"
            "        name: null\n"
            "        value: 'hidden-secret'\n"
            "    EXPORTED_SEC:\n"
            "        value: 'public-secret'\n"
            "    EXISTING_KEEP:\n"
            "        value: 'overwritten-during-run'\n"
        )
        EnvAliasGenerator(config_file=f_ok).generate()
        capsys.readouterr()
        assert "INTERNAL_SEC" not in os.environ
        assert "EXPORTED_SEC" not in os.environ
        assert os.environ["EXISTING_KEEP"] == "original-value"

        f_fail = config_file(
            "    LEAK_CANDIDATE:\n        value: 'should-not-stick'\n    FAIL_STEP:\n        exec: 'exit 1'\n"
        )
        with pytest.raises(EnvAliasException):
            EnvAliasGenerator(config_file=f_fail).generate()
        assert "LEAK_CANDIDATE" not in os.environ
        assert os.environ["EXISTING_KEEP"] == "original-value"
    finally:
        os.environ.pop("EXISTING_KEEP", None)


def test_ansible_vault_password_file_rewrites_empty_or_corrupted_file(tmp_path: Path, monkeypatch) -> None:
    """Existing empty or corrupted vault password file must be atomically rewritten."""
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    pw = "rewrite-test-password"

    first = EnvAliasSource.ansible_vault_password_file(password=pw)
    expected_script = Path(first.content).read_text(encoding="utf-8")

    # Truncate to empty
    Path(first.content).write_text("", encoding="utf-8")
    os.chmod(first.content, 0o644)
    second = EnvAliasSource.ansible_vault_password_file(password=pw)
    assert second.content == first.content
    assert Path(second.content).read_text(encoding="utf-8") == expected_script
    assert stat.S_IMODE(os.lstat(second.content).st_mode) == 0o700

    # Corrupt with non-UTF-8 bytes
    Path(first.content).write_bytes(b"\xff\xfe\x00corrupt")
    third = EnvAliasSource.ansible_vault_password_file(password=pw)
    assert Path(third.content).read_text(encoding="utf-8") == expected_script
    assert stat.S_IMODE(os.lstat(third.content).st_mode) == 0o700


def test_sha256_shaker_forwards_custom_salt_across_rounds() -> None:
    """Custom salt must be applied on every recursive round of sha256_shaker()."""
    custom_salt = "custom-salt-value"
    actual = EnvAliasSource.sha256_shaker(value="my-password", rounds=3, salt=custom_salt)

    digest: bytes = b"my-password"
    for _ in range(3):
        digest = hashlib.sha256(custom_salt.encode() + digest).digest()
    expected = base64.b64encode(digest, altchars=b"az").decode()
    assert actual == expected


def test_keepass_selector_rsplit_option_terminator_and_encoding(tmp_path: Path) -> None:
    """keepass() uses rsplit(':', 1), passes '--', rejects empty parts, and handles non-UTF-8 safely."""
    f = _make_fake_file(tmp_path)
    captured: list[list[str]] = []

    def fake_run(command: list[str], password: str) -> tuple[int, bytes, bytes]:
        captured.append(command)
        return (0, b"val\n", b"")

    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
        patch.object(EnvAliasSource, "_keepass_run", side_effect=fake_run),
    ):
        res = EnvAliasSource.keepass(filename=f, password=PASSWORD, selector="group/https://example.com:Password")
    assert res.content == "val"
    assert captured == [
        [
            "/usr/bin/keepassxc-cli",
            "show",
            "--quiet",
            "--show-protected",
            "--attributes",
            "Password",
            "--",
            str(f),
            "group/https://example.com",
        ]
    ]

    for bad_selector in (None, "", "no-colon", ":Password", "group/entry:", ":"):
        with (
            patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
            pytest.raises(EnvAliasException, match="Malformed keepass selector"),
        ):
            EnvAliasSource.keepass(filename=f, password=PASSWORD, selector=bad_selector)

    # Non-UTF-8 stderr must not raise uncaught UnicodeDecodeError
    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
        patch.object(EnvAliasSource, "_keepass_run", return_value=(1, b"", b"\xff\xfe bad")),
        pytest.raises(EnvAliasException, match="EnvAliasSource.keepass stderr"),
    ):
        EnvAliasSource.keepass(filename=f, password=PASSWORD, selector="group/entry:Password")

    # Non-UTF-8 stdout must raise EnvAliasException
    with (
        patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
        patch.object(EnvAliasSource, "_keepass_run", return_value=(0, b"\xff\xfe", b"")),
        pytest.raises(EnvAliasException, match="non-UTF-8"),
    ):
        EnvAliasSource.keepass(filename=f, password=PASSWORD, selector="group/entry:Password")


def test_subprocess_timeouts_raise_envalias_exception(monkeypatch) -> None:
    """All subprocess runners must abort with EnvAliasException on timeout."""
    monkeypatch.setattr(source_mod, "_SUBPROCESS_TIMEOUT_SECONDS", 0.05)
    sleep_cmd = [sys.executable, "-c", "import time; time.sleep(5)"]

    with pytest.raises(EnvAliasException, match="timed out"):
        EnvAliasSource.execute(f"{sys.executable} -c 'import time; time.sleep(5)'")

    with pytest.raises(EnvAliasException, match="timed out"):
        EnvAliasSource._keepass_run(sleep_cmd, password="pw")

    with pytest.raises(EnvAliasException, match="timed out"):
        EnvAliasSource._ansible_vault_run(sleep_cmd, env=os.environ.copy())

    with pytest.raises(EnvAliasException, match="timed out"):
        EnvAliasSource._sops_run(sleep_cmd)
