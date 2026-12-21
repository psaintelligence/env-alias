"""Regression tests for audit fixes (caching, globs, dotenv, NUL guard, --check, security)."""

import logging
import os
import stat
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from env_alias.exceptions import EnvAliasException
from env_alias.lib import source as source_mod
from env_alias.lib.generator import EnvAliasGenerator
from env_alias.lib.selector import EnvAliasSelector
from env_alias.lib.source import EnvAliasSource, _sanitize_url, _secrets_to_redact
from env_alias.main import entrypoint


def _run(*argv: str):
    with patch("sys.argv", ["env-alias", *argv]):
        try:
            entrypoint()
        except SystemExit as e:
            return e.code
    return None


# ---------------------------------------------------------------------------
# 1. Per-run source caching & invalidation
# ---------------------------------------------------------------------------


class TestSourceCaching:
    def test_local_source_cached_per_run_and_cleared(self, tmp_path: Path, config_file, capsys):
        data = tmp_path / "data.json"
        data.write_text('{"a": "one", "b": "two", "c": "three"}')
        f = config_file(
            f'    A:\n        source: "{data}"\n        selector: a\n'
            f'    B:\n        source: "{data}"\n        selector: b\n'
            f'    C:\n        source: "{data}"\n        selector: c\n'
        )
        gen = EnvAliasGenerator(config_file=f)
        with patch.object(EnvAliasSource, "local", wraps=EnvAliasSource.local) as spy:
            gen.generate()
        assert spy.call_count == 1
        assert gen._source_cache is None
        out = capsys.readouterr().out
        assert " export \"A\"='one'" in out
        assert " export \"B\"='two'" in out
        assert " export \"C\"='three'" in out

    def test_remote_sops_and_vault_sources_cached(self, tmp_path: Path, config_file, capsys):
        # Remote
        fake_res = MagicMock()
        fake_res.__enter__.return_value = fake_res
        fake_res.url = "https://example.com/cfg.json"
        fake_res.read.return_value = b'{"x": "1", "y": "2"}'
        fake_res.info.return_value = {"content-type": "application/json"}
        fake_opener = MagicMock()
        fake_opener.open.return_value = fake_res
        f_remote = config_file(
            '    X:\n        source: "https://example.com/cfg.json"\n        selector: x\n'
            '    Y:\n        source: "https://example.com/cfg.json"\n        selector: y\n'
        )
        with patch("env_alias.lib.source.urllib.request.build_opener", return_value=fake_opener):
            EnvAliasGenerator(config_file=f_remote).generate()
        assert fake_opener.open.call_count == 1
        capsys.readouterr()

        # SOPS
        enc = tmp_path / "secrets.enc.yaml"
        enc.write_text("cipher")
        f_sops = config_file(
            f'    S1:\n        source: "{enc}"\n        sops: true\n        selector: s1\n'
            f'    S2:\n        source: "{enc}"\n        sops: true\n        selector: s2\n'
        )
        with (
            patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/sops"),
            patch.object(EnvAliasSource, "_sops_run", return_value=(0, b"s1: a\ns2: b\n", b"")) as spy_sops,
        ):
            EnvAliasGenerator(config_file=f_sops).generate()
        assert spy_sops.call_count == 1
        capsys.readouterr()

        # Ansible Vault
        vault = tmp_path / "secrets.vault"
        vault.write_text("vault-cipher")
        f_vault = config_file(
            f'    V1:\n        source: "{vault}"\n        ansible_vault_password: "pw"\n        selector: v1\n'
            f'    V2:\n        source: "{vault}"\n        ansible_vault_password: "pw"\n        selector: v2\n'
        )
        with (
            patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/ansible-vault"),
            patch.object(EnvAliasSource, "_ansible_vault_run", return_value=(0, b"v1: a\nv2: b\n", b"")) as spy_vault,
        ):
            EnvAliasGenerator(config_file=f_vault).generate()
        assert spy_vault.call_count == 1
        capsys.readouterr()

    def test_exec_invalidates_source_cache_and_run_clears_on_failure(self, tmp_path: Path, config_file, capsys):
        data = tmp_path / "mutable.txt"
        data.write_text("before\n")
        f = config_file(
            f'    BEFORE:\n        source: "{data}"\n        selector: 1\n'
            f"    MUTATE:\n        name: null\n        exec: \"printf 'after\\\\n' > '{data}'\"\n"
            f'    AFTER:\n        source: "{data}"\n        selector: 1\n'
        )
        EnvAliasGenerator(config_file=f).generate()
        out = capsys.readouterr().out
        assert " export \"BEFORE\"='before'" in out
        assert " export \"AFTER\"='after'" in out

        f_fail = config_file(
            f'    BEFORE:\n        source: "{data}"\n        selector: 1\n    BOOM:\n        exec: "exit 1"\n'
        )
        gen = EnvAliasGenerator(config_file=f_fail)
        with pytest.raises(EnvAliasException):
            gen.run([sys.executable, "-c", "pass"])
        assert gen._source_cache is None


# ---------------------------------------------------------------------------
# 2. Glob expansion in --generator and --run
# ---------------------------------------------------------------------------


class TestGlobExpansionModes:
    def test_generator_expands_globs_and_warns_on_zero_match(self, tmp_path: Path, caplog, capsys):
        (tmp_path / "env-1.yml").write_text("env-alias:\n    A:\n        value: alpha\n")
        (tmp_path / "env-2.yml").write_text("env-alias:\n    B:\n        value: beta\n")

        assert _run("--generator", str(tmp_path / "env-*.yml")) is None
        out = capsys.readouterr().out
        assert " export \"A\"='alpha'" in out
        assert " export \"B\"='beta'" in out

        caplog.clear()
        assert _run("--generator", str(tmp_path / "none-*.yml")) is None
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "No definition files matched glob pattern" in caplog.text

    def test_run_expands_globs_and_fails_on_zero_match(self, tmp_path: Path):
        (tmp_path / "env-1.yml").write_text("env-alias:\n    A:\n        value: alpha\n")
        (tmp_path / "env-2.yml").write_text("env-alias:\n    B:\n        value: beta\n")
        out_file = tmp_path / "ran.txt"

        code = _run(
            "--run",
            str(tmp_path / "env-*.yml"),
            "--",
            sys.executable,
            "-c",
            f"import os, pathlib; pathlib.Path({str(out_file)!r}).write_text(os.environ['A'] + ':' + os.environ['B'])",
        )
        assert code is None
        assert out_file.read_text() == "alpha:beta"

        marker = tmp_path / "should-not-run"
        code_empty = _run(
            "--run",
            str(tmp_path / "none-*.yml"),
            "--",
            sys.executable,
            "-c",
            f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')",
        )
        assert code_empty == 1
        assert not marker.exists()


# ---------------------------------------------------------------------------
# 3. Dotenv parser edge cases
# ---------------------------------------------------------------------------


class TestDotenvEdgeCases:
    def test_quoted_trailing_comments_and_garbage(self):
        assert EnvAliasSelector.dotenv_content("A='foo' # ok\n", "A") == "foo"
        assert EnvAliasSelector.dotenv_content('A="foo" # ok\n', "A") == "foo"

        with pytest.raises(EnvAliasException, match="unexpected trailing characters"):
            EnvAliasSelector.dotenv_content("A='foo'bar\n", "A")
        with pytest.raises(EnvAliasException, match="unexpected trailing characters"):
            EnvAliasSelector.dotenv_content('A="foo"bar\n', "A")

    def test_comment_after_equals_and_utf8_bom(self):
        assert EnvAliasSelector.dotenv_content("A= # comment\n", "A") == ""
        assert EnvAliasSelector.dotenv_content("A=#notacomment\n", "A") == "#notacomment"
        assert EnvAliasSelector.dotenv_content("\ufeffKEY=value\n", "KEY") == "value"


# ---------------------------------------------------------------------------
# 4. NUL byte rejection & explicit empty name
# ---------------------------------------------------------------------------


class TestValueAndNameGuards:
    def test_nul_byte_rejected_in_generate_run_and_build_export(self, tmp_path: Path, config_file):
        src = tmp_path / "nul.txt"
        src.write_text("abc\x00def")
        f = config_file(f'    BAD_NUL:\n        source: "{src}"\n        parser: none\n')

        with pytest.raises(EnvAliasException, match="NUL byte"):
            EnvAliasGenerator(config_file=f).generate()
        with pytest.raises(EnvAliasException, match="NUL byte"):
            EnvAliasGenerator(config_file=f).run([sys.executable, "-c", "pass"])
        with pytest.raises(EnvAliasException, match="NUL byte"):
            EnvAliasGenerator(config_file=f).build_export("GOOD_NAME", "a\x00b")

    def test_explicit_empty_name_rejected(self, config_file):
        f = config_file('    VALID_KEY:\n        name: ""\n        value: "x"\n')
        with pytest.raises(EnvAliasException, match="Invalid environment variable name"):
            EnvAliasGenerator(config_file=f).generate()


# ---------------------------------------------------------------------------
# 5. --check static validation enhancements
# ---------------------------------------------------------------------------


class TestCheckEnhancements:
    def test_self_reference_allowed_when_set_and_rejected_when_unset(self, monkeypatch, config_file, capsys):
        monkeypatch.setenv("SELF_SET", "/usr/bin")
        f_ok = config_file("    SELF_SET:\n        template: '/opt/bin:{SELF_SET}'\n")
        assert _run("--check", str(f_ok)) is None
        assert "OK:" in capsys.readouterr().err

        monkeypatch.delenv("SELF_UNSET", raising=False)
        f_bad = config_file("    SELF_UNSET:\n        template: '/opt/bin:{SELF_UNSET}'\n")
        assert _run("--check", str(f_bad)) == 1
        assert "FAIL:" in capsys.readouterr().err

    def test_check_catches_missing_and_malformed_selectors(self, tmp_path: Path, config_file, caplog, capsys):
        json_file = tmp_path / "data.json"
        json_file.write_text('{"a": 1}')
        txt_file = tmp_path / "data.txt"
        txt_file.write_text("line1\n")

        cases = [
            f'    J:\n        source: "{json_file}"\n',
            f'    Y:\n        source: "{txt_file}"\n        parser: yaml\n',
            f'    D:\n        source: "{txt_file}"\n        parser: dotenv\n',
            f'    T:\n        source: "{txt_file}"\n        parser: toml\n',
            f'    I:\n        source: "{txt_file}"\n        parser: ini\n',
            f'    I1:\n        source: "{txt_file}"\n        parser: ini\n        selector: onlyone\n',
            f'    I3:\n        source: "{txt_file}"\n        parser: ini\n        selector: a.b.c\n',
            f'    K1:\n        source: "{txt_file}"\n        keepass_password: "pw"\n',
            f'    K2:\n        source: "{txt_file}"\n        keepass_password: "pw"\n        selector: "no-colon"\n',
            f'    P1:\n        source: "{txt_file}"\n        selector: abc\n',
            f'    P0:\n        source: "{txt_file}"\n        selector: 0\n',
        ]
        for body in cases:
            capsys.readouterr()
            assert _run("--check", str(config_file(body))) == 1, f"expected --check failure for:\n{body}"

        # Empty keepass_password still triggers missing binary warning when absent
        f_kp = config_file(
            f'    K:\n        source: "{txt_file}"\n        keepass_password: ""\n        selector: a:b\n'
        )
        caplog.clear()
        with patch("env_alias.lib.generator.shutil.which", return_value=None):
            assert _run("--check", str(f_kp)) is None
        assert "requires 'keepassxc-cli'" in caplog.text


# ---------------------------------------------------------------------------
# 6. Security & error paths
# ---------------------------------------------------------------------------


class TestSecurityAndErrorPaths:
    def test_sanitize_url_masks_userinfo_query_and_fragment(self, caplog):
        raw = "https://alice:hunter2@example.com:8443/path?api_key=xyz#frag-secret"
        sanitized = _sanitize_url(raw)
        assert sanitized == "https://<redacted>@example.com:8443/path?<redacted>#<redacted>"
        assert "alice" not in sanitized
        assert "hunter2" not in sanitized
        assert "xyz" not in sanitized
        assert "frag-secret" not in sanitized

        # IPv6 literal host with userinfo
        ipv6 = _sanitize_url("https://user:pass@[::1]:8080/x?k=v")
        assert ipv6 == "https://<redacted>@[::1]:8080/x?<redacted>"

        # Remote error logs mask URL query even when not in _secrets_to_redact
        fake_opener = MagicMock()
        fake_opener.open.side_effect = OSError("boom")
        with (
            caplog.at_level(logging.DEBUG, logger="env-alias"),
            patch("env_alias.lib.source.urllib.request.build_opener", return_value=fake_opener),
            pytest.raises(EnvAliasException) as exc_info,
        ):
            EnvAliasSource.remote(raw)
        assert "hunter2" not in str(exc_info.value)
        assert "xyz" not in str(exc_info.value)
        assert "hunter2" not in caplog.text
        assert "xyz" not in caplog.text

    def test_keepass_debug_log_redacts_selector(self, tmp_path: Path, caplog):
        db = tmp_path / "vault.kdbx"
        db.write_text("dummy")
        secret_part = "super-secret-entry-name"
        _secrets_to_redact["ENTRY"] = secret_part
        try:
            with (
                caplog.at_level(logging.DEBUG, logger="env-alias"),
                patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
                patch.object(EnvAliasSource, "_keepass_run", return_value=(0, b"val\n", b"")),
            ):
                EnvAliasSource.keepass(db, password="pw", selector=f"group/{secret_part}:Password")
            assert secret_part not in caplog.text
            assert "<redacted>" in caplog.text
        finally:
            _secrets_to_redact.clear()

    def test_ansible_vault_ephemeral_script_uses_private_dir(self, tmp_path: Path, monkeypatch):
        monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
        vault = tmp_path / "test.vault"
        vault.write_text("dummy")
        seen_paths: list[str] = []

        def fake_run(command: list[str], env: dict[str, str]) -> tuple[int, bytes, bytes]:
            script_path = env["ANSIBLE_VAULT_PASSWORD_FILE"]
            seen_paths.append(script_path)
            parent = os.path.dirname(script_path)
            assert os.path.dirname(parent) == str(tmp_path)
            assert stat.S_IMODE(os.lstat(parent).st_mode) == 0o700
            assert stat.S_IMODE(os.lstat(script_path).st_mode) == 0o700
            return (0, b"k: v\n", b"")

        with (
            patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/ansible-vault"),
            patch.object(EnvAliasSource, "_ansible_vault_run", side_effect=fake_run),
        ):
            EnvAliasSource.ansible_vault(vault, password="pw")

        assert len(seen_paths) == 1
        assert not os.path.exists(seen_paths[0])

    def test_oversized_remote_empty_local_and_disallowed_scheme(self, tmp_path: Path, monkeypatch):
        # Empty local file
        empty = tmp_path / "empty.txt"
        empty.write_text("")
        with pytest.raises(EnvAliasException, match="Empty content"):
            EnvAliasSource.local(empty)

        # Disallowed scheme
        with pytest.raises(EnvAliasException, match="disallowed scheme"):
            EnvAliasSource.remote("file:///etc/passwd")

        # Oversized remote response
        monkeypatch.setattr(source_mod, "_REMOTE_MAX_RESPONSE_BYTES", 8)
        fake_res = MagicMock()
        fake_res.__enter__.return_value = fake_res
        fake_res.url = "https://example.com/big.txt"
        fake_res.read.return_value = b"123456789"
        fake_opener = MagicMock()
        fake_opener.open.return_value = fake_res
        with (
            patch("env_alias.lib.source.urllib.request.build_opener", return_value=fake_opener),
            pytest.raises(EnvAliasException, match="exceeds 8 byte limit"),
        ):
            EnvAliasSource.remote("https://example.com/big.txt")
