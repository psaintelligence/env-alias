"""Comprehensive tests for v0.11.0 features (items 1–10, 15)."""

import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError

from env_alias.exceptions import EnvAliasException, EnvAliasPolicyException
from env_alias.lib.generator import EnvAliasGenerator
from env_alias.lib.selector import EnvAliasSelector
from env_alias.lib.source import (
    EnvAliasSource,
    _active_secrets_var,
    _lookup_keepass_entry,
    _parse_keepass_xml,
    _redact,
    _SafeRedirectHandler,
)
from env_alias.main import entrypoint
from env_alias.models.envalias_definition import EnvAliasDefinition


def _run(*argv: str):
    with patch("sys.argv", ["env-alias", *argv]):
        try:
            entrypoint()
        except SystemExit as e:
            return e.code
    return None


# ---------------------------------------------------------------------------
# 1. KeePass per-run export batching
# ---------------------------------------------------------------------------


class TestKeePassBatching:
    @pytest.mark.requires_keepassxc
    @pytest.mark.skipif(shutil.which("keepassxc-cli") is None, reason="keepassxc-cli not found on PATH")
    def test_keepass_real_db_batches_multiple_entries_in_one_unlock(self, config_file, capsys):
        f = config_file(
            '    KP_PW:\n        name: null\n        source: "tests/data/envalias-keepass-database-password.txt"\n'
            "        selector: 7\n"
            '    KP_USER:\n        source: "tests/data/envalias-keepass-database.kdbx"\n'
            '        keepass_password: "env:KP_PW"\n'
            '        selector: "group02/subgroup02b/envalias-test02:Username"\n'
            '    KP_PASS:\n        source: "tests/data/envalias-keepass-database.kdbx"\n'
            '        keepass_password: "env:KP_PW"\n'
            '        selector: "group02/subgroup02b/envalias-test02:Password"\n'
        )
        with patch.object(EnvAliasSource, "_keepass_run", wraps=EnvAliasSource._keepass_run) as spy:
            EnvAliasGenerator(config_file=f).generate()
        assert spy.call_count == 1
        assert "export" in spy.call_args.kwargs["command"]
        out = capsys.readouterr().out
        assert " export \"KP_USER\"='username-test02'" in out
        assert " export \"KP_PASS\"='password-test02-beep'" in out

    def test_keepass_xml_skips_recycle_bin_history_and_ref_falls_back(self, tmp_path: Path, config_file, capsys):
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <KeePassFile>
          <Meta><RecycleBinUUID>RECYCLE123</RecycleBinUUID></Meta>
          <Root>
            <Group>
              <Name>Root</Name>
              <Group>
                <Name>app</Name>
                <Entry>
                  <String><Key>Title</Key><Value>svc</Value></String>
                  <String><Key>UserName</Key><Value>alice</Value></String>
                  <String><Key>Password</Key><Value>{REF:P@I:1234}</Value></String>
                  <History>
                    <Entry>
                      <String><Key>Title</Key><Value>svc</Value></String>
                      <String><Key>UserName</Key><Value>old-alice</Value></String>
                    </Entry>
                  </History>
                </Entry>
              </Group>
              <Group>
                <UUID>RECYCLE123</UUID>
                <Name>Recycle Bin</Name>
                <Entry>
                  <String><Key>Title</Key><Value>deleted</Value></String>
                  <String><Key>Password</Key><Value>gone</Value></String>
                </Entry>
              </Group>
            </Group>
          </Root>
        </KeePassFile>"""
        parsed = _parse_keepass_entry_map = _parse_keepass_xml(xml)
        assert _lookup_keepass_entry(parsed, "app/svc", "Username") == "alice"
        assert _lookup_keepass_entry(parsed, "app/svc", "Password") is None  # {REF:...} fallback
        assert "Recycle Bin/deleted" not in _parse_keepass_entry_map

        db = tmp_path / "test.kdbx"
        db.write_text("dummy")
        f = config_file(
            f'    U:\n        source: "{db}"\n        keepass_password: "pw"\n        selector: "app/svc:Username"\n'
            f'    P:\n        source: "{db}"\n        keepass_password: "pw"\n        selector: "app/svc:Password"\n'
        )

        def fake_kp(command: list[str], password: str) -> tuple[int, bytes, bytes]:
            if command[1] == "export":
                return (0, xml.encode("utf-8"), b"")
            return (0, b"resolved-ref\n", b"")

        with (
            patch("env_alias.lib.source.shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch.object(EnvAliasSource, "_keepass_run", side_effect=fake_kp) as spy,
        ):
            EnvAliasGenerator(config_file=f).generate()
        assert spy.call_count == 2  # 1 export + 1 fallback show for {REF:...}
        out = capsys.readouterr().out
        assert " export \"U\"='alice'" in out
        assert " export \"P\"='resolved-ref'" in out


# ---------------------------------------------------------------------------
# 2. --safe-alias
# ---------------------------------------------------------------------------


class TestSafeAlias:
    def test_safe_alias_bash_roundtrip_success_and_failure(self, tmp_path: Path, config_file):
        bin_path = shutil.which("env-alias")
        if bin_path is None or shutil.which("bash") is None:
            pytest.skip("env-alias or bash not available")

        ok_file = config_file("    SAFE_OK:\n        value: 'hello-safe'\n")
        res = subprocess.run([bin_path, "--safe-alias", "myok", str(ok_file)], capture_output=True, text=True)
        assert res.returncode == 0
        alias_line = res.stdout.strip()
        script = (
            "shopt -s expand_aliases\n"
            f"{alias_line}\n"
            "myok\n"
            "rc=$?\n"
            'printf "%s|%s|%s|%s" "$rc" "$SAFE_OK" "${__ea_out-UNSET}" "$(type -t __ea_run || echo UNSET)"\n'
        )
        run_ok = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        assert run_ok.stdout == "0|hello-safe|UNSET|UNSET"

        bad_file = tmp_path / "bad.yml"
        bad_file.write_text("env-alias:\n    BAD:\n        exec: 'exit 1'\n")
        res_bad = subprocess.run([bin_path, "--safe-alias", "mybad", str(bad_file)], capture_output=True, text=True)
        alias_bad = res_bad.stdout.strip()
        script_bad = (
            "shopt -s expand_aliases\n"
            f"{alias_bad}\n"
            "mybad\n"
            "rc=$?\n"
            'printf "%s|%s" "$rc" "$(type -t __ea_run || echo UNSET)"\n'
        )
        run_bad = subprocess.run(["bash", "-c", script_bad], capture_output=True, text=True)
        assert run_bad.stdout == "1|UNSET"

    def test_safe_alias_fish_syntax(self, tmp_path: Path, capsys):
        f = tmp_path / "env-f.yml"
        f.write_text("env-alias:\n    A:\n        value: hi\n")
        assert _run("--shell", "fish", "--safe-alias", str(f)) is None
        out = capsys.readouterr().out
        assert "string collect" in out
        assert "or return $status" in out


# ---------------------------------------------------------------------------
# 3 & 4. Escaped/list selectors & explicit parser: text
# ---------------------------------------------------------------------------


class TestSelectorsAndTextParser:
    def test_escaped_and_list_selectors_for_json_ini_dotenv(self):
        j = '{"app.example.com": {"a/b": "secret-val"}}'
        assert EnvAliasSelector.json_content(j, r"app\.example\.com.a\/b") == "secret-val"
        assert EnvAliasSelector.json_content(j, ["app.example.com", "a/b"]) == "secret-val"

        ini = "[profile my.org]\nregion = ap-southeast-1\n"
        assert EnvAliasSelector.ini_content(ini, r"profile my\.org.region") == "ap-southeast-1"
        assert EnvAliasSelector.ini_content(ini, ["profile my.org", "region"]) == "ap-southeast-1"

        assert EnvAliasSelector.dotenv_content("API_KEY=abc\n", ["API_KEY"]) == "abc"
        with pytest.raises(EnvAliasException, match="exactly one key"):
            EnvAliasSelector.dotenv_content("API_KEY=abc\n", ["A", "B"])

    def test_selector_list_validation(self):
        with pytest.raises(ValidationError):
            EnvAliasDefinition(name="X", source="a.json", selector=[])  # pyright: ignore[reportCallIssue]
        with pytest.raises(ValidationError):
            EnvAliasDefinition(name="X", source="a.kdbx", keepass_password="pw", selector=["a", "b"])  # pyright: ignore[reportCallIssue]

    def test_explicit_text_parser_overrides_json_extension(self, tmp_path: Path, config_file, capsys):
        p = tmp_path / "weird.json"
        p.write_text("first-line\nsecond-line\n")
        f = config_file(f'    LINE2:\n        source: "{p}"\n        parser: text\n        selector: 2\n')
        EnvAliasGenerator(config_file=f).generate()
        assert " export \"LINE2\"='second-line'" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# 5 & 6. default, optional, and YAML scalar coercion
# ---------------------------------------------------------------------------


class TestDefaultOptionalAndScalars:
    def test_default_and_optional_and_scalar_coercion(self, monkeypatch, config_file, capsys):
        monkeypatch.setenv("FB_VAL", "from-env")
        f = config_file(
            "    PORT:\n        value: 8080\n"
            "    FLAG:\n        value: true\n"
            "    WITH_DEFAULT:\n        source: '/nonexistent/path.txt'\n        default: 42\n"
            "    WITH_ENV_DEFAULT:\n        source: '/nonexistent/path.txt'\n        default: 'env:FB_VAL'\n"
            "    SKIP_ME:\n        source: '/nonexistent/path.txt'\n        optional: true\n"
        )
        EnvAliasGenerator(config_file=f).generate()
        out = capsys.readouterr().out
        assert " export \"PORT\"='8080'" in out
        assert " export \"FLAG\"='True'" in out
        assert " export \"WITH_DEFAULT\"='42'" in out
        assert " export \"WITH_ENV_DEFAULT\"='from-env'" in out
        assert "SKIP_ME" not in out

        with pytest.raises(ValidationError):
            EnvAliasDefinition(name="BAD", value={"a": 1})  # pyright: ignore[reportArgumentType, reportCallIssue]


# ---------------------------------------------------------------------------
# 7. --no-exec, argv-list exec, and exec_timeout
# ---------------------------------------------------------------------------


class TestExecHardening:
    def test_no_exec_blocks_even_optional_and_default_and_check(self, config_file, capsys):
        f = config_file("    CMD:\n        exec: 'echo hi'\n        optional: true\n        default: 'fallback'\n")
        with pytest.raises(EnvAliasPolicyException, match="--no-exec"):
            EnvAliasGenerator(config_file=f, allow_exec=False).generate()
        assert _run("--no-exec", "--check", str(f)) == 1
        assert _run("--no-exec", "--generator", str(f)) == 1
        assert _run("--no-exec", "myalias", str(f)) is None
        assert "--no-exec" in capsys.readouterr().out

    def test_argv_list_exec_and_timeout(self, tmp_path: Path, config_file, capsys):
        pwn = tmp_path / "should_not_exist"
        arg = f"hello; touch {pwn}"
        f = config_file(
            f'    ARGV_VAR:\n        exec: ["{sys.executable}", "-c", "import sys; print(sys.argv[1])", "{arg}"]\n'
        )
        EnvAliasGenerator(config_file=f).generate()
        assert not pwn.exists()
        assert f" export \"ARGV_VAR\"='{arg}'" in capsys.readouterr().out

        f_timeout = config_file(
            f'    SLOW:\n        exec: ["{sys.executable}", "-c", "import time; time.sleep(5)"]\n'
            "        exec_timeout: 0.05\n"
        )
        with pytest.raises(EnvAliasException, match="timed out after 0.05s"):
            EnvAliasGenerator(config_file=f_timeout).generate()

        with pytest.raises(ValidationError):
            EnvAliasDefinition(name="X", value="1", exec_timeout=5)  # pyright: ignore[reportCallIssue]
        with pytest.raises(ValidationError):
            EnvAliasDefinition(name="X", exec=["echo", "hi"], exec_timeout=0)  # pyright: ignore[reportCallIssue]


# ---------------------------------------------------------------------------
# 8. --unset
# ---------------------------------------------------------------------------


class TestUnsetMode:
    def test_unset_bash_roundtrip_and_fish(self, config_file, capsys):
        f = config_file(
            "    INTERNAL:\n        name: null\n        value: 'hidden'\n"
            "    PUB_A:\n        value: '1'\n"
            "    PUB_B:\n        value: '2'\n"
        )
        assert _run("--unset", str(f)) is None
        out = capsys.readouterr().out
        assert ' unset "PUB_A"' in out
        assert ' unset "PUB_B"' in out
        assert "INTERNAL" not in out

        # Verify in real bash
        res = subprocess.run(
            ["bash", "-c", f'export PUB_A=1 PUB_B=2\n{out}\nprintf "%s|%s" "${{PUB_A-U}}" "${{PUB_B-U}}"'],
            capture_output=True,
            text=True,
        )
        assert res.stdout == "U|U"

        assert _run("--shell", "fish", "--unset", str(f)) is None
        fish_out = capsys.readouterr().out
        assert " set -e PUB_A" in fish_out
        assert " set -e PUB_B" in fish_out


# ---------------------------------------------------------------------------
# 9. Immutable models & ContextVar redactor
# ---------------------------------------------------------------------------


class TestImmutabilityAndThreadSafety:
    def test_update_env_replacement_does_not_mutate_original(self, monkeypatch, tmp_path: Path):
        monkeypatch.setenv("SRC_VAL", "resolved-value")
        orig = EnvAliasDefinition(name="TARGET", value="env:SRC_VAL")  # pyright: ignore[reportCallIssue]
        gen = EnvAliasGenerator(config_file=tmp_path / "x.yml")
        resolved = gen.update_env_replacement_attributes(orig)
        assert orig.value == "env:SRC_VAL"
        assert resolved.value == "resolved-value"

    def test_contextvar_redaction_isolated_across_threads(self):
        results: dict[str, str] = {}

        def worker(name: str, secret: str) -> None:
            token = _active_secrets_var.set({name: secret})
            try:
                results[name] = _redact("msg secret-A-123 other-secret-B")
            finally:
                _active_secrets_var.reset(token)

        t1 = threading.Thread(target=worker, args=("A", "secret-A-123"))
        t2 = threading.Thread(target=worker, args=("B", "other-secret-B"))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        assert results["A"] == "msg <redacted> other-secret-B"
        assert results["B"] == "msg secret-A-123 <redacted>"


# ---------------------------------------------------------------------------
# 10. --https-only & --block-private-ips
# ---------------------------------------------------------------------------


class TestRemoteHardening:
    def test_https_only_blocks_http_and_redirects_and_check(self, config_file):
        with pytest.raises(EnvAliasException, match="--https-only"):
            EnvAliasSource.remote("http://example.com/a.json", https_only=True)

        import urllib.request

        handler = _SafeRedirectHandler(https_only=True)
        with pytest.raises(EnvAliasException, match="--https-only"):
            handler.redirect_request(
                urllib.request.Request("https://example.com/a"), None, 302, "Found", {}, "http://example.com/b"
            )

        f = config_file('    R:\n        source: "http://example.com/a.json"\n        selector: k\n')
        assert _run("--https-only", "--check", str(f)) == 1

    def test_block_private_ips_rejects_non_public_and_allows_public(self):
        for bad_ip in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "::1"):
            fake_addr = [(socket.AF_INET6 if ":" in bad_ip else socket.AF_INET, 0, 0, "", (bad_ip, 0))]
            with (
                patch("env_alias.lib.source.socket.getaddrinfo", return_value=fake_addr),
                pytest.raises(EnvAliasException, match="non-public IP"),
            ):
                EnvAliasSource.remote("https://internal.example/secret", block_private_ips=True)

        fake_public = [(socket.AF_INET, 0, 0, "", ("93.184.216.34", 0))]
        fake_res = MagicMock()
        fake_res.__enter__.return_value = fake_res
        fake_res.url = "https://example.com/ok.txt"
        fake_res.read.return_value = b"public-ok"
        fake_res.info.return_value = {"content-type": "text/plain"}
        fake_opener = MagicMock()
        fake_opener.open.return_value = fake_res
        with (
            patch("env_alias.lib.source.socket.getaddrinfo", return_value=fake_public),
            patch("env_alias.lib.source.urllib.request.build_opener", return_value=fake_opener),
        ):
            sc = EnvAliasSource.remote("https://example.com/ok.txt", block_private_ips=True)
        assert sc.content == "public-ok"


# ---------------------------------------------------------------------------
# 15. Optional real SOPS smoke test
# ---------------------------------------------------------------------------


@pytest.mark.requires_sops
@pytest.mark.skipif(shutil.which("sops") is None, reason="sops not found on PATH")
def test_sops_binary_version_available():
    res = subprocess.run(["sops", "--version"], capture_output=True, text=True)
    assert res.returncode == 0
