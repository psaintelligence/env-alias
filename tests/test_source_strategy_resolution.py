"""Tests for source strategy resolution order."""

import pytest
from pydantic import ValidationError

from env_alias.exceptions import EnvAliasException
from env_alias.lib.generator import EnvAliasGenerator
from env_alias.lib.source import SOURCE_STRATEGIES
from env_alias.models.envalias_definition import EnvAliasDefinition


def _make_definition(**kwargs: object) -> EnvAliasDefinition:
    """Create a definition with sensible defaults."""
    defaults: dict[str, object] = {"name": "TEST"}
    defaults.update(kwargs)
    return EnvAliasDefinition(**defaults)  # pyright: ignore[reportArgumentType]


def _resolve_strategy(definition: EnvAliasDefinition) -> str | None:
    """Find the first matching strategy name."""
    for strategy in SOURCE_STRATEGIES:
        if strategy.matches(definition):
            return strategy.name
    return None


class TestStrategyResolution:
    """Test that the correct strategy is selected for various definition combinations."""

    def test_remote_http(self):
        d = _make_definition(source="http://example.com/data.json")
        assert _resolve_strategy(d) == "remote"

    def test_remote_https(self):
        d = _make_definition(source="https://example.com/data.json")
        assert _resolve_strategy(d) == "remote"

    def test_stdin(self):
        d = _make_definition(source="<stdin>")
        assert _resolve_strategy(d) == "stdin"

    def test_getpass(self):
        d = _make_definition(source="<getpass>")
        assert _resolve_strategy(d) == "getpass"

    def test_keepass(self):
        d = _make_definition(source="/path/to/keepass.kdbx", keepass_password="secret")
        assert _resolve_strategy(d) == "keepass"

    def test_ansible_vault(self):
        d = _make_definition(source="/path/to/vault.yml", ansible_vault_password="secret")
        assert _resolve_strategy(d) == "ansible_vault"

    def test_ansible_vault_password_file(self):
        d = _make_definition(ansible_vault_password="secret", ansible_vault_password_file=True)
        assert _resolve_strategy(d) == "ansible_vault_password_file"

    def test_sops(self):
        d = _make_definition(source="/path/to/secrets.enc.yaml", sops=True)
        assert _resolve_strategy(d) == "sops"

    def test_sops_takes_priority_over_local(self):
        """sops must match before local because local is a catch-all."""
        d = _make_definition(source="/path/to/secrets.enc.yaml", sops=True)
        assert _resolve_strategy(d) == "sops"

    def test_local_file(self):
        d = _make_definition(source="/path/to/config.yml")
        assert _resolve_strategy(d) == "local"

    def test_exec(self):
        d = _make_definition(exec_="echo hello")
        assert _resolve_strategy(d) == "exec"

    def test_keepass_takes_priority_over_local(self):
        """keepass must match before local because local is a catch-all."""
        d = _make_definition(source="/path/to/keepass.kdbx", keepass_password="secret")
        assert _resolve_strategy(d) == "keepass"

    def test_ansible_vault_takes_priority_over_local(self):
        """ansible_vault must match before local."""
        d = _make_definition(source="/path/to/vault.yml", ansible_vault_password="secret")
        assert _resolve_strategy(d) == "ansible_vault"

    def test_http_takes_priority_over_local(self):
        """remote must match before local."""
        d = _make_definition(source="http://example.com/data.txt")
        assert _resolve_strategy(d) == "remote"

    def test_stdin_takes_priority_over_local(self):
        """stdin must match before local."""
        d = _make_definition(source="<stdin>")
        assert _resolve_strategy(d) == "stdin"

    def test_getpass_takes_priority_over_local(self):
        """getpass must match before local."""
        d = _make_definition(source="<getpass>")
        assert _resolve_strategy(d) == "getpass"

    def test_no_strategy_matches_value_only(self):
        """A definition with only value should not match any source strategy."""
        d = _make_definition(value="hello")
        assert _resolve_strategy(d) is None

    def test_no_strategy_matches_template_only(self):
        """A definition with only template should not match any source strategy."""
        d = _make_definition(template="hello-{USER}")
        assert _resolve_strategy(d) is None

    def test_strategy_names_are_unique(self):
        """All strategy names should be unique."""
        names = [s.name for s in SOURCE_STRATEGIES]
        assert len(names) == len(set(names))

    def test_strategy_order_is_documented(self):
        """Verify the expected order of strategies for priority correctness."""
        expected_order = [
            "keepass",
            "ansible_vault",
            "ansible_vault_password_file",
            "sops",
            "remote",
            "stdin",
            "getpass",
            "local",
            "exec",
        ]
        actual_order = [s.name for s in SOURCE_STRATEGIES]
        assert actual_order == expected_order

    def test_encrypted_sources_reject_non_file_sources_statically(self):
        """keepass_password and ansible_vault_password must reject URLs, prompts, and missing source."""
        for bad_source in ("https://example.com/db.kdbx", "http://example.com/db.kdbx", "<stdin>", "<getpass>"):
            with pytest.raises(ValidationError):
                _make_definition(source=bad_source, keepass_password="pw")
            with pytest.raises(ValidationError):
                _make_definition(source=bad_source, ansible_vault_password="pw")
        with pytest.raises(ValidationError):
            _make_definition(value="literal", keepass_password="pw")
        with pytest.raises(ValidationError):
            _make_definition(value="literal", ansible_vault_password="pw")

    def test_dynamic_env_source_expansion_rejects_invalid_encrypted_combos(self, config_file):
        """Dynamic env: source expanding to URL or prompt must be rejected for sops/keepass/ansible_vault."""
        cases = [
            ("https://example.com/secret.yaml", "sops: true"),
            ("<getpass>", "sops: true"),
            ("https://example.com/db.kdbx", "keepass_password: 'pw'\n        selector: 'a/b:Password'"),
            ("<stdin>", "keepass_password: 'pw'\n        selector: 'a/b:Password'"),
            ("https://example.com/vault.yml", "ansible_vault_password: 'pw'"),
            ("<getpass>", "ansible_vault_password: 'pw'"),
        ]
        for dynamic_src, extra in cases:
            f = config_file(
                f"    DYN_SRC:\n        name: null\n        value: '{dynamic_src}'\n"
                f"    SECRET:\n        source: 'env:DYN_SRC'\n        {extra}\n"
            )
            with pytest.raises(EnvAliasException, match="non-file source"):
                EnvAliasGenerator(config_file=f).generate()
