import http.client
import logging
from unittest.mock import MagicMock, patch

import pytest

from env_alias.lib.generator import EnvAliasGenerator


def test_sample_remote_text_01(http_file_server, capsys, config_file):
    yaml = f"""
    sample_remote_text_01:
        source: '{http_file_server}/144disk.txt'
        selector: 1
    """

    f = config_file(yaml)
    EnvAliasGenerator(config_file=f).generate()

    captured = capsys.readouterr().out.rstrip()
    assert ' export "sample_remote_text_01"=' in captured
    assert "line one" in captured


def test_sample_remote_json_01(http_file_server, capsys, config_file):
    yaml = f"""
    sample_remote_json_01:
        source: '{http_file_server}/data.json'
        selector: '.prefixes[2].ip_prefix'
    """

    f = config_file(yaml)
    EnvAliasGenerator(config_file=f).generate()

    captured = capsys.readouterr().out.rstrip()
    assert ' export "sample_remote_json_01"=' in captured
    assert "2001:db8::/32" in captured


def test_sample_remote_json_02(http_file_server, capsys, config_file):
    yaml = f"""
    sample_remote_json_01:
        source: '{http_file_server}/data.json'
        selector: 'prefixes.2.ip_prefix'
    """

    f = config_file(yaml)
    EnvAliasGenerator(config_file=f).generate()

    captured = capsys.readouterr().out.rstrip()
    assert ' export "sample_remote_json_01"=' in captured
    assert "2001:db8::/32" in captured


@pytest.mark.network
def test_sample_remote_live_network_01(capsys, config_file):
    """Opt-in real-network smoke test.

    Excluded from the default ``make test`` run (marker ``network``); only run
    explicitly (or via ``make test-all`` / CI) when network access is desired.
    """
    yaml = """
    sample_remote_live_01:
        source: 'https://ip-ranges.amazonaws.com/ip-ranges.json'
        selector: '.prefixes[2].ip_prefix'
    """

    f = config_file(yaml)
    EnvAliasGenerator(config_file=f).generate()

    captured = capsys.readouterr().out.rstrip()
    assert ' export "sample_remote_live_01"=' in captured
    assert len(captured) >= 40


def test_remote_http_404_raises_envalias_exception(http_file_server):
    from env_alias.exceptions import EnvAliasException
    from env_alias.lib.source import EnvAliasSource

    with pytest.raises(EnvAliasException, match="Failed to fetch remote source"):
        EnvAliasSource.remote(f"{http_file_server}/does-not-exist.txt")


def test_remote_redirect_handler_blocks_disallowed_scheme_and_https_downgrade():
    import urllib.request

    from env_alias.exceptions import EnvAliasException
    from env_alias.lib.source import _SafeRedirectHandler

    handler = _SafeRedirectHandler()
    https_req = urllib.request.Request("https://example.com/secret")
    with pytest.raises(EnvAliasException, match="disallowed scheme"):
        handler.redirect_request(https_req, None, 302, "Found", {}, "ftp://evil.example/file")
    with pytest.raises(EnvAliasException, match="HTTPS-to-HTTP"):
        handler.redirect_request(https_req, None, 302, "Found", {}, "http://example.com/secret")


def test_remote_presigned_url_sniffs_content_type(http_file_server, capsys, config_file):
    """Presigned URLs with query strings must sniff JSON/YAML/TOML from the URL path."""
    from env_alias.lib.source import EnvAliasSource
    from env_alias.models.constants import ContentType

    # Force a generic MIME type (like S3 application/octet-stream) so path extension sniffing is exercised.
    for ext, expected, body in (
        (".json", ContentType.JSON, b'{"k": "v"}'),
        (".yaml", ContentType.YAML, b"k: v\n"),
        (".toml", ContentType.TOML, b'k = "v"\n'),
    ):
        presigned = f"https://bucket.example.com/secrets/config{ext}?X-Amz-Signature=deadbeef&Expires=9999"
        fake_res = MagicMock()
        fake_res.__enter__.return_value = fake_res
        fake_res.url = presigned
        fake_res.read.return_value = body
        fake_res.info.return_value = {"content-type": "application/octet-stream"}
        fake_opener = MagicMock()
        fake_opener.open.return_value = fake_res
        with patch("env_alias.lib.source.urllib.request.build_opener", return_value=fake_opener):
            sourced = EnvAliasSource.remote(presigned)
        assert sourced.content_type == expected

    # End-to-end against local HTTP server with query parameters
    yaml = f"""
    presigned_json:
        source: '{http_file_server}/data.json?X-Amz-Signature=abc123&X-Amz-Expires=300'
        selector: 'prefixes.2.ip_prefix'
    """
    f = config_file(yaml)
    EnvAliasGenerator(config_file=f).generate()
    captured = capsys.readouterr().out.rstrip()
    assert "2001:db8::/32" in captured


def test_remote_http_exception_wrapped():
    """http.client.HTTPException (e.g. BadStatusLine, IncompleteRead) must wrap as EnvAliasException."""
    from env_alias.exceptions import EnvAliasException
    from env_alias.lib.source import EnvAliasSource

    fake_opener = MagicMock()
    for exc in (http.client.BadStatusLine("bad"), http.client.IncompleteRead(b"part")):
        fake_opener.open.side_effect = exc
        with (
            patch("env_alias.lib.source.urllib.request.build_opener", return_value=fake_opener),
            pytest.raises(EnvAliasException, match="Failed to fetch remote source"),
        ):
            EnvAliasSource.remote("https://example.com/data.json")


def test_remote_url_redacted_in_debug_and_error_logs(http_file_server, caplog):
    """Secret tokens embedded in remote URLs must be redacted in debug and error logs."""
    from env_alias.exceptions import EnvAliasException
    from env_alias.lib.source import EnvAliasSource, _secrets_to_redact

    token = "super-secret-presigned-token-98765"
    _secrets_to_redact["URL_TOK"] = token
    try:
        with caplog.at_level(logging.DEBUG, logger="env-alias"):
            EnvAliasSource.remote(f"{http_file_server}/data.json?token={token}")
            assert token not in caplog.text
            assert "<redacted>" in caplog.text

            caplog.clear()
            with pytest.raises(EnvAliasException) as exc_info:
                EnvAliasSource.remote(f"{http_file_server}/missing.json?token={token}")
            assert token not in str(exc_info.value)
            assert token not in caplog.text
            assert "<redacted>" in str(exc_info.value)
    finally:
        _secrets_to_redact.clear()
