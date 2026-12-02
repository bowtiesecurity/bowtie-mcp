"""Tests for the bowtie-mcp CLI entrypoint."""

from __future__ import annotations


def test_main_runs_stdio(monkeypatch):
    from bowtie_mcp import __main__ as cli

    called: dict[str, str] = {}
    monkeypatch.setattr(cli.app, "run", lambda **kwargs: called.update(kwargs))

    cli.main([])

    assert called == {"transport": "stdio"}


def test_main_sets_port_for_sse(monkeypatch):
    from bowtie_mcp import __main__ as cli

    called: dict[str, str] = {}
    monkeypatch.setattr(cli.app, "run", lambda **kwargs: called.update(kwargs))

    cli.main(["--transport", "sse", "--port", "9001"])

    assert called == {"transport": "sse", "port": 9001}


def test_main_supports_streamable_http(monkeypatch):
    from bowtie_mcp import __main__ as cli

    called: dict[str, str] = {}
    monkeypatch.setattr(cli.app, "run", lambda **kwargs: called.update(kwargs))

    cli.main(["--transport", "streamable-http", "--port", "9100"])

    assert called == {"transport": "streamable-http", "port": 9100}


def test_list_command_needs_no_controller(capsys):
    from bowtie_mcp import __main__ as cli

    assert cli.main(["list"]) == 0
    assert "No deployments yet." in capsys.readouterr().out


def test_show_login_prints_to_the_terminal_only(live, fake, capsys):
    from bowtie_mcp import __main__ as cli

    assert cli.main(["show-login", live]) == 0
    out = capsys.readouterr().out
    assert fake.password in out and fake.email in out
