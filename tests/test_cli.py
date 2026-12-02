"""Tests for the bowtie-mcp CLI entrypoint."""

from __future__ import annotations

import anyio
import pytest


def test_main_runs_stdio(monkeypatch):
    from bowtie_mcp import __main__ as cli

    called: dict[str, str] = {}
    monkeypatch.setattr(cli.app, "run", lambda **kwargs: called.update(kwargs))

    cli.main([])

    assert called == {"transport": "stdio"}


@pytest.mark.parametrize("transport", ["sse", "streamable-http"])
def test_http_modes_listen_on_this_computer_only_and_always_behind_a_token(monkeypatch, capsys, transport):
    import uvicorn

    from bowtie_mcp import __main__ as cli

    started = {}
    monkeypatch.setattr(uvicorn, "run", lambda served, **kwargs: started.update(app=served, **kwargs))
    monkeypatch.delenv("BOWTIE_MCP_HTTP_TOKEN", raising=False)

    cli.main(["--transport", transport, "--port", "9001"])

    assert started["host"] == "127.0.0.1" and started["port"] == 9001
    assert isinstance(started["app"], cli.RequireToken)
    # with no token configured, one is made for the run and shown to the person who started it
    assert "Authorization: Bearer " in capsys.readouterr().err


def test_a_short_http_token_is_refused(monkeypatch):
    import uvicorn

    from bowtie_mcp import __main__ as cli

    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: pytest.fail("must not start"))
    monkeypatch.setenv("BOWTIE_MCP_HTTP_TOKEN", "short")
    assert cli.main(["--transport", "sse"]) == 2


def test_requests_without_the_token_never_reach_the_server():
    from bowtie_mcp import __main__ as cli

    reached = []

    async def inner(scope, receive, send):
        reached.append(scope["type"])

    guard = cli.RequireToken(inner, "t" * 40)

    async def ask(headers):
        sent = []

        async def send(message):
            sent.append(message)

        await guard({"type": "http", "headers": headers}, None, send)
        return sent

    refused = anyio.run(ask, [])
    assert refused[0]["status"] == 401 and reached == []
    wrong = anyio.run(ask, [(b"authorization", b"Bearer " + b"x" * 40)])
    assert wrong[0]["status"] == 401 and reached == []
    anyio.run(ask, [(b"authorization", b"Bearer " + b"t" * 40)])
    assert reached == ["http"]


def test_list_command_needs_no_controller(capsys):
    from bowtie_mcp import __main__ as cli

    assert cli.main(["list"]) == 0
    assert "No deployments yet." in capsys.readouterr().out


def test_show_login_prints_to_the_terminal_only(live, fake, capsys):
    from bowtie_mcp import __main__ as cli

    assert cli.main(["show-login", live]) == 0
    out = capsys.readouterr().out
    assert fake.password in out and fake.email in out


@pytest.mark.parametrize("url", [
    "https://bowtie.example.com#';touch /tmp/x;'",
    "https://bowtie.example.com/x'$(id)'",
    "https://user:pw@bowtie.example.com",
    "https://bowtie.example.com?a=b",
    "http://bowtie.example.com",
    "https://bowtie.example.com:8443",
])
def test_connect_keeps_nothing_but_a_plain_https_host(monkeypatch, capsys, url):
    from bowtie_mcp import __main__ as cli
    from bowtie_mcp import state

    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: pytest.fail("must not ask for a password"))
    assert cli.main(["connect", "prod", "--url", url, "--email", "admin@example.com"]) == 1
    assert not state.exists("prod")
