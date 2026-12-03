"""Command line entry point.

With no command it runs the MCP server for an AI agent. The other commands
are for the person at the keyboard, and are where secrets are typed or shown
so they never pass through a model.
"""

from __future__ import annotations

import argparse
import getpass
import hmac
import json
import os
import sys
from collections.abc import Sequence
from urllib.parse import urlsplit

from bowtie_mcp import deploy, local_client, redact, state, validate
from bowtie_mcp.connection import NoController
from bowtie_mcp.controller import Controller, ControllerError
from bowtie_mcp.server import app


class RequireToken:
    """Refuses every HTTP request that does not carry the server's token.
    Checked before anything reaches the MCP server, so no tool can be listed
    or called without it."""

    def __init__(self, inner, token: str):
        self.inner = inner
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            given = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(given, self.expected):
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008})
                    return
                await send({
                    "type": "http.response.start", "status": 401,
                    "headers": [(b"content-type", b"text/plain"), (b"www-authenticate", b"Bearer")],
                })
                await send({"type": "http.response.body", "body": b"A token is required.\n"})
                return
        await self.inner(scope, receive, send)


def http_app(transport: str, port: int, token: str):
    """The HTTP form of the server: this computer only, exact Host and Origin,
    and a token on every request."""
    from mcp.server.transport_security import TransportSecuritySettings

    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[f"127.0.0.1:{port}", f"localhost:{port}"],
        allowed_origins=[f"http://127.0.0.1:{port}", f"http://localhost:{port}"],
    )
    if transport == "sse":
        inner = app.sse_app(transport_security=security, host="127.0.0.1")
    else:
        inner = app.streamable_http_app(transport_security=security, host="127.0.0.1")
    return RequireToken(inner, token)


def _serve(args) -> int | None:
    if args.transport == "stdio":
        app.run(transport="stdio")
        return None
    # These tools hold cloud and Controller credentials, so the HTTP forms
    # never run without sign-in.
    # The token is the user's to make and to hand to their client. This
    # process never prints one: its output can end up in a log.
    token = os.environ.get("BOWTIE_MCP_HTTP_TOKEN", "")
    if len(token) < 32:
        print(
            "The HTTP transports need a token. Make one and give the same value to your MCP client "
            "as the header `Authorization: Bearer <token>`:\n"
            "  export BOWTIE_MCP_HTTP_TOKEN=\"$(openssl rand -hex 32)\"\n"
            "It must be at least 32 characters.",
            file=sys.stderr,
        )
        return 2
    redact.remember(token)
    import uvicorn

    uvicorn.run(http_app(args.transport, args.port, token), host="127.0.0.1", port=args.port, log_level="warning")
    return None


def _show_login(args) -> int:
    dep = state.load(args.name)
    password = state.get_secret(args.name, "admin_password")
    if not password:
        print(f"No sign-in is stored for '{args.name}'.", file=sys.stderr)
        return 1
    print(f"Console:  https://{dep['hostname']}")
    print(f"Email:    {dep['admin_email']}")
    print(f"Password: {password}")
    return 0


def _connect(args) -> int:
    """Attach a controller that already exists, so it can be managed."""
    state.check_name(args.name)
    if args.name.startswith("env-"):
        print('Names cannot start with "env-"; pick another name.', file=sys.stderr)
        return 1
    if state.exists(args.name):
        print(f"A deployment named '{args.name}' already exists.", file=sys.stderr)
        return 1
    # Only https://hostname is kept: no path, port, query or fragment.
    origin = urlsplit(validate.origin(args.url))
    if origin.scheme != "https" or origin.port:
        print("Give the Controller's address as https://hostname.", file=sys.stderr)
        return 1
    host = validate.hostname(origin.hostname)
    password = getpass.getpass(f"Password for {args.email} on {host}: ")
    ctl = Controller(host, args.email, password)
    try:
        ctl.login()
    except ControllerError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        ctl.close()
    state.save(
        args.name,
        {"name": args.name, "cloud": "existing", "phase": "ready", "hostname": host, "admin_email": args.email},
    )
    state.set_secret(args.name, "admin_password", password)
    print(f"Connected. The password is stored in {state.secret_store()}.")
    return 0


def _sync_key(args) -> int:
    """Keep a cluster's sync key, typed here and never shown, so that a new
    Controller can be added to it."""
    from . import cluster

    dep = state.load(args.name)
    if dep.get("joins"):
        print(f"'{args.name}' was added to cluster '{dep['joins']['cluster']}'; give that name instead.", file=sys.stderr)
        return 1
    host = validate.hostname(dep.get("hostname"))
    print(
        f"The sync key is the BOWTIE_SYNC_PSK value on {host} and the cluster's other Controllers, in a\n"
        "file under /etc/bowtie-server.d/ or in /etc/default/bowtie-server. It is not shown as you type."
    )
    key = getpass.getpass("Sync key: ").strip()
    if not key or any(ch.isspace() for ch in key):
        print("No key was given, or it has spaces in it. Nothing was stored.", file=sys.stderr)
        return 1
    if any(ch in key for ch in "\"'\\$#;`") or not key.isprintable() or not key.isascii():
        print(
            "That key has characters (quotes, backslashes, $, #, ; or `) that a new Controller's settings "
            "file would read differently. Type the value as the Controller uses it, without quotes. "
            "Nothing was stored.",
            file=sys.stderr,
        )
        return 1
    if key == cluster.DEFAULT_SYNC_KEY:
        print(
            "That is the value a Controller runs with when nobody set a key. A cluster on it cannot take "
            "another Controller. Nothing was stored.",
            file=sys.stderr,
        )
        return 1
    verdict = cluster.check_sync_key(host, key)
    if verdict == "wrong":
        print(f"{host} says that is not its sync key. Nothing was stored.", file=sys.stderr)
        return 1
    state.set_secret(args.name, "sync_key", key)
    if verdict == "right":
        print("The Controller confirmed the key. It is stored with this deployment's admin sign-in.")
    else:
        print(
            "Stored with this deployment's admin sign-in. The Controller could not confirm it (it may run a "
            "release older than 26.10.001); a wrong key shows up when a new Controller cannot join."
        )
    return 0


def _list(_args) -> int:
    rows = deploy.list_all()
    if not rows:
        print("No deployments yet.")
    for row in rows:
        print(f"{row['deployment']:<24} {row['cloud'] or '-':<9} {row['phase'] or '-':<13} {row['hostname'] or ''}")
    return 0


def _status(args) -> int:
    print(json.dumps(deploy.status(args.name, args.wait), indent=2))
    return 0


def _console(args) -> int:
    for line in deploy.console_tail(args.name, args.lines)["console"]:
        print(line)
    return 0


def _install_client(args) -> int:
    dep = state.load(args.name)
    if dep.get("phase") != "ready":
        print(f"Deployment '{args.name}' is not ready yet.", file=sys.stderr)
        return 1
    result = local_client.install(args.name, dep["hostname"], headless=args.headless)
    print(json.dumps(result, indent=2))
    return 0 if result.get("installed") else 1


def _destroy(args) -> int:
    dep = state.load(args.name)
    what = "forget the stored sign-in for" if dep.get("cloud") == "existing" else "permanently delete the cloud resources of"
    typed = input(f"This will {what} '{args.name}'. Type the name to go ahead: ")
    if typed != args.name:
        print("Names did not match; nothing was done.")
        return 1
    result = deploy.destroy(args.name, typed)
    if result.get("blocked"):
        print(result["blocked"].split(" To remove the deployment anyway")[0])
        if input("Type 'leave it' to remove the deployment anyway: ") != "leave it":
            print("Nothing was removed.")
            return 1
        result = deploy.destroy(args.name, typed, accept_dangling_dns=True)
    print(json.dumps(result, indent=2))
    return 0


def main(argv: Sequence[str] | None = None) -> int | None:
    parser = argparse.ArgumentParser(prog="bowtie-mcp", description="Bowtie MCP server and its helper commands.")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP transport to use (default: stdio)",
    )
    parser.add_argument("--port", type=int, default=8080, help="Port for HTTP transports (default: 8080)")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the MCP server for an AI agent (the default)")
    p = sub.add_parser("show-login", help="print a deployment's admin sign-in to this terminal")
    p.add_argument("name")
    p.set_defaults(fn=_show_login)
    p = sub.add_parser("connect", help="attach an existing controller so it can be managed")
    p.add_argument("name")
    p.add_argument("--url", required=True, help="https://controller.example.com")
    p.add_argument("--email", required=True, help="a local admin's email")
    p.set_defaults(fn=_connect)
    p = sub.add_parser("sync-key", help="keep a cluster's sync key, typed at a hidden prompt, so Controllers can be added")
    p.add_argument("name")
    p.set_defaults(fn=_sync_key)
    p = sub.add_parser("list", help="list deployments")
    p.set_defaults(fn=_list)
    p = sub.add_parser("status", help="show and advance a deployment")
    p.add_argument("name")
    p.add_argument("--wait", type=int, default=0)
    p.set_defaults(fn=_status)
    p = sub.add_parser("destroy", help="delete a deployment's cloud resources")
    p.add_argument("name")
    p.set_defaults(fn=_destroy)
    p = sub.add_parser("console", help="print the end of a deployment's serial console to this terminal")
    p.add_argument("name")
    p.add_argument("--lines", type=int, default=60)
    p.set_defaults(fn=_console)
    p = sub.add_parser("install-client", help="install the Bowtie client on this computer for a deployment")
    p.add_argument("name")
    p.add_argument("--headless", action="store_true", help="the Linux package with no desktop tray")
    p.set_defaults(fn=_install_client)

    args = parser.parse_args(argv)
    if args.command in (None, "serve"):
        return _serve(args)
    try:
        return args.fn(args)
    except (
        state.StateError, deploy.DeployError, ControllerError, deploy.WizardError, NoController,
        validate.Invalid, local_client.ClientError, *deploy.CLOUD_ERRORS,
    ) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
