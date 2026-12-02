"""Command line entry point.

With no command it runs the MCP server for an AI agent. The other commands
are for the person at the keyboard, and are where secrets are typed or shown
so they never pass through a model.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from collections.abc import Sequence

from bowtie_mcp import deploy, state
from bowtie_mcp.connection import NoController
from bowtie_mcp.controller import Controller, ControllerError
from bowtie_mcp.server import app


def _serve(args) -> None:
    if args.transport == "stdio":
        app.run(transport="stdio")
        return
    # HTTP transports listen on this computer only (127.0.0.1).
    app.run(transport=args.transport, port=args.port)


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
    if state.exists(args.name):
        print(f"A deployment named '{args.name}' already exists.", file=sys.stderr)
        return 1
    host = args.url.replace("https://", "").strip("/").lower()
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


def _destroy(args) -> int:
    dep = state.load(args.name)
    what = "forget the stored sign-in for" if dep.get("cloud") == "existing" else "permanently delete the cloud resources of"
    typed = input(f"This will {what} '{args.name}'. Type the name to go ahead: ")
    if typed != args.name:
        print("Names did not match; nothing was done.")
        return 1
    print(json.dumps(deploy.destroy(args.name, typed), indent=2))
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
    p = sub.add_parser("list", help="list deployments")
    p.set_defaults(fn=_list)
    p = sub.add_parser("status", help="show and advance a deployment")
    p.add_argument("name")
    p.add_argument("--wait", type=int, default=0)
    p.set_defaults(fn=_status)
    p = sub.add_parser("destroy", help="delete a deployment's cloud resources")
    p.add_argument("name")
    p.set_defaults(fn=_destroy)

    args = parser.parse_args(argv)
    if args.command in (None, "serve"):
        _serve(args)
        return None
    try:
        return args.fn(args)
    except (
        state.StateError, deploy.DeployError, ControllerError, deploy.WizardError, NoController, *deploy.CLOUD_ERRORS,
    ) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
