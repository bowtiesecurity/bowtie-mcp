"""The one MCP server every tool and prompt in this package registers on.

It runs on the user's own computer. It talks to the user's cloud account with
their credentials and to their own controller. Bowtie hosts no part of it.
"""

from __future__ import annotations

import functools
import inspect
import time
import uuid
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer

from . import deploy, local_client, policy, state, wizard
from .connection import Connection, NoController, resolve
from .controller import Controller, ControllerError, scrub

INSTRUCTIONS = """\
Bowtie is a private network access product that customers host themselves: a
"controller" VM in their cloud, and a client on each device. These tools deploy a
controller, connect this computer to it, and manage who can reach what.

Ground rules:
- Anything that creates cloud resources or changes the controller is two steps.
  The first call changes nothing: it returns a plan, or a change_id with exactly
  what would happen. Show that to the user in full and get a clear yes. Then call
  the apply tool: apply_deployment for a plan, apply_change for a change_id.
- For access rules, destinations, resources, user groups and device approval,
  use propose_change. It takes names instead of ids and checks the whole change.
- Never guess a hostname, region or admin email. Ask.
- Passwords and keys are never returned by these tools. Do not ask the user to
  paste one into the chat.
- Rules are default-deny. Removing or narrowing a rule cuts people off at once.
""" + (
    f"- install_client and enroll_this_device act on the computer these tools run on: "
    f"{local_client.this_computer()}. If the user means a different computer, say so before "
    "installing; the tools have to run on the computer being connected.\n"
)

app = MCPServer("bowtie", instructions=INSTRUCTIONS)

EXPECTED_ERRORS = (
    deploy.DeployError,
    state.StateError,
    policy.PolicyError,
    local_client.ClientError,
    ControllerError,
    wizard.WizardError,
    NoController,
    *deploy.CLOUD_ERRORS,
)


def tool(fn):
    """Register a tool: tidy its description, hide secret-looking fields in what
    it returns, and make expected failures come back as a plain message the
    agent can relay."""
    return app.tool(description=inspect.cleandoc(fn.__doc__ or ""))(_guard(fn))


def _guard(fn):
    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def wrapped_async(*args, **kwargs):
            try:
                return scrub(await fn(*args, **kwargs))
            except EXPECTED_ERRORS as exc:
                return {"error": str(exc)}

        return wrapped_async

    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            return scrub(fn(*args, **kwargs))
        except EXPECTED_ERRORS as exc:
            return {"error": str(exc)}

    return wrapped


def with_controller(deployment: str, fn) -> Any:
    """Run fn(controller, connection) against the chosen controller."""
    conn = resolve(deployment)
    ctl = controller_for(conn)
    try:
        return fn(ctl, conn)
    finally:
        ctl.close()


def controller_for(conn: Connection, transport: httpx.BaseTransport | None = None) -> Controller:
    return Controller.for_connection(conn, transport)


# -- single-step changes, staged ----------------------------------------------------


def stage(conn: Connection, tool_name: str, action: str, details: dict, call: list, warnings: list | None = None) -> dict:
    """Keep a change the user has not agreed to yet. `call` is the API client
    method and its arguments, so apply_change can carry it out later."""
    change_id = uuid.uuid4().hex[:8]
    proposals = {
        key: value
        for key, value in state.load_proposals(conn.label).items()
        if time.time() - value["created"] < policy.PROPOSAL_SECONDS
    }
    proposals[change_id] = {
        "created": time.time(),
        "tool": tool_name,
        "action": action,
        "details": details,
        "call": call,
        "warnings": warnings or [],
    }
    state.save_proposals(conn.label, proposals)
    return {
        "change_id": change_id,
        "nothing_changed_yet": True,
        "controller": conn.host,
        "would_do": [{"change": action, "details": details}],
        "warnings": warnings or [],
        "next": (
            "Show the user exactly what would change, including any warnings. Only after they "
            f"agree, call apply_change('{change_id}'). The proposal lapses in 30 minutes."
        ),
    }
