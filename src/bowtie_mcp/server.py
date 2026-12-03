"""Controller tools and prompts: everything about a live Bowtie control plane.

Deploying a controller and connecting this computer live in deploy_tools.py;
access rules and the shared apply step live in access_tools.py. All of them
register on the one server in app.py.
"""

from __future__ import annotations

import asyncio
import datetime
import re
import time
import uuid
from typing import Any

import anyio
from urllib.parse import urlsplit

from bowtie_mcp import redact, validate
from bowtie_mcp import app as _app
from bowtie_mcp.app import app, stage
from bowtie_mcp.client import ApiError, BowtieClient
from bowtie_mcp.connection import Connection, resolve
from bowtie_mcp.controller import scrub
from bowtie_mcp.validate import Invalid

ToolResult = dict[str, Any] | list[Any]

_clients: dict[str, BowtieClient] = {}
# Automation and CI: carry out single-step changes at once instead of staging them.

# The only API client calls a staged change may make. apply_change refuses
# anything else, whatever the stored record says.
STAGED_CALLS = frozenset({
    "upsert_user", "delete_user", "delete_device", "assign_device", "change_device_state",
    "update_auth_decisions", "upsert_device_group", "add_devices_to_group",
    "remove_devices_from_group", "delete_device_group", "upsert_dns_config", "delete_dns_config",
    "upsert_collection", "add_collection_members", "remove_collection_members", "delete_collection",
    "upsert_dns_block_list", "delete_dns_block_list", "toggle_threat_category",
    "activate_threat_intel", "deactivate_threat_intel", "upsert_route_exclusion",
    "delete_route_exclusion",
})
_MAX_LOG_WINDOW = 31 * 86400


def _get_client(conn: Connection | None = None) -> BowtieClient:
    """The API client for the chosen controller (see connection.py for how it
    is chosen). A session is kept per Controller, user and credential: if any
    of them changes, the old session is dropped and a new one signs in."""
    conn = conn or resolve()
    client = _clients.get(conn.label)
    if client is not None and client.connection != conn:
        _clients.pop(conn.label, None)
        try:
            asyncio.get_running_loop().create_task(client.close())
        except RuntimeError:
            pass
        client = None
    if client is None:
        client = _clients[conn.label] = BowtieClient(conn)
    return client


def _ok(data: ToolResult) -> ToolResult:
    # Secret-looking fields (passwords, keys, tokens) never go back to the model.
    return scrub(data)


def _error(tool: str, err: Exception) -> dict[str, Any]:
    body: dict[str, Any] = {"tool": tool, "error": redact.text(validate.display(err, 300))}
    if isinstance(err, ApiError):
        body["status_code"] = err.status_code
        body["detail"] = err.detail
    return body


def devices_touched(method: str, args: list) -> list[str]:
    """The device ids a staged call approves, assigns or deletes."""
    if method in ("assign_device", "delete_device"):
        return [str(args[0])]
    if method == "change_device_state":
        return [str(item.get("id")) for item in args[0]]
    if method == "update_auth_decisions":
        return [str(item["device_id"]) for item in args[0] if item.get("device_id")]
    return []


def _typed(items: object, what: str, required: dict, optional: dict) -> list[dict]:
    """A list of objects with exactly the fields these tools know. Each field
    is checked; a field they do not know is refused, not passed along."""
    if not isinstance(items, list) or not items or len(items) > 500:
        raise Invalid(f"{what} must be a list of 1 to 500 objects.")
    clean = []
    for item in items:
        if not isinstance(item, dict):
            raise Invalid(f"Each of the {what} must be an object.")
        unknown = set(item) - set(required) - set(optional)
        missing = set(required) - set(item)
        if unknown or missing:
            problem = f"unknown field {validate.display(sorted(unknown)[0], 40)}" if unknown else f"missing field {sorted(missing)[0]}"
            raise Invalid(f"Each of the {what} has only the fields {sorted({**required, **optional})}: {problem}.")
        clean.append({key: {**required, **optional}[key](value) for key, value in item.items()})
    return clean


def _text(limit: int):
    def check(value: object) -> str:
        if not isinstance(value, str) or len(value) > limit or validate.display(value, limit) != value:
            raise Invalid(f"Text fields are plain single-line text of at most {limit} characters.")
        return value
    return check


def _one_of(*allowed: str):
    def check(value: object) -> str:
        if value not in allowed:
            raise Invalid(f"Must be one of: {', '.join(allowed)}.")
        return str(value)
    return check


def _location(value: object) -> dict:
    if not isinstance(value, dict) or set(value) != {"type", "value"}:
        raise Invalid('A location is {"type": ..., "value": ...} and nothing else.')
    return {"type": _one_of("ip", "cidr", "dns", "collection")(value["type"]), "value": _text(253)(value["value"])}


def _time_range(start: str, end: str) -> tuple[str, str]:
    """Start and end as epoch nanoseconds. Accepts RFC3339, epoch seconds or
    nanoseconds, "now", and relative forms such as "24h" and "7d". A query
    covers at most 31 days."""
    now = time.time()

    def parse(value: str) -> float:
        value = str(value).strip()
        if value == "now":
            return now
        relative = re.fullmatch(r"(\d{1,4})([dh])", value)
        if relative:
            return now - int(relative.group(1)) * (86400 if relative.group(2) == "d" else 3600)
        if re.fullmatch(r"\d{10}", value):
            return float(value)
        if re.fullmatch(r"\d{19}", value):
            return int(value) / 1e9
        try:
            return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            raise Invalid('Times are RFC3339, "now", or relative such as "24h" or "7d".') from None

    begin, finish = parse(start), parse(end)
    if finish <= begin:
        raise Invalid("The end time must be after the start time.")
    if finish - begin > _MAX_LOG_WINDOW:
        raise Invalid("A log query covers at most 31 days.")
    return f"{int(begin)}000000000", f"{int(finish)}000000000"


# ======================================================================
# Read Tools
# ======================================================================


@app.tool()
async def health_check() -> ToolResult:
    """Check that the Bowtie controller is reachable and responding.
    Use this first to verify connectivity before running other tools."""
    try:
        result = await _get_client().health_check()
        return _ok(result)
    except Exception as e:
        return _error("health_check", e)


# -- Users -------------------------------------------------------------


@app.tool()
async def list_users() -> ToolResult:
    """List all users in the Bowtie organization.
    Returns a map of user IDs to user objects with name, email, role, and status.
    Use this to find user IDs needed by other tools."""
    try:
        return _ok(await _get_client().list_users())
    except Exception as e:
        return _error("list_users", e)


@app.tool()
async def get_user(user_id: str) -> ToolResult:
    """Get details for a specific user by their UUID.
    Returns name, email, role (Owner/FullAdministrator/LimitedAdministrator/User), status, and permissions."""
    try:
        return _ok(await _get_client().get_user(user_id))
    except Exception as e:
        return _error("get_user", e)


@app.tool()
async def get_current_user() -> ToolResult:
    """Get information about the currently authenticated user and their devices.
    Useful for verifying who you're acting as."""
    try:
        return _ok(await _get_client().get_current_user())
    except Exception as e:
        return _error("get_current_user", e)


# -- User Groups -------------------------------------------------------


@app.tool()
async def list_user_groups() -> ToolResult:
    """List all user groups. Returns a map of group IDs to group objects.
    User groups are used in policy source predicates to control which users can access resources."""
    try:
        return _ok(await _get_client().list_user_groups())
    except Exception as e:
        return _error("list_user_groups", e)


@app.tool()
async def get_user_group(group_id: str) -> ToolResult:
    """Get a user group by ID, including its name and metadata."""
    try:
        return _ok(await _get_client().get_user_group(group_id))
    except Exception as e:
        return _error("get_user_group", e)


@app.tool()
async def list_users_in_group(group_id: str) -> ToolResult:
    """List all user IDs that are members of a specific user group."""
    try:
        return _ok(await _get_client().list_users_in_group(group_id))
    except Exception as e:
        return _error("list_users_in_group", e)


# -- Devices -----------------------------------------------------------


@app.tool()
async def get_device(device_id: str) -> ToolResult:
    """Get full details for a specific device including its state, assigned user,
    OS, last seen time, IPv4/IPv6 addresses, and posture information."""
    try:
        return _ok(await _get_client().get_device(device_id))
    except Exception as e:
        return _error("get_device", e)


@app.tool()
async def get_auth_decisions() -> ToolResult:
    """List pre-configured device auth decisions (pre-approvals or pre-rejections by serial number).
    Useful for MDM workflows where devices are approved before they first check in."""
    try:
        return _ok(await _get_client().get_auth_decisions())
    except Exception as e:
        return _error("get_auth_decisions", e)


# -- Device Groups -----------------------------------------------------


@app.tool()
async def get_device_group(group_id: str) -> ToolResult:
    """Get a device group by ID. Device groups are used in policy source predicates
    to control which devices can access resources."""
    try:
        return _ok(await _get_client().get_device_group(group_id))
    except Exception as e:
        return _error("get_device_group", e)


@app.tool()
async def list_devices_in_group(group_id: str) -> ToolResult:
    """List all devices that are members of a specific device group."""
    try:
        return _ok(await _get_client().list_devices_in_group(group_id))
    except Exception as e:
        return _error("list_devices_in_group", e)


# -- Policy Engine -----------------------------------------------------


@app.tool()
async def get_policy() -> ToolResult:
    """Get the complete network policy document. Returns three sections:
    - resources: network objects (IP/CIDR/DNS targets with protocol and ports)
    - resource_groups: named groups of resources used as policy destinations
    - policies: rules mapping source (who) to destination (what) with an action (Accept/Reject/Drop)

    This is the core of Bowtie's zero-trust model. Read this first when auditing or troubleshooting access."""
    try:
        return _ok(await _get_client().get_policy())
    except Exception as e:
        return _error("get_policy", e)


# -- DNS ---------------------------------------------------------------


@app.tool()
async def list_dns_configs() -> ToolResult:
    """List all DNS configurations. DNS configs define how Bowtie resolves
    internal domain names, including upstream servers, DNS64 strategy,
    resolver strategy (overlay/exclusive/drop), and site bindings."""
    try:
        return _ok(await _get_client().get_dns_configs())
    except Exception as e:
        return _error("list_dns_configs", e)


@app.tool()
async def get_dns_config(dns_id: str) -> ToolResult:
    """Get a specific DNS configuration by ID."""
    try:
        return _ok(await _get_client().get_dns_config(dns_id))
    except Exception as e:
        return _error("get_dns_config", e)


# -- Organization ------------------------------------------------------


@app.tool()
async def get_organization() -> ToolResult:
    """Get organization details including name, domain, DNS configs, IPv6 ranges, and sites.
    This is the top-level view of your Bowtie deployment."""
    try:
        return _ok(await _get_client().get_organization())
    except Exception as e:
        return _error("get_organization", e)


@app.tool()
async def get_org_config() -> ToolResult:
    """Get the organization configuration including device approval settings,
    session timeouts, telemetry preferences, version strategy, and security settings."""
    try:
        return _ok(await _get_client().get_org_config())
    except Exception as e:
        return _error("get_org_config", e)


# -- Sites -------------------------------------------------------------


@app.tool()
async def list_sites() -> ToolResult:
    """List all sites. A site represents a physical or virtual location (e.g., an office or VPC)
    with its own controllers and routable IP ranges."""
    try:
        return _ok(await _get_client().list_sites())
    except Exception as e:
        return _error("list_sites", e)


@app.tool()
async def get_site(site_id: str) -> ToolResult:
    """Get details for a specific site by ID."""
    try:
        return _ok(await _get_client().get_site(site_id))
    except Exception as e:
        return _error("get_site", e)


# -- Collections -------------------------------------------------------


@app.tool()
async def list_collections() -> ToolResult:
    """List all collections. Collections are named groups of network locations (IPs, CIDRs, DNS names)
    that can be referenced by resources, route exclusions, and other objects."""
    try:
        return _ok(await _get_client().list_collections())
    except Exception as e:
        return _error("list_collections", e)


@app.tool()
async def get_collection(collection_id: str) -> ToolResult:
    """Get a collection by ID, including all its members (network locations)."""
    try:
        return _ok(await _get_client().get_collection(collection_id))
    except Exception as e:
        return _error("get_collection", e)


# -- DNS Block Lists ---------------------------------------------------


@app.tool()
async def list_dns_block_lists() -> ToolResult:
    """List all DNS block lists configured in the organization.
    Block lists prevent resolution of known-bad domains."""
    try:
        return _ok(await _get_client().list_dns_block_lists())
    except Exception as e:
        return _error("list_dns_block_lists", e)


# -- Threat Categories -------------------------------------------------


@app.tool()
async def list_threat_categories() -> ToolResult:
    """List all threat intelligence categories with their enabled/disabled state.
    Categories group domains by threat type (malware, phishing, etc.)."""
    try:
        return _ok(await _get_client().list_threat_categories())
    except Exception as e:
        return _error("list_threat_categories", e)


@app.tool()
async def categorize_domain(domain: str) -> ToolResult:
    """Check which threat categories a domain belongs to.
    Walks parent domains, so sub.malware.example.com also matches example.com."""
    try:
        return _ok(await _get_client().categorize_domain(domain))
    except Exception as e:
        return _error("categorize_domain", e)


@app.tool()
async def get_threat_feed_config() -> ToolResult:
    """Get the current threat feed configuration including sync interval,
    last sync status, and whether block event logging is enabled."""
    try:
        return _ok(await _get_client().get_threat_feed_config())
    except Exception as e:
        return _error("get_threat_feed_config", e)


# -- API Keys ----------------------------------------------------------


@app.tool()
async def list_api_keys() -> ToolResult:
    """List all API keys in the organization. Shows key name, permissions,
    creation date, and last used info."""
    try:
        return _ok(await _get_client().list_api_keys())
    except Exception as e:
        return _error("list_api_keys", e)


# -- Controllers -------------------------------------------------------


@app.tool()
async def list_controllers() -> ToolResult:
    """List all controllers in the Bowtie cluster. Controllers are the
    enforcement points that handle WireGuard tunnels, DNS, and policy evaluation."""
    try:
        return _ok(await _get_client().list_controllers())
    except Exception as e:
        return _error("list_controllers", e)


@app.tool()
async def get_controller(controller_id: str) -> ToolResult:
    """Get details for a specific controller including its status, public address,
    version, features, and site assignment."""
    try:
        return _ok(await _get_client().get_controller(controller_id))
    except Exception as e:
        return _error("get_controller", e)


# -- Route Exclusions --------------------------------------------------


@app.tool()
async def list_route_exclusions() -> ToolResult:
    """List all route exclusions. Route exclusions define CIDRs that should
    bypass the Bowtie tunnel, typically for local network or split-tunnel scenarios."""
    try:
        return _ok(await _get_client().list_route_exclusions())
    except Exception as e:
        return _error("list_route_exclusions", e)


# ======================================================================
# Log Query Tools
# ======================================================================


async def _check_verdict_logging_status() -> dict:
    """Check which controllers have verdict logging enabled.
    Returns a summary with controller names and their logging status."""
    response = await _get_client().list_controllers()
    controllers = (
        response.get("controllers", []) if isinstance(response, dict) else response
    )
    status = []
    for c in controllers:
        status.append({
            "id": c.get("id"),
            "public_address": c.get("public_address", c.get("https_endpoint", "unknown")),
            "track_policy_verdict_logs": c.get("track_policy_verdict_logs", False),
            "track_policy_verdict_metrics": c.get("track_policy_verdict_metrics", False),
            "status": c.get("status"),
        })
    enabled = sum(1 for s in status if s["track_policy_verdict_logs"])
    return {
        "total_controllers": len(status),
        "logging_enabled_count": enabled,
        "controllers": status,
    }


@app.tool()
async def get_verdict_logging_status() -> ToolResult:
    """Check which controllers have policy verdict logging enabled.
    Verdict logging must be enabled per-controller before verdict logs
    will appear in queries. Returns the status of each controller.

    If logging is not enabled, the admin needs to enable
    track_policy_verdict_logs on each controller via the Bowtie UI
    or API before traffic analysis tools will return data."""
    try:
        return _ok(await _check_verdict_logging_status())
    except Exception as e:
        return _error("get_verdict_logging_status", e)


def _parse_loki_streams(result: dict) -> list[dict]:
    """Extract log entries from Loki query_range response into a flat list."""
    entries = []
    data = result.get("data", {})
    for stream in data.get("result", []):
        labels = stream.get("stream", {})
        for ts, line in stream.get("values", []):
            entry = {"timestamp": ts, "labels": labels, "line": line}
            entries.append(entry)
    return entries


def _parse_verdict_line(line: str) -> dict:
    """Parse an OTLP logfmt verdict log line into a structured dict.

    Log lines from Loki have fields prefixed with 'attribute_' (via OTLP
    collector). This strips the prefix and normalizes the keys.
    """
    fields = {}
    import shlex
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    for part in parts:
        if "=" in part:
            key, _, value = part.partition("=")
            # Strip the OTLP attribute_ prefix
            if key.startswith("attribute_"):
                key = key[len("attribute_"):]
            # Skip telemetry/instrumentation noise
            if key.startswith("resource_") or key.startswith("instrumentation_"):
                continue
            # Clean up null values
            if value in ('"null"', "null"):
                value = None
            fields[key] = value
    return fields


@app.tool()
async def query_verdict_logs(
    start: str,
    end: str,
    device_id: str | None = None,
    user_id: str | None = None,
    verdict: str | None = None,
    destination: str | None = None,
    protocol: str | None = None,
    limit: int = 500,
) -> ToolResult:
    """Query policy verdict logs over a time range. Returns raw firewall decisions
    showing what traffic was accepted, rejected, or dropped and why.

    Requires track_policy_verdict_logs to be enabled on the controller.

    Args:
        start: Start time — RFC3339 (e.g., "2026-04-06T00:00:00Z") or relative (e.g., "7d" for 7 days ago).
        end: End time — RFC3339 or "now".
        device_id: Filter to a specific device UUID.
        user_id: Filter to a specific user UUID.
        verdict: Filter by verdict: "Accept", "Reject", or "Drop".
        destination: Filter by destination IP or CIDR substring.
        protocol: Filter by protocol: "tcp", "udp", "icmp".
        limit: Max entries to return (default 500).
    """
    try:
        start_ts, end_ts = _time_range(start, end)
        result = await _get_client().query_verdict_logs(
            start_ts,
            end_ts,
            device_id=device_id,
            user_id=user_id,
            verdict=verdict,
            destination=destination,
            protocol=protocol,
            limit=limit,
        )
        entries = _parse_loki_streams(result)
        return _ok({"count": len(entries), "entries": entries})
    except Exception as e:
        return _error("query_verdict_logs", e)


@app.tool()
async def get_verdict_summary(
    start: str,
    end: str,
    limit: int = 5000,
) -> ToolResult:
    """Get an aggregated summary of policy verdicts over a time range.
    Groups traffic by destination, verdict, device, and user to identify patterns.

    Use this to understand traffic flows before creating or modifying policies.
    Particularly useful for finding:
    - Frequently dropped traffic that may need a new Allow policy
    - Overly broad Accept rules that could be tightened
    - Unusual traffic patterns from specific devices

    Args:
        start: Start time — RFC3339 or relative (e.g., "7d", "24h").
        end: End time — RFC3339 or "now".
        limit: Max raw entries to analyze (default 5000).
    """
    from collections import Counter

    try:
        start_ts, end_ts = _time_range(start, end)
        # Check logging status to warn about gaps
        logging_status = await _check_verdict_logging_status()

        result = await _get_client().query_verdict_logs(
            start_ts, end_ts, limit=limit
        )
        entries = _parse_loki_streams(result)

        # Parse and aggregate
        by_verdict: Counter = Counter()
        by_dest: Counter = Counter()
        by_device: Counter = Counter()
        by_user: Counter = Counter()
        dropped_flows: Counter = Counter()
        accepted_flows: Counter = Counter()

        for entry in entries:
            fields = _parse_verdict_line(entry.get("line", ""))
            v = fields.get("verdict", "unknown")
            dest = fields.get("destination_address", "unknown")
            dest_port = fields.get("destination_port", "")
            device = fields.get("device_name", fields.get("device_id", "unknown"))
            user = fields.get("user_id", "unknown")
            proto = fields.get("protocol", "")

            by_verdict[v] += 1
            by_dest[f"{dest}:{dest_port}/{proto}"] += 1
            by_device[device] += 1
            by_user[user] += 1

            flow_key = f"{dest}:{dest_port}/{proto}"
            if v in ("Reject", "Drop"):
                dropped_flows[flow_key] += 1
            elif v == "Accept":
                accepted_flows[flow_key] += 1

        summary: dict[str, Any] = {
            "total_entries": len(entries),
            "by_verdict": dict(by_verdict.most_common()),
            "top_destinations": dict(by_dest.most_common(20)),
            "top_devices": dict(by_device.most_common(20)),
            "top_users": dict(by_user.most_common(20)),
            "top_dropped_flows": dict(dropped_flows.most_common(20)),
            "top_accepted_flows": dict(accepted_flows.most_common(20)),
        }

        # Add logging status warnings
        total = logging_status["total_controllers"]
        enabled = logging_status["logging_enabled_count"]
        if enabled == 0:
            summary["warning"] = (
                f"Policy verdict logging is not enabled on any of your {total} controller(s). "
                "No verdict data will be available. Enable track_policy_verdict_logs on each "
                "controller to start collecting traffic data."
            )
        elif enabled < total:
            disabled_controllers = [
                c["public_address"]
                for c in logging_status["controllers"]
                if not c["track_policy_verdict_logs"]
            ]
            summary["warning"] = (
                f"Policy verdict logging is only enabled on {enabled} of {total} controller(s). "
                f"Traffic through these controllers is not included: {', '.join(disabled_controllers)}. "
                "Enable track_policy_verdict_logs on all controllers for complete coverage."
            )

        return _ok(summary)
    except Exception as e:
        return _error("get_verdict_summary", e)


@app.tool()
async def query_dns_logs(
    start: str,
    end: str,
    domain: str | None = None,
    device_id: str | None = None,
    category: str | None = None,
    limit: int = 500,
) -> ToolResult:
    """Query DNS block/audit logs over a time range. Shows DNS queries that were
    blocked by threat categories or block lists, including the domain, category,
    and which device/user triggered it.

    Args:
        start: Start time — RFC3339 or relative (e.g., "7d", "24h").
        end: End time — RFC3339 or "now".
        domain: Filter by domain name substring.
        device_id: Filter to a specific device UUID.
        category: Filter by threat category (e.g., "malware/callhome").
        limit: Max entries to return (default 500).
    """
    try:
        start_ts, end_ts = _time_range(start, end)
        result = await _get_client().query_dns_logs(
            start_ts,
            end_ts,
            domain=domain,
            device_id=device_id,
            category=category,
            limit=limit,
        )
        entries = _parse_loki_streams(result)
        return _ok({"count": len(entries), "entries": entries})
    except Exception as e:
        return _error("query_dns_logs", e)


# ======================================================================
# Write Tools (staged: each returns a change_id for apply_change)
# ======================================================================
#
# Access rules, destinations, resources, user groups and device approval are
# changed with propose_change (access_tools.py), which checks a whole change
# by name. The tools below cover everything else, one object at a time.


async def _change(
    tool_name: str,
    action: str,
    details: dict[str, Any],
    method: str,
    args: list[Any],
    warnings: list[str] | None = None,
) -> ToolResult:
    """Stage one API call for apply_change. Nothing is sent to the controller
    here: every change is two calls, with nothing that turns the first into
    the second."""
    try:
        client = _get_client()
        mark = await anyio.to_thread.run_sync(_app.state_fingerprint, client.connection)
        return stage(client.connection, tool_name, action, scrub(details), [[method, args]], warnings, fingerprint=mark)
    except Exception as e:
        return _error(tool_name, e)


async def _refuse_controller(device_id: str, client: BowtieClient | None = None) -> None:
    """Controllers show up in the device list. They are never approved,
    assigned to a user or deleted through these tools. A device that cannot
    be read is refused as well."""
    found = await (client or _get_client()).get_device(device_id)
    device = found.get("device", found) if isinstance(found, dict) else None
    if not isinstance(device, dict) or not device.get("id"):
        raise ValueError("That device could not be read from the Controller, so it was left alone.")
    if device.get("controller_id") or "controller" in str(device.get("device_os", "")).lower():
        raise ValueError(
            "That device is a controller. Controllers are not assigned to users or deleted from here."
        )


# -- User Writes -------------------------------------------------------


@app.tool()
async def upsert_user(
    name: str,
    email: str | None = None,
    role: str | None = None,
    status: str | None = None,
    user_id: str | None = None,
    username: str | None = None,
) -> ToolResult:
    """Create or update a user. Provide user_id to update an existing user.
    Returns a change_id; nothing changes until apply_change.

    Args:
        name: The user's display name.
        email: Email address (used for login with password auth).
        role: One of Owner, FullAdministrator, LimitedAdministrator, User.
        status: One of Active, Disabled.
        user_id: UUID to update an existing user; omit to create a new one.
        username: Optional login username.
    """
    data: dict[str, Any] = {"name": name}
    data["id"] = user_id or str(uuid.uuid4())
    if email:
        data["email"] = email
    if username:
        data["username"] = username
    if role:
        data["role"] = role
    if status:
        data["status"] = status

    warnings = []
    if role in ("Owner", "FullAdministrator"):
        warnings.append(f"The role {role} gives {name} full control of this network.")
    action = "update user" if user_id else "create user"
    return await _change("upsert_user", action, data, "upsert_user", [data], warnings)


@app.tool()
async def delete_user(user_id: str) -> ToolResult:
    """Delete a user by ID. The user must be Disabled first.
    Only Owner or FullAdministrator roles can delete users.
    Returns a change_id; nothing changes until apply_change.

    Args:
        user_id: UUID of the user to delete.
    """
    return await _change("delete_user", "delete user", {"user_id": user_id}, "delete_user", [user_id])


# -- Device Writes -----------------------------------------------------
# Approving or rejecting a device: propose_change with
# {"kind": "device", "op": "set_state", ...}.


@app.tool()
async def delete_device(device_id: str) -> ToolResult:
    """Delete a rejected device for cleanup after decommissioning.
    The device must be in 'rejected' state first.
    Returns a change_id; nothing changes until apply_change.

    Args:
        device_id: UUID of the device to delete.
    """
    try:
        await _refuse_controller(device_id)
    except Exception as e:
        return _error("delete_device", e)
    return await _change("delete_device", "delete device", {"device_id": device_id}, "delete_device", [device_id])


@app.tool()
async def assign_device(device_id: str, user_id: str | None = None) -> ToolResult:
    """Assign or reassign a device to a user. This normally happens at authentication
    time, but admins can override it here. Controllers are refused.
    Returns a change_id; nothing changes until apply_change.

    Args:
        device_id: The device to assign.
        user_id: The user UUID to assign to. Omit to unassign.
    """
    try:
        await _refuse_controller(device_id)
    except Exception as e:
        return _error("assign_device", e)
    return await _change(
        "assign_device",
        "assign device to user" if user_id else "unassign device",
        {"device_id": device_id, "user_id": user_id},
        "assign_device",
        [device_id, user_id],
    )


@app.tool()
async def update_auth_decisions(decisions: list[dict]) -> ToolResult:
    """Create or update device auth decisions (pre-approve or pre-reject by serial number).
    Each decision needs: serial (string), enforce_state ('accepted'/'rejected'/'retain').

    Use this for MDM integration — approve devices by serial before they check in.
    Returns a change_id; nothing changes until apply_change.

    Args:
        decisions: List of {serial, enforce_state} dicts. Optionally include device_id.
    """
    try:
        decisions = _typed(
            decisions, "decisions",
            {"serial": _text(128), "enforce_state": _one_of("accepted", "rejected", "retain")},
            {"device_id": lambda v: validate.object_id(v, "device id"), "id": lambda v: validate.object_id(v, "id")},
        )
    except Invalid as e:
        return _error("update_auth_decisions", e)
    return await _change(
        "update_auth_decisions",
        f"upsert {len(decisions)} auth decision(s)",
        {"decisions": decisions},
        "update_auth_decisions",
        [decisions],
    )


# -- Device Group Writes -----------------------------------------------


@app.tool()
async def upsert_device_group(
    name: str,
    group_id: str | None = None,
    description: str | None = None,
) -> ToolResult:
    """Create or update a device group. Device groups are used in policy source
    predicates to control access by device membership.
    Returns a change_id; nothing changes until apply_change.

    Args:
        name: Human-readable group name.
        group_id: UUID to update an existing group; omit to create.
        description: Optional group description.
    """
    data: dict[str, Any] = {"name": name}
    if group_id:
        data["id"] = group_id
    if description:
        data["description"] = description

    action = "update device group" if group_id else "create device group"
    return await _change("upsert_device_group", action, data, "upsert_device_group", [data])


@app.tool()
async def add_devices_to_group(group_id: str, device_ids: list[str]) -> ToolResult:
    """Add devices to a device group.
    Returns a change_id; nothing changes until apply_change.

    Args:
        group_id: The group to add devices to.
        device_ids: List of device UUIDs to add.
    """
    return await _change(
        "add_devices_to_group",
        "add devices to group",
        {"group_id": group_id, "device_ids": device_ids},
        "add_devices_to_group",
        [group_id, device_ids],
    )


@app.tool()
async def remove_devices_from_group(group_id: str, device_ids: list[str]) -> ToolResult:
    """Remove devices from a device group.
    Returns a change_id; nothing changes until apply_change.

    Args:
        group_id: The group to remove devices from.
        device_ids: List of device UUIDs to remove.
    """
    return await _change(
        "remove_devices_from_group",
        "remove devices from group",
        {"group_id": group_id, "device_ids": device_ids},
        "remove_devices_from_group",
        [group_id, device_ids],
    )


@app.tool()
async def delete_device_group(group_id: str) -> ToolResult:
    """Delete a device group. Policies referencing this group will need to be updated.
    Returns a change_id; nothing changes until apply_change.

    Args:
        group_id: UUID of the group to delete.
    """
    return await _change(
        "delete_device_group", "delete device group", {"group_id": group_id}, "delete_device_group", [group_id]
    )


# -- DNS Writes --------------------------------------------------------


@app.tool()
async def upsert_dns_config(
    name: str,
    server_addrs: list[str],
    strategy_resolver: str = "overlay",
    strategy_dns64: str = "never",
    is_search_domain: bool = False,
    is_log: bool = False,
    dns_id: str | None = None,
    include_only_site_ids: list[str] | None = None,
) -> ToolResult:
    """Create or update a DNS configuration for an internal domain.
    Returns a change_id; nothing changes until apply_change.

    Args:
        name: The domain name (e.g., "internal.example.com").
        server_addrs: List of upstream DNS server IPs (e.g., ["10.0.0.53", "10.0.0.54"]).
        strategy_resolver: How Bowtie resolves this domain:
            - "overlay" — resolve via both Bowtie and system DNS, prefer Bowtie
            - "exclusive" — only resolve via Bowtie's configured servers
            - "drop" — block all resolution for this domain
        strategy_dns64: DNS64 behavior: "preferred", "fallback", or "never".
        is_search_domain: If true, clients add this to their DNS search list.
            Must be true if using DNS64.
        is_log: Whether to log DNS queries for this domain.
        dns_id: UUID to update existing; omit to create new.
        include_only_site_ids: Limit this DNS config to specific sites (for overlapping IP space).
    """
    did = dns_id or str(uuid.uuid4())
    servers = {}
    for i, addr in enumerate(server_addrs):
        sid = str(uuid.uuid4())
        servers[sid] = {"id": sid, "addr": addr, "order": i}

    data: dict[str, Any] = {
        "id": did,
        "name": name,
        "servers": servers,
        "include_only_sites": include_only_site_ids or [],
        "is_counted": True,
        "is_log": is_log,
        "is_search_domain": is_search_domain,
        "dns64_exclude": {},
        "strategy_dns64": strategy_dns64,
        "strategy_resolver": strategy_resolver,
    }

    action = "update DNS config" if dns_id else "create DNS config"
    return await _change("upsert_dns_config", action, data, "upsert_dns_config", [data])


@app.tool()
async def delete_dns_config(dns_id: str) -> ToolResult:
    """Delete a DNS configuration.
    Returns a change_id; nothing changes until apply_change.

    Args:
        dns_id: UUID of the DNS config to delete.
    """
    return await _change("delete_dns_config", "delete DNS config", {"dns_id": dns_id}, "delete_dns_config", [dns_id])


# -- Collection Writes -------------------------------------------------


@app.tool()
async def upsert_collection(
    name: str,
    description: str = "",
    collection_id: str | None = None,
) -> ToolResult:
    """Create or update a collection. Collections group network locations
    (IPs, CIDRs, DNS names) for use in resources and route exclusions.
    Returns a change_id; nothing changes until apply_change.

    Args:
        name: Human-readable collection name.
        description: Optional description.
        collection_id: UUID to update existing; omit to create new.
    """
    data: dict[str, Any] = {"name": name, "description": description}
    if collection_id:
        data["id"] = collection_id

    action = "update collection" if collection_id else "create collection"
    return await _change("upsert_collection", action, data, "upsert_collection", [data])


@app.tool()
async def add_collection_members(collection_id: str, members: list[dict]) -> ToolResult:
    """Add members (network locations) to a collection.
    Returns a change_id; nothing changes until apply_change.

    Each member needs: name, comment, location ({type, value}).
    Location types: ip, cidr, dns, collection.

    Example member: {"id": "auto-generated", "name": "Web Server", "comment": "",
                     "location": {"type": "ip", "value": "10.0.1.5"}}

    Args:
        collection_id: The collection to add members to.
        members: List of member objects. IDs will be auto-generated if missing.
    """
    try:
        members = _typed(
            members, "members",
            {"name": _text(120), "location": _location},
            {"id": lambda v: validate.object_id(v, "member id"), "comment": _text(300)},
        )
        collection_id = validate.object_id(collection_id, "collection id")
    except Invalid as e:
        return _error("add_collection_members", e)
    for m in members:
        m.setdefault("id", str(uuid.uuid4()))
        m.setdefault("comment", "")
    return await _change(
        "add_collection_members",
        f"add {len(members)} member(s) to collection",
        {"collection_id": collection_id, "members": members},
        "add_collection_members",
        [collection_id, members],
    )


@app.tool()
async def remove_collection_members(collection_id: str, member_ids: list[str]) -> ToolResult:
    """Remove members from a collection by their IDs.
    Returns a change_id; nothing changes until apply_change.

    Args:
        collection_id: The collection to remove members from.
        member_ids: List of member UUIDs to remove.
    """
    return await _change(
        "remove_collection_members",
        f"remove {len(member_ids)} member(s) from collection",
        {"collection_id": collection_id, "member_ids": member_ids},
        "remove_collection_members",
        [collection_id, member_ids],
    )


@app.tool()
async def delete_collection(collection_id: str) -> ToolResult:
    """Delete a collection. Resources referencing it will need to be updated.
    Returns a change_id; nothing changes until apply_change.

    Args:
        collection_id: UUID of the collection to delete.
    """
    return await _change(
        "delete_collection", "delete collection", {"collection_id": collection_id}, "delete_collection", [collection_id]
    )


# -- DNS Block List Writes ---------------------------------------------


@app.tool()
async def upsert_dns_block_list(
    name: str,
    upstream: str | None = None,
    contents: str | None = None,
    block_list_id: str | None = None,
    override_to_allow: str | None = None,
) -> ToolResult:
    """Create or update a DNS block list.
    Returns a change_id; nothing changes until apply_change.

    Args:
        name: Block list name.
        upstream: URL to fetch the block list from (e.g., a community hosts file).
        contents: Inline block list content (domain list). Use instead of upstream.
        block_list_id: UUID to update existing; omit to create new.
        override_to_allow: Domains to allow even if on the list.
    """
    data: dict[str, Any] = {"name": name}
    warnings = []
    if block_list_id:
        data["id"] = block_list_id
    if upstream:
        # The Controller fetches this itself, from inside the user's network.
        # Only a public name over HTTPS is passed on: never an address, a
        # sign-in, or a port of the user's own machines.
        try:
            parts = urlsplit(upstream)
            host = validate.hostname(parts.hostname)
            plain = parts.scheme == "https" and parts.port in (None, 443) and not (parts.username or parts.password)
        except (ValueError, Invalid):
            plain = False
        if not plain or upstream != upstream.strip() or any(ch.isspace() for ch in upstream):
            return _error("upsert_dns_block_list", Invalid(
                "upstream must be an https address on a public host name, with no sign-in or port in it."
            ))
        warnings.append(f"The Controller itself will download this list from {host}, each time it refreshes.")
        data["upstream"] = upstream
    if contents:
        data["contents"] = contents
    if override_to_allow is not None:
        data["override_to_allow"] = override_to_allow

    action = "update DNS block list" if block_list_id else "create DNS block list"
    return await _change("upsert_dns_block_list", action, data, "upsert_dns_block_list", [data], warnings)


@app.tool()
async def delete_dns_block_list(block_list_id: str) -> ToolResult:
    """Delete a DNS block list.
    Returns a change_id; nothing changes until apply_change.

    Args:
        block_list_id: UUID of the block list to delete.
    """
    return await _change(
        "delete_dns_block_list",
        "delete DNS block list",
        {"block_list_id": block_list_id},
        "delete_dns_block_list",
        [block_list_id],
    )


# -- Threat Category Writes --------------------------------------------


@app.tool()
async def toggle_threat_category(source_path: str, enabled: bool) -> ToolResult:
    """Enable or disable a threat intelligence category by its source_path
    (e.g., "malware/callhome", "illegal/phishing").
    Returns a change_id; nothing changes until apply_change.

    Args:
        source_path: The category identifier (from list_threat_categories).
        enabled: True to enable blocking, False to disable.
    """
    return await _change(
        "toggle_threat_category",
        f"{'enable' if enabled else 'disable'} threat category '{source_path}'",
        {"source_path": source_path, "enabled": enabled},
        "toggle_threat_category",
        [source_path, enabled],
    )


@app.tool()
async def activate_threat_intel() -> ToolResult:
    """Activate Bowtie Threat Intel. Creates category entities, enables the feed,
    and kicks off a background sync.
    Returns a change_id; nothing changes until apply_change.
    """
    return await _change("activate_threat_intel", "activate threat intelligence", {}, "activate_threat_intel", [])


@app.tool()
async def deactivate_threat_intel() -> ToolResult:
    """Deactivate Bowtie Threat Intel.
    Returns a change_id; nothing changes until apply_change.
    """
    return await _change(
        "deactivate_threat_intel", "deactivate threat intelligence", {}, "deactivate_threat_intel", []
    )


# -- Route Exclusion Writes --------------------------------------------


@app.tool()
async def upsert_route_exclusion(
    name: str,
    collection_id: str,
    exclusion_id: str | None = None,
) -> ToolResult:
    """Create or update a route exclusion. Route exclusions define CIDRs
    (via a collection) that bypass the Bowtie tunnel.
    Returns a change_id; nothing changes until apply_change.

    Args:
        name: Human-readable name for the exclusion.
        collection_id: Collection containing the CIDRs to exclude.
        exclusion_id: UUID to update existing; omit to create new.
    """
    data: dict[str, Any] = {"name": name, "collection-id": collection_id}
    if exclusion_id:
        data["id"] = exclusion_id

    action = "update route exclusion" if exclusion_id else "create route exclusion"
    return await _change("upsert_route_exclusion", action, data, "upsert_route_exclusion", [data])


@app.tool()
async def delete_route_exclusion(exclusion_id: str) -> ToolResult:
    """Delete a route exclusion.
    Returns a change_id; nothing changes until apply_change.

    Args:
        exclusion_id: UUID of the route exclusion to delete.
    """
    return await _change(
        "delete_route_exclusion",
        "delete route exclusion",
        {"exclusion_id": exclusion_id},
        "delete_route_exclusion",
        [exclusion_id],
    )


# ======================================================================
# MCP Prompts — guided multi-step workflows
# ======================================================================


@app.prompt()
def onboard_team(team_name: str, resource_descriptions: str, access_action: str = "Accept") -> str:
    """Guide the user through onboarding a team: create a user group, define resources,
    create a resource group, and set up a policy granting access."""
    team_name = validate.display(team_name, 300)
    resource_descriptions = validate.display(resource_descriptions, 300)
    access_action = validate.display(access_action, 300)
    return f"""You are helping an admin onboard the "{team_name}" team in Bowtie.

Follow these steps using the available tools:

Build one propose_change call whose list of changes contains:

1. A **user group** called "{team_name}" ({{"kind": "user_group", "op": "upsert", ...}}).
   Ask who belongs in it and pass their emails as "members".
2. A **resource** for each item described below ({{"kind": "resource", "op": "upsert", ...}}):
   {resource_descriptions}
3. A **resource group** called "{team_name} Resources" listing those resources by name.
4. A **policy** with "who": {{"user_group": "{team_name}"}}, "to": "{team_name} Resources",
   "action": "{access_action}".

propose_change changes nothing. Show the admin exactly what it says it would do, with any
warnings. Only after they agree, call apply_change with the change_id, then summarize what
was created.
"""


@app.prompt()
def audit_policies() -> str:
    """Audit all policies, resources, and resource groups for security issues."""
    return """You are auditing the Bowtie network policy configuration.

1. Call list_rules for the rules in the order they are checked, in plain words, and
   get_policy if you need the raw policy document.
2. Call list_people and list_devices (or device groups if available) for context.
3. Analyze each policy for potential issues:
   - Policies using "Always" source predicate (matches all devices) — flag as overly permissive
   - Policies with "Accept" action on broad CIDRs (e.g., 0.0.0.0/0, 10.0.0.0/8) — flag for review
   - Policies without an order set — could cause evaluation surprises
   - Disabled policies that might be stale
4. For each finding, explain the risk and suggest a tighter alternative.
5. Present a summary table: Policy ID | Source | Destination | Action | Finding
"""


@app.prompt()
def troubleshoot_access(target: str, user_or_device_id: str | None = None) -> str:
    """Troubleshoot why a user/device can or cannot access a destination."""
    target = validate.display(target, 300)
    context = f' for user/device "{validate.display(user_or_device_id, 80)}"' if user_or_device_id else ""
    return f"""You are troubleshooting network access to "{target}"{context}.

Follow these diagnostic steps:

1. **Ask the controller**: Call check_access with who ({{"user": email}}, {{"user_group": name}}
   or {{"device": name or id}}), the destination "{target}", and the protocol and port if known.
   It answers with the controller's own verdict per device and the rule that decided it.
2. **Identify the device/user**: Call list_devices and check the device state (must be
   'accepted') and that a user is assigned. Use get_device for full details.
3. **Check policies**: Call list_rules. Find rules whose destination covers "{target}",
   and check whether the user/device matches who each rule is for.
4. **Check DNS**: Call list_dns_configs to see if the target domain is configured.
   Check resolver strategy (overlay vs exclusive vs drop).
5. **Summarize**: Explain the access decision — which policy matched (or didn't),
   why access is granted or denied, and what to change to fix it.
"""


@app.prompt()
def review_pending_devices() -> str:
    """Review and batch approve or reject pending devices."""
    return """You are reviewing devices pending approval in Bowtie.

1. Call list_devices with state_filter="pending" to get all pending devices.
2. For each pending device, show:
   - Device name, OS, type
   - Serial number (if available)
   - Assigned user (if any)
   - Last seen / reported public IP
3. Present the list as a table and ask the admin which devices to approve or reject.
4. Put the decisions in one propose_change call, one
   {"kind": "device", "op": "set_state", "device": ..., "state": "accepted" | "rejected"}
   per device. It changes nothing; show the admin what it would do.
5. After the admin agrees, call apply_change with the change_id and show a summary of what changed.
"""


@app.prompt()
def analyze_traffic(time_range: str = "7d") -> str:
    """Analyze policy verdict logs to recommend new or improved policies.
    Identifies dropped traffic that may need Allow policies, overly broad
    rules that could be tightened, and unusual traffic patterns."""
    time_range = validate.display(time_range, 300)
    return f"""You are analyzing network traffic patterns to recommend policy changes for a Bowtie cluster.

IMPORTANT guidelines:
- Only recommend changes that are directly supported by the traffic data. Do not suggest general security hygiene, resource cleanup, or posture improvements unless the admin specifically asks.
- Broad policies (like "Always → Accept all") are common and expected, especially in early or growing deployments. Frame tightening suggestions as opportunities, not problems. Never imply the admin's configuration is wrong.
- Keep recommendations strictly traffic-derived. If you notice something interesting that isn't actionable from traffic data alone, leave it out.

Follow these steps:

1. **Check logging status**: Call get_verdict_logging_status to verify which controllers have
   policy verdict logging enabled. If none do, stop and tell the admin they need to enable
   track_policy_verdict_logs on their controllers first. If only some have it enabled, note
   which controllers are missing coverage so the admin understands the data may be incomplete.

2. **Pull verdict summary**: Call get_verdict_summary with start="{time_range}" and end="now".
   This gives you aggregated traffic data: top destinations, dropped flows, accepted flows, per-device and per-user breakdowns.

3. **Pull current policies**: Call get_policy to get the full policy document (resources, resource groups, policies).

4. **Pull group context**: Call list_people and list_devices (or specific device groups) to understand the organizational structure.

5. **Analyze dropped traffic** (most actionable):
   - Look at top_dropped_flows — these are destinations that devices are trying to reach but being denied.
   - For each significant dropped flow, determine:
     - Which devices/users are generating this traffic?
     - Is this legitimate business traffic that needs an Allow policy?
     - What resource, resource group, and policy would need to be created?
   - If you need more detail on a specific flow, call query_verdict_logs with filters to drill down.

6. **Analyze accepted traffic** (tightening opportunities):
   - Look for Accept policies with broad sources (predicate "Always") or broad destinations (0.0.0.0/0, large CIDRs).
   - Cross-reference with actual traffic: is the broad policy only being matched by traffic to a narrow set of destinations?
   - If the traffic shows the broad policy could be replaced with a few specific rules covering the same flows, suggest it as an option — not a requirement.

7. **Present recommendations** as a prioritized list:
   - **High priority**: Legitimate traffic being dropped (blocking business operations)
   - **Medium priority**: Broad policies that could be scoped down based on observed traffic patterns
   - **Low priority**: Traffic patterns worth noting (e.g., devices with no user assignment that will need policies if a broad rule is removed)

   For each recommendation, include:
   - What the traffic data shows (specific flows, counts, devices involved)
   - The specific policy change to make (source predicate, destination, action)
   - How to implement it as a propose_change request (resource, resource_group and policy changes)

8. **Ask the admin** which recommendations they'd like to implement. Put those in one propose_change call, show what it would do, and call apply_change only after they agree.
"""


# Registered last so that `import bowtie_mcp.server` brings up the whole tool set.
from bowtie_mcp import access_tools, deploy_tools  # noqa: E402, F401
