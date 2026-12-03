"""Thin async HTTP client wrapping the Bowtie Control Plane REST API."""

from __future__ import annotations

import re
from typing import Any

import anyio
import httpx

from bowtie_mcp import net, redact
from bowtie_mcp.connection import Connection, resolve
from bowtie_mcp.controller import said
from bowtie_mcp.validate import Invalid, display, object_id

API_PREFIX = "/-net/api/v0"

# Values a log filter may contain. Anything else is refused before it is
# placed inside a query.
_LOG_FILTERS = {
    "verdict": re.compile(r"^(Accept|Reject|Drop)$"),
    "protocol": re.compile(r"^[a-z0-9]{1,10}$"),
    "destination": re.compile(r"^[0-9A-Fa-f:./]{1,64}$"),
    "domain": re.compile(r"^[A-Za-z0-9._-]{1,253}$"),
    "category": re.compile(r"^[A-Za-z0-9/_-]{1,80}$"),
}
_LOG_TIME = re.compile(r"^(\d{10,19}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2}))$")
MAX_LOG_LINES = 5000


def _id(value: Any) -> str:
    """An object id on its way into a URL path."""
    return object_id(value)


def _log_filter(kind: str, value: str) -> str:
    if kind in ("device_id", "user_id"):
        return object_id(value, kind.replace("_", " "))
    if not _LOG_FILTERS[kind].match(value):
        raise Invalid(f"That {kind} filter is not in a form that can be searched for.")
    return value


class AuthError(Exception):
    """Raised when authentication fails or a session expires."""


class ApiError(Exception):
    """Raised on non-2xx responses from the Bowtie API. Carries the status
    and a short, cleaned excerpt of the answer, never the raw body."""

    def __init__(self, status_code: int, detail: str, url: str) -> None:
        self.status_code = status_code
        self.detail = display(redact.text(detail or ""), 160)
        self.url = display(url, 120)
        super().__init__(f"HTTP {status_code} from {self.url}.{said(detail)}")


class BowtieClient:
    """Async HTTP client for the Bowtie control plane.

    Supports two auth modes:
      1. API key — sent as HTTP Basic auth.
      2. Password — logs in to obtain a session cookie.

    Where the controller and its sign-in come from (a stored deployment, or
    the BOWTIE_* environment variables) is decided in connection.py.
    """

    def __init__(self, conn: Connection | None = None) -> None:
        conn = conn or resolve()
        self.connection = conn
        self._base = conn.base_url
        self._api_key_id, self._api_key_secret = conn.api_key or (None, None)
        self._username = conn.email
        self._password = conn.password
        redact.remember(conn.password)
        if conn.api_key:
            redact.remember(conn.api_key[1])
        self._client: httpx.AsyncClient | None = None
        self._authenticated = False

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self._base,
                timeout=30.0,
                follow_redirects=False,
                headers=dict(net.HEADERS),
            )
        if not self._authenticated:
            await self._authenticate()
        return self._client

    async def _authenticate(self) -> None:
        assert self._client is not None
        if self._api_key_id and self._api_key_secret:
            self._client.auth = httpx.BasicAuth(self._api_key_id, self._api_key_secret)
            self._authenticated = True
        elif self._username and self._password:
            resp = await self._exchange(
                self._client,
                "POST",
                f"{API_PREFIX}/user/login",
                json={
                    "email_or_username": self._username,
                    "password": self._password,
                },
            )
            if resp.status_code not in (200, 301, 302, 303):
                raise AuthError(f"Login failed: HTTP {resp.status_code}")
            self._authenticated = True
        else:
            raise AuthError(
                "Provide BOWTIE_API_KEY_ID + BOWTIE_API_KEY_SECRET, "
                "or BOWTIE_USERNAME + BOWTIE_PASSWORD"
            )

    @staticmethod
    async def _exchange(client: httpx.AsyncClient, method: str, url: str, **kwargs) -> httpx.Response:
        """One request, with the answer bounded in size and time. Whatever
        session cookie the Controller sets, on any answer, is kept out of
        everything these tools return."""
        try:
            # One limit on the whole exchange, from the request to the last byte.
            with anyio.fail_after(net.RESPONSE_SECONDS):
                async with client.stream(method, url, **kwargs) as resp:
                    answer = await net.abounded(resp)
        except TimeoutError:
            raise net.ResponseRefused("The Controller's answer took too long to arrive and was abandoned.") from None
        for cookie in client.cookies.jar:
            redact.remember(cookie.value)
        return answer

    async def _re_authenticate(self) -> None:
        self._authenticated = False
        await self._authenticate()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json: Any | None = None,
        params: dict[str, str] | None = None,
    ) -> Any:
        client = await self._ensure_client()
        url = f"{API_PREFIX}{path}"
        resp = await self._exchange(client, method, url, json=json, params=params)

        # Handle auth expiry — retry once after re-authenticating
        if resp.status_code == 401:
            await self._re_authenticate()
            client = await self._ensure_client()
            resp = await self._exchange(client, method, url, json=json, params=params)

        if resp.status_code == 204:
            return {"ok": True}

        if resp.status_code >= 400:
            try:
                detail = resp.text
            except Exception:
                detail = resp.reason_phrase or "Unknown error"
            raise ApiError(resp.status_code, detail, url)

        if not resp.content:
            return {"ok": True}

        return resp.json()

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    async def health_check(self) -> dict:
        """Check that the controller is up."""
        client = await self._ensure_client()
        resp = await client.get(f"{API_PREFIX}/ok")
        return {"status": "ok" if resp.status_code == 200 else "error"}

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    async def list_users(self) -> dict:
        return await self._request("GET", "/users")

    async def get_user(self, user_id: str) -> dict:
        return await self._request("GET", f"/user/{_id(user_id)}")

    async def upsert_user(self, data: dict) -> dict:
        return await self._request("POST", "/user/upsert", json=data)

    async def delete_user(self, user_id: str) -> dict:
        return await self._request("DELETE", f"/user/{_id(user_id)}")

    async def get_current_user(self) -> dict:
        return await self._request("POST", "/user/me")

    # ------------------------------------------------------------------
    # User Groups
    # ------------------------------------------------------------------

    async def list_user_groups(self) -> dict:
        return await self._request("GET", "/group")

    async def get_user_group(self, group_id: str) -> dict:
        return await self._request("GET", f"/group/{_id(group_id)}")

    async def list_users_in_group(self, group_id: str) -> dict:
        return await self._request("GET", f"/group/{_id(group_id)}/list")

    async def upsert_user_group(self, data: dict) -> dict:
        return await self._request("POST", "/group/upsert", json=data)

    async def add_users_to_group(self, group_id: str, users: list[dict]) -> dict:
        return await self._request(
            "POST", "/group/addusers", json={"group_id": group_id, "users": users}
        )

    async def remove_users_from_group(self, group_id: str, users: list[dict]) -> dict:
        return await self._request(
            "POST", "/group/removeusers", json={"group_id": group_id, "users": users}
        )

    async def delete_user_group(self, group_id: str) -> dict:
        return await self._request("DELETE", f"/group/{_id(group_id)}")

    # ------------------------------------------------------------------
    # Devices
    # ------------------------------------------------------------------

    async def list_devices(self) -> dict:
        return await self._request("GET", "/device")

    async def get_device(self, device_id: str) -> dict:
        return await self._request("GET", f"/device/{_id(device_id)}")

    async def update_device(self, device_id: str, data: dict) -> dict:
        return await self._request("POST", f"/device/{_id(device_id)}", json=data)

    async def delete_device(self, device_id: str) -> dict:
        return await self._request("DELETE", f"/device/{_id(device_id)}")

    async def change_device_state(self, devices: list[dict]) -> dict:
        """Approve or reject devices. Each item: {id: uuid, state: pending|accepted|rejected}."""
        return await self._request(
            "POST", "/device/state", json={"devices": devices}
        )

    async def assign_device(self, device_id: str, user_id: str | None = None) -> dict:
        payload: dict[str, Any] = {"device_id": device_id}
        if user_id:
            payload["user_id"] = user_id
        return await self._request("POST", "/device/assign", json=payload)

    async def get_auth_decisions(self) -> dict:
        return await self._request("GET", "/device/auth_decisions")

    async def update_auth_decisions(self, decisions: list[dict]) -> dict:
        return await self._request(
            "POST", "/device/auth_decisions", json={"auth_decisions": decisions}
        )

    # ------------------------------------------------------------------
    # Device Groups
    # ------------------------------------------------------------------

    async def get_device_group(self, group_id: str) -> dict:
        return await self._request("GET", f"/device_group/{_id(group_id)}")

    async def list_devices_in_group(self, group_id: str) -> dict:
        return await self._request("GET", f"/device_group/{_id(group_id)}/list")

    async def upsert_device_group(self, data: dict) -> dict:
        return await self._request("POST", "/device_group/upsert", json=data)

    async def add_devices_to_group(
        self, group_id: str, device_ids: list[str]
    ) -> dict:
        return await self._request(
            "POST",
            "/device_group/adddevices",
            json={"group_id": group_id, "device_id": device_ids},
        )

    async def remove_devices_from_group(
        self, group_id: str, device_ids: list[str]
    ) -> dict:
        return await self._request(
            "POST",
            "/device_group/removedevices",
            json={"group_id": group_id, "device_id": device_ids},
        )

    async def delete_device_group(self, group_id: str) -> dict:
        return await self._request("DELETE", f"/device_group/{_id(group_id)}")

    # ------------------------------------------------------------------
    # Policy Engine
    # ------------------------------------------------------------------

    async def get_policy(self) -> dict:
        """Return the full policy document: resources, resource_groups, policies."""
        return await self._request("GET", "/policy")

    async def upsert_policy(self, data: dict) -> dict:
        return await self._request("POST", "/policy/upsert_policy", json=data)

    async def upsert_resource(self, data: dict) -> dict:
        return await self._request("POST", "/policy/upsert_resource", json=data)

    async def upsert_resource_group(self, data: dict) -> dict:
        return await self._request("POST", "/policy/upsert_resource_group", json=data)

    async def force_policy_refresh(self) -> dict:
        return await self._request("POST", "/policy/force_refresh")

    # ------------------------------------------------------------------
    # DNS Configuration
    # ------------------------------------------------------------------

    async def get_dns_configs(self) -> dict:
        """DNS configs are part of the organization response."""
        org = await self._request("GET", "/organization")
        return org.get("dns", {})

    async def get_dns_config(self, dns_id: str) -> dict:
        return await self._request("POST", f"/organization/dns/{_id(dns_id)}")

    async def upsert_dns_config(self, data: dict) -> dict:
        return await self._request("POST", "/organization/dns/upsert", json=data)

    async def delete_dns_config(self, dns_id: str) -> dict:
        return await self._request("DELETE", f"/organization/dns/{_id(dns_id)}")

    # ------------------------------------------------------------------
    # Organization
    # ------------------------------------------------------------------

    async def get_organization(self) -> dict:
        return await self._request("GET", "/organization")

    async def update_organization(self, data: dict) -> dict:
        return await self._request("POST", "/organization", json=data)

    async def get_org_config(self) -> dict:
        return await self._request("GET", "/organization/config")

    # ------------------------------------------------------------------
    # Sites
    # ------------------------------------------------------------------

    async def list_sites(self) -> list:
        return await self._request("GET", "/site")

    async def get_site(self, site_id: str) -> dict:
        return await self._request("GET", f"/site/{_id(site_id)}")

    async def upsert_site(self, data: dict) -> dict:
        return await self._request("POST", "/site", json=data)

    async def delete_site(self, site_id: str) -> dict:
        return await self._request("DELETE", f"/site/{_id(site_id)}")

    # ------------------------------------------------------------------
    # Collections
    # ------------------------------------------------------------------

    async def list_collections(self) -> dict:
        return await self._request("GET", "/collection")

    async def get_collection(self, collection_id: str) -> dict:
        return await self._request("GET", f"/collection/{_id(collection_id)}")

    async def upsert_collection(self, data: dict) -> dict:
        return await self._request("POST", "/collection/upsert", json=data)

    async def add_collection_members(
        self, collection_id: str, members: list[dict]
    ) -> dict:
        return await self._request(
            "POST",
            "/collection/addmember",
            json={"collection_id": collection_id, "members": members},
        )

    async def remove_collection_members(
        self, collection_id: str, member_ids: list[str]
    ) -> dict:
        return await self._request(
            "POST",
            "/collection/removemember",
            json={"collection_id": collection_id, "members": member_ids},
        )

    async def delete_collection(self, collection_id: str) -> dict:
        return await self._request("DELETE", f"/collection/{_id(collection_id)}")

    # ------------------------------------------------------------------
    # DNS Block Lists
    # ------------------------------------------------------------------

    async def list_dns_block_lists(self) -> dict:
        return await self._request("GET", "/dns_block_list")

    async def upsert_dns_block_list(self, data: dict) -> dict:
        return await self._request("POST", "/dns_block_list", json=data)

    async def delete_dns_block_list(self, block_list_id: str) -> dict:
        return await self._request("DELETE", f"/dns_block_list/{_id(block_list_id)}")

    # ------------------------------------------------------------------
    # Threat Categories
    # ------------------------------------------------------------------

    async def list_threat_categories(self) -> list:
        return await self._request("GET", "/threat_categories")

    async def activate_threat_intel(self) -> list:
        return await self._request("POST", "/threat_categories/activate")

    async def deactivate_threat_intel(self) -> dict:
        return await self._request("POST", "/threat_categories/deactivate")

    async def toggle_threat_category(
        self, source_path: str, enabled: bool
    ) -> dict:
        return await self._request(
            "POST",
            "/threat_categories/toggle",
            json={"source_path": source_path, "enabled": enabled},
        )

    async def categorize_domain(self, domain: str) -> list:
        return await self._request(
            "GET", "/threat_categories/categorize", params={"domain": domain}
        )

    async def get_threat_feed_config(self) -> dict:
        return await self._request("GET", "/threat_categories/config")

    async def update_threat_feed_config(self, data: dict) -> dict:
        return await self._request("POST", "/threat_categories/config", json=data)

    # ------------------------------------------------------------------
    # API Keys
    # ------------------------------------------------------------------

    async def list_api_keys(self) -> dict:
        return await self._request("GET", "/api_keys")

    async def upsert_api_key(self, data: dict) -> dict:
        return await self._request("POST", "/api_keys", json=data)

    async def delete_api_key(self, api_key_id: str) -> dict:
        return await self._request("DELETE", f"/api_keys/{_id(api_key_id)}")

    async def get_current_api_key(self) -> dict:
        return await self._request("GET", "/api_keys/me")

    # ------------------------------------------------------------------
    # Controllers
    # ------------------------------------------------------------------

    async def list_controllers(self) -> dict:
        return await self._request("GET", "/organization/controller")

    async def get_controller(self, controller_id: str) -> dict:
        return await self._request(
            "GET", f"/organization/controller/{_id(controller_id)}"
        )

    # ------------------------------------------------------------------
    # Route Exclusions
    # ------------------------------------------------------------------

    async def list_route_exclusions(self) -> dict:
        return await self._request("GET", "/route_exclusion")

    async def upsert_route_exclusion(self, data: dict) -> dict:
        return await self._request("POST", "/route_exclusion", json=data)

    async def delete_route_exclusion(self, exclusion_id: str) -> dict:
        return await self._request("DELETE", f"/route_exclusion/{_id(exclusion_id)}")

    # ------------------------------------------------------------------
    # Loki Log Queries
    # ------------------------------------------------------------------

    async def _loki_query_range(
        self,
        query: str,
        start: str,
        end: str,
        limit: int = 1000,
    ) -> dict:
        """Run a LogQL range query against the Loki federation endpoint.

        Args:
            query: LogQL query string.
            start: RFC3339 or Unix epoch start time.
            end: RFC3339 or Unix epoch end time.
            limit: Max number of log lines to return.
        """
        if not _LOG_TIME.match(str(start)) or not _LOG_TIME.match(str(end)):
            raise Invalid("Log times must be RFC3339 timestamps or epoch nanoseconds.")
        limit = max(1, min(int(limit), MAX_LOG_LINES))
        client = await self._ensure_client()
        url = f"{API_PREFIX}/loki_federation/api/v1/query_range"
        params = {
            "query": query,
            "start": str(start),
            "end": str(end),
            "limit": str(limit),
        }
        resp = await client.get(url, params=params)

        if resp.status_code == 401:
            await self._re_authenticate()
            client = await self._ensure_client()
            resp = await client.get(url, params=params)

        if resp.status_code >= 400:
            try:
                detail = resp.text
            except Exception:
                detail = resp.reason_phrase or "Unknown error"
            raise ApiError(resp.status_code, detail, url)

        return resp.json()

    async def query_verdict_logs(
        self,
        start: str,
        end: str,
        *,
        device_id: str | None = None,
        user_id: str | None = None,
        verdict: str | None = None,
        destination: str | None = None,
        protocol: str | None = None,
        limit: int = 1000,
    ) -> dict:
        """Query policy verdict logs from Loki.

        Verdict logs are written by the controller's nfqueue handler when
        track_policy_verdict_logs is enabled. Each entry contains protocol,
        source/destination addresses and ports, device, user, verdict, and
        the policy match reason.
        """
        # Verdict logs are indexed under audit_type="packet_queue" in Loki.
        # Fields in the log line are prefixed with "attribute_" (via OTLP).
        selector = '{audit_type="packet_queue"}'
        filters = ""
        if device_id:
            filters += f' |= "attribute_device_id={_log_filter("device_id", device_id)}"'
        if user_id:
            filters += f' |= "attribute_user_id={_log_filter("user_id", user_id)}"'
        if verdict:
            filters += f' |= "attribute_verdict={_log_filter("verdict", verdict)}"'
        if destination:
            filters += f' |= "{_log_filter("destination", destination)}"'
        if protocol:
            filters += f' |= "attribute_protocol={_log_filter("protocol", protocol)}"'

        query = selector + filters
        return await self._loki_query_range(query, start, end, limit)

    async def query_dns_logs(
        self,
        start: str,
        end: str,
        *,
        domain: str | None = None,
        device_id: str | None = None,
        category: str | None = None,
        limit: int = 1000,
    ) -> dict:
        """Query DNS audit logs from Loki.

        DNS audit logs are pushed via OTLP from clients and contain
        domain, query type, threat category (if blocked), and device/user info.
        """
        filters = ""
        if domain:
            filters += f' |= "{_log_filter("domain", domain)}"'
        if device_id:
            filters += f' |= "{_log_filter("device_id", device_id)}"'
        if category:
            filters += f' |= "{_log_filter("category", category)}"'

        query = '{audit_type="dns_block"}' + filters
        return await self._loki_query_range(query, start, end, limit)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None
            self._authenticated = False
