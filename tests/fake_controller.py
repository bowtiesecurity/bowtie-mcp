"""A stand-in controller for tests.

It mirrors the request and response shapes read from bowtie_server's source
(main, release 26.11.003). It proves this package's own logic; it is not
proof of how a real controller behaves.
"""

from __future__ import annotations

import json
import uuid

import httpx

API = "/-net/api/v0"
ADMIN_ID = "11111111-1111-1111-1111-111111111111"
ALICE_ID = "22222222-2222-2222-2222-222222222222"
SITE_ID = "33333333-3333-3333-3333-333333333333"
LAPTOP_ID = "44444444-4444-4444-4444-444444444444"
CONTROLLER_DEVICE_ID = "55555555-5555-5555-5555-555555555555"
LAPTOP_KEY = "bGFwdG9wLWtleS1mb3ItdGVzdHMtMDAwMDAwMDAwMDA="


class FakeController:
    def __init__(self, host: str = "bowtie.example.com", email: str = "admin@example.com", password: str = "correct-horse-battery-staple-91"):
        self.host, self.email, self.password = host, email, password
        self.calls: list[tuple[str, str, object]] = []
        self.logins = 0
        self.expire_next = False
        self.fail_on: str | None = None
        self.telemetry = {
            "enabled": True, "organization": True, "controller": True, "device_count": True,
            "user_count": True, "devicegroup_count": True, "policy_count": True,
            "site_count": True, "network": True, "document": True,
        }
        self.users = {
            ADMIN_ID: {"id": ADMIN_ID, "email": email, "name": "Admin", "role": "Owner", "status": "Active"},
            ALICE_ID: {"id": ALICE_ID, "email": "alice@example.com", "name": "Alice", "role": "User", "status": "Active"},
        }
        self.groups: dict = {}
        self.memberships: dict = {}
        self.devices = {
            LAPTOP_ID: {"id": LAPTOP_ID, "name": "alice-laptop", "state": "pending", "device_os": "MacOS",
                        "assigned_to_user": None, "controller_id": None, "public_key": LAPTOP_KEY},
            CONTROLLER_DEVICE_ID: {"id": CONTROLLER_DEVICE_ID, "name": "bt0", "state": "accepted",
                                   "device_os": "BowtieController", "assigned_to_user": None,
                                   "controller_id": "66666666-6666-6666-6666-666666666666"},
        }
        self.policies: dict = {}
        self.resources: dict = {}
        self.resource_groups: dict = {}
        self.ranges: list = []
        self.org = {"name": "Demonstration", "domain": ""}
        self.pools: dict = {}
        self.dns: dict = {}
        self.refreshes = 0
        # As a Controller set up without the wizard has it (26.11.003).
        self.config = {"allow_controller_approval_with_psk_only": True, "logout_users_after": 0, "smtp_configuration": {"host": "smtp.example.com"}}
        self.transport = httpx.MockTransport(self._handle)

    # -- plumbing ------------------------------------------------------------------

    def _json(self, data, status=200):
        return httpx.Response(status, json=data)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix(API)
        method = request.method
        body = json.loads(request.content) if request.content else None
        if path == "/ok":
            return httpx.Response(200, text="ok")
        if path == "/user/login":
            self.logins += 1
            if body.get("email") != self.email or body.get("password") != self.password:
                return httpx.Response(401, text="bad credentials")
            return httpx.Response(303, headers={"set-cookie": "user=token; Path=/; HttpOnly; Secure", "location": "/"})
        if "user=token" not in request.headers.get("cookie", ""):
            return httpx.Response(401, text="not signed in")
        if self.expire_next:
            self.expire_next = False
            return httpx.Response(401, text="expired")
        self.calls.append((method, path, body))
        if self.fail_on and path == self.fail_on:
            return httpx.Response(500, text="boom")
        return self._route(method, path, body)

    def _route(self, method, path, body) -> httpx.Response:
        if (method, path) == ("GET", "/user/me"):
            return self._json({"user": self.users[ADMIN_ID], "devices": {}})  # as a live 26.11.003 answers
        if (method, path) == ("GET", "/users"):
            return self._json(self.users)
        if (method, path) == ("GET", "/group"):
            return self._json(self.groups)
        if (method, path) == ("GET", "/device"):
            return self._json({"devices": self.devices})
        if (method, path) == ("GET", "/device_group"):
            return self._json({})
        if (method, path) == ("GET", "/policy"):
            return self._json({"policies": self.policies, "resources": self.resources,
                               "resource_groups": self.resource_groups})
        if (method, path) == ("POST", "/policy/upsert_resource"):
            self.resources[body["id"]] = body
            return self._json(body)
        if (method, path) == ("POST", "/policy/upsert_resource_group"):
            self.resource_groups[body["id"]] = body
            return self._json(body)
        if (method, path) == ("POST", "/policy/upsert_policy"):
            self.policies[body["id"]] = body
            return self._json(body)
        if (method, path) == ("POST", "/policy/force_refresh"):
            self.refreshes += 1
            return httpx.Response(200)
        if (method, path) == ("POST", "/policy/explain"):
            # Shape as a live 26.11.003 controller answers for a user source.
            if self.devices[LAPTOP_ID]["assigned_to_user"] is None:
                return httpx.Response(400, text="No devices found assigned to this user")
            matched = next((p for p in self.policies.values() if p["action"] == "Accept"), None)
            reason = ({"type": "PolicyMatched", "value": matched["id"]} if matched
                      else {"type": "DropAllAfterPolicyEvaluation"})
            return self._json({
                "party_one": None, "party_two": {"input": body["destination"]["value"]}, "responses": [],
                "grouped_responses": [{
                    "user_id": body["source"]["value"], "device_id": LAPTOP_ID, "device_name": "alice-laptop",
                    "responses": [{"source": "fda5::1", "destination": body["destination"]["value"],
                                   "verdict": {"compute_verdict": "Accept" if matched else "Drop",
                                               "return_verdict": "Repeat", "reason": reason}}],
                }],
            })
        if method == "DELETE" and path.startswith("/policy/resource_group/"):
            self.resource_groups.pop(path.rsplit("/", 1)[1], None)
            return httpx.Response(200)
        if method == "DELETE" and path.startswith("/policy/resource/"):
            gone = path.rsplit("/", 1)[1]
            self.resources.pop(gone, None)
            for group in self.resource_groups.values():
                group["resources"] = [r for r in group["resources"] if r != gone]
            return httpx.Response(200)
        if method == "DELETE" and path.startswith("/policy/"):
            self.policies.pop(path.rsplit("/", 1)[1], None)
            return httpx.Response(200)
        if (method, path) == ("POST", "/group/upsert"):
            self.groups[body["id"]] = {"id": body["id"], "name": body["name"]}
            return self._json(body)
        if method == "GET" and path.startswith("/group/") and path.endswith("/list"):
            group_id = path.split("/")[2]
            return self._json({"id": group_id, "users": self.memberships.get(group_id, [])})
        if (method, path) == ("GET", "/collection"):
            return self._json(getattr(self, "collections", {}))
        if (method, path) in (("POST", "/group/addusers"), ("POST", "/group/removeusers")):
            now = set(self.memberships.get(body["group_id"], []))
            ids = {u["id"] for u in body["users"]}
            self.memberships[body["group_id"]] = sorted(now | ids if path.endswith("addusers") else now - ids)
            return self._json({"users": {}})
        if method == "POST" and path.endswith("/set_membership"):
            self.memberships[path.split("/")[2]] = [u["id"] for u in body["users"]]
            return self._json({"users": {}})
        if method == "DELETE" and path.startswith("/group/"):
            self.groups.pop(path.rsplit("/", 1)[1], None)
            return httpx.Response(200)
        if (method, path) == ("POST", "/device/state"):
            for item in body["devices"]:
                self.devices[item["id"]]["state"] = item["state"]
            return self._json(body)
        if (method, path) == ("POST", "/device/assign"):
            self.devices[body["device_id"]]["assigned_to_user"] = body["user_id"]
            return httpx.Response(200)
        if (method, path) == ("GET", "/organization"):
            return self._json({"id": str(uuid.uuid4()), **self.org, "dns": self.dns,
                               "sites": [{"id": SITE_ID, "name": "Default", "routeable_ranges_v4": self.ranges,
                                          "controllers": [{"public_address": self.host}]}]})
        if (method, path) == ("POST", "/organization"):
            self.org.update(body)
            return httpx.Response(200)
        if (method, path) == ("GET", "/organization/ipv4"):
            return self._json(self.pools)
        if (method, path) == ("POST", "/organization/ipv4"):
            self.pools[body["id"]] = body
            return self._json(body)
        if (method, path) == ("POST", "/organization/dns/upsert"):
            self.dns[body["id"]] = body
            return self._json(body)
        if (method, path) == ("POST", f"/site/{SITE_ID}/range"):
            self.ranges.append(body)
            return httpx.Response(200)
        if (method, path) == ("GET", "/organization/config"):
            return self._json(self.config)
        if (method, path) == ("POST", "/organization/config"):
            self.config = body  # a whole replacement, as on a real Controller
            return httpx.Response(200)
        if (method, path) == ("GET", "/organization/config/telemetry"):
            return self._json(self.telemetry)
        if (method, path) == ("POST", "/organization/config/telemetry"):
            self.telemetry = body
            return httpx.Response(200)
        return httpx.Response(404, text=f"fake has no route {method} {path}")
