"""Integration tests for MCP server tool handlers."""

from __future__ import annotations

from typing import Any

import pytest

from bowtie_mcp.client import ApiError


def decode_result(result: Any) -> Any:
    if isinstance(result, str):
        import json

        return json.loads(result)
    return result


async def test_tool_metadata_exposes_structured_result_schema():
    from mcp import Client

    from bowtie_mcp.server import app

    async with Client(app) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
    result_schema = tools["list_users"].output_schema["properties"]["result"]

    assert any(option["type"] == "object" for option in result_schema["anyOf"])


class TestReadTools:
    @pytest.mark.asyncio
    async def test_list_users(self, mock_client):
        from bowtie_mcp.server import list_users

        mock_client.list_users.return_value = {"u1": {"id": "u1", "name": "Alice"}}
        result = decode_result(await list_users())
        assert "u1" in result

    @pytest.mark.asyncio
    async def test_get_policy(self, mock_client):
        from bowtie_mcp.server import get_policy

        mock_client.get_policy.return_value = {
            "resources": {},
            "resource_groups": {},
            "policies": {},
        }
        result = decode_result(await get_policy())
        assert "policies" in result

    @pytest.mark.asyncio
    async def test_health_check(self, mock_client):
        from bowtie_mcp.server import health_check

        mock_client.health_check.return_value = {"status": "ok"}
        result = decode_result(await health_check())
        assert result["status"] == "ok"

    @pytest.mark.asyncio
    async def test_error_returns_structured_json(self, mock_client):
        from bowtie_mcp.server import list_users

        mock_client.list_users.side_effect = ApiError(
            500, "server error", "/users"
        )
        result = decode_result(await list_users())
        assert result["tool"] == "list_users"
        assert result["status_code"] == 500

    @pytest.mark.asyncio
    async def test_secret_looking_fields_never_reach_the_model(self, mock_client):
        from bowtie_mcp.server import get_org_config, list_api_keys

        mock_client.list_api_keys.return_value = {"k1": {"id": "k1", "name": "ci", "secret_hash": "abc"}}
        mock_client.get_org_config.return_value = {"smtp_configuration": {"host": "mail", "password": "hunter2"}}
        assert decode_result(await list_api_keys())["k1"] == {"id": "k1", "name": "ci", "secret_hash": "<hidden>"}
        assert "hunter2" not in str(decode_result(await get_org_config()))


class TestStagedWrites:
    @pytest.mark.asyncio
    async def test_write_is_staged_and_nothing_is_sent(self, mock_client):
        from bowtie_mcp.server import upsert_user

        result = decode_result(await upsert_user(name="Alice", email="alice@example.com"))
        assert result["nothing_changed_yet"] is True
        assert result["would_do"][0]["change"] == "create user"
        assert result["controller"] == "bt0.test.example.com"
        mock_client.upsert_user.assert_not_called()

    @pytest.mark.asyncio
    async def test_apply_change_carries_out_a_staged_write_and_records_it(self, mock_client):
        from bowtie_mcp import state
        from bowtie_mcp.access_tools import apply_change
        from bowtie_mcp.server import upsert_user

        mock_client.upsert_user.return_value = {"id": "u1", "name": "Alice"}
        staged = decode_result(await upsert_user(name="Alice", email="alice@example.com"))
        applied = await apply_change(change_id=staged["change_id"])
        assert applied["applied"] == ["create user"] and applied["result"]["name"] == "Alice"
        sent = mock_client.upsert_user.call_args[0][0]
        assert sent["name"] == "Alice" and sent["email"] == "alice@example.com"
        (entry,) = state.read_changes(mock_client.connection.label)
        assert entry["applied"] == ["create user"] and entry["by"] == "API key test-key-id"
        # a change is carried out once
        again = await apply_change(change_id=staged["change_id"])
        assert "no pending proposal" in again["error"]
        mock_client.upsert_user.assert_called_once()

    @pytest.mark.asyncio
    async def test_a_failed_write_is_reported_and_recorded(self, mock_client):
        from bowtie_mcp import state
        from bowtie_mcp.access_tools import apply_change
        from bowtie_mcp.server import delete_user

        mock_client.delete_user.side_effect = ApiError(409, "user must be disabled first", "/user/u1")
        staged = decode_result(await delete_user(user_id="u1"))
        applied = await apply_change(change_id=staged["change_id"])
        assert applied["applied"] == [] and "disabled first" in applied["error"]
        assert state.read_changes(mock_client.connection.label)[0]["failure"]["failed_step"] == "delete user"

    @pytest.mark.asyncio
    async def test_old_staged_writes_lapse(self, mock_client, monkeypatch):
        from bowtie_mcp import policy
        from bowtie_mcp.access_tools import apply_change
        from bowtie_mcp.server import delete_user

        staged = decode_result(await delete_user(user_id="u1"))
        real = policy.time.time()
        monkeypatch.setattr(policy.time, "time", lambda: real + policy.PROPOSAL_SECONDS + 1)
        assert "30 minutes" in (await apply_change(change_id=staged["change_id"]))["error"]
        mock_client.delete_user.assert_not_called()

    @pytest.mark.asyncio
    async def test_nothing_turns_the_first_call_into_the_second(self, mock_client, monkeypatch):
        import bowtie_mcp.server as server_mod
        from bowtie_mcp.server import upsert_user

        # The switch 0.2.0 had for this is gone, and setting it does nothing.
        monkeypatch.setenv("BOWTIE_MCP_SKIP_CONFIRMATION", "true")
        assert not hasattr(server_mod, "SKIP_CONFIRMATION")
        result = decode_result(await upsert_user(name="Alice"))
        assert result["nothing_changed_yet"] is True and result["change_id"]
        mock_client.upsert_user.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_controller_is_never_assigned_to_a_user(self, mock_client):
        from bowtie_mcp.server import assign_device, delete_device

        mock_client.get_device.return_value = {"id": "c1", "device_os": "bowtie_controller", "controller_id": "c1"}
        for result in (await assign_device(device_id="c1", user_id="u1"), await delete_device(device_id="c1")):
            assert "controller" in decode_result(result)["error"]
        mock_client.assign_device.assert_not_called()

    @pytest.mark.asyncio
    async def test_an_ordinary_device_can_be_assigned(self, mock_client):
        from bowtie_mcp.server import assign_device

        mock_client.get_device.return_value = {"id": "d1", "device_os": "macos", "controller_id": None}
        result = decode_result(await assign_device(device_id="d1", user_id="u1"))
        assert result["would_do"][0]["details"] == {"device_id": "d1", "user_id": "u1"}

    @pytest.mark.asyncio
    async def test_making_someone_an_administrator_is_flagged(self, mock_client):
        from bowtie_mcp.server import upsert_user

        result = decode_result(await upsert_user(name="Bob", email="bob@example.com", role="FullAdministrator"))
        assert "full control" in result["warnings"][0]


class TestDnsTools:
    @pytest.mark.asyncio
    async def test_upsert_dns_config_is_staged(self, mock_client):
        from bowtie_mcp.server import upsert_dns_config

        result = decode_result(
            await upsert_dns_config(
                name="internal.example.com",
                server_addrs=["10.0.0.53"],
            )
        )
        details = result["would_do"][0]["details"]
        assert details["name"] == "internal.example.com"
        assert details["strategy_resolver"] == "overlay"
        mock_client.upsert_dns_config.assert_not_called()

    @pytest.mark.asyncio
    async def test_upsert_dns_config_executes(self, mock_client):
        from bowtie_mcp.access_tools import apply_change
        from bowtie_mcp.server import upsert_dns_config

        mock_client.upsert_dns_config.return_value = {"id": "dns1"}
        staged = decode_result(
            await upsert_dns_config(
                name="internal.example.com",
                server_addrs=["10.0.0.53", "10.0.0.54"],
                strategy_resolver="exclusive",
                is_log=True,
            )
        )
        await apply_change(change_id=staged["change_id"])
        call_data = mock_client.upsert_dns_config.call_args[0][0]
        assert call_data["strategy_resolver"] == "exclusive"
        assert call_data["is_log"] is True
        assert len(call_data["servers"]) == 2


class TestLogQueryTools:
    LOKI_RESPONSE = {
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": [
                {
                    "stream": {"audit_type": "packet_queue", "service_name": "bowtie_server"},
                    "values": [
                        [
                            "1712700000000000000",
                            'severity=INFO attribute_audit_event=true attribute_protocol=tcp attribute_source_address=10.0.1.5 attribute_source_port=54321 attribute_destination_address=10.0.5.10 attribute_destination_port=443 attribute_destination_nat64="null" attribute_device_id=d1 attribute_device_name=laptop1 attribute_user_id=u1 attribute_verdict=Drop attribute_reason=DropAllAfterPolicyEvaluation resource_telemetry.sdk.language=rust instrumentation_scope_name=audit',
                        ],
                        [
                            "1712700001000000000",
                            'severity=INFO attribute_audit_event=true attribute_protocol=tcp attribute_source_address=10.0.1.5 attribute_source_port=54322 attribute_destination_address=10.0.5.10 attribute_destination_port=443 attribute_destination_nat64="null" attribute_device_id=d1 attribute_device_name=laptop1 attribute_user_id=u1 attribute_verdict=Drop attribute_reason=DropAllAfterPolicyEvaluation resource_telemetry.sdk.language=rust instrumentation_scope_name=audit',
                        ],
                        [
                            "1712700002000000000",
                            'severity=INFO attribute_audit_event=true attribute_protocol=tcp attribute_source_address=10.0.2.3 attribute_source_port=12345 attribute_destination_address=10.0.0.53 attribute_destination_port=53 attribute_destination_nat64="null" attribute_device_id=d2 attribute_device_name=desktop2 attribute_user_id=u2 attribute_verdict=Accept attribute_reason=PolicyMatched(abc-123) resource_telemetry.sdk.language=rust instrumentation_scope_name=audit',
                        ],
                    ],
                }
            ],
        },
    }

    @pytest.mark.asyncio
    async def test_query_verdict_logs(self, mock_client):
        from bowtie_mcp.server import query_verdict_logs

        mock_client.query_verdict_logs.return_value = self.LOKI_RESPONSE
        result = decode_result(
            await query_verdict_logs(start="7d", end="now")
        )
        assert result["count"] == 3
        assert len(result["entries"]) == 3
        mock_client.query_verdict_logs.assert_called_once()

    @pytest.mark.asyncio
    async def test_query_verdict_logs_with_filters(self, mock_client):
        from bowtie_mcp.server import query_verdict_logs

        mock_client.query_verdict_logs.return_value = self.LOKI_RESPONSE
        await query_verdict_logs(
            start="24h", end="now", device_id="d1", verdict="Drop"
        )
        kwargs = mock_client.query_verdict_logs.call_args[1]
        assert kwargs["device_id"] == "d1"
        assert kwargs["verdict"] == "Drop"

    @pytest.mark.asyncio
    async def test_get_verdict_summary(self, mock_client):
        from bowtie_mcp.server import get_verdict_summary

        mock_client.query_verdict_logs.return_value = self.LOKI_RESPONSE
        result = decode_result(
            await get_verdict_summary(start="7d", end="now")
        )
        assert result["total_entries"] == 3
        assert result["by_verdict"]["Drop"] == 2
        assert result["by_verdict"]["Accept"] == 1
        assert "10.0.5.10:443/tcp" in result["top_dropped_flows"]
        assert result["top_dropped_flows"]["10.0.5.10:443/tcp"] == 2

    @pytest.mark.asyncio
    async def test_get_verdict_summary_empty(self, mock_client):
        from bowtie_mcp.server import get_verdict_summary

        mock_client.query_verdict_logs.return_value = {
            "data": {"result": []}
        }
        result = decode_result(
            await get_verdict_summary(start="7d", end="now")
        )
        assert result["total_entries"] == 0

    @pytest.mark.asyncio
    async def test_query_dns_logs(self, mock_client):
        from bowtie_mcp.server import query_dns_logs

        mock_client.query_dns_logs.return_value = {
            "data": {
                "result": [
                    {
                        "stream": {"audit_type": "dns_block"},
                        "values": [
                            ["1712700000000000000", 'domain=malware.example.com category=malware/callhome'],
                        ],
                    }
                ]
            }
        }
        result = decode_result(
            await query_dns_logs(start="7d", end="now", domain="malware")
        )
        assert result["count"] == 1

    @pytest.mark.asyncio
    async def test_get_verdict_logging_status(self, mock_client):
        from bowtie_mcp.server import get_verdict_logging_status

        mock_client.list_controllers.return_value = {
            "controllers": [
                {
                    "id": "c1",
                    "public_address": "1.2.3.4",
                    "track_policy_verdict_logs": True,
                    "track_policy_verdict_metrics": False,
                    "status": "active",
                },
                {
                    "id": "c2",
                    "https_endpoint": "https://c2.example",
                    "track_policy_verdict_logs": False,
                    "track_policy_verdict_metrics": False,
                    "status": "active",
                },
            ]
        }
        result = decode_result(await get_verdict_logging_status())
        assert result["total_controllers"] == 2
        assert result["logging_enabled_count"] == 1
        assert result["controllers"][0]["id"] == "c1"
        assert result["controllers"][1]["public_address"] == "https://c2.example"
