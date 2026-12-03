"""Shared test fixtures for Bowtie MCP tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent))

# Set required env vars before importing anything from the package
os.environ.setdefault("BOWTIE_HOST", "https://bt0.test.example.com")
os.environ.setdefault("BOWTIE_API_KEY_ID", "test-key-id")
os.environ.setdefault("BOWTIE_API_KEY_SECRET", "bts1_test-secret")

from fake_controller import FakeController  # noqa: E402

from bowtie_mcp import state  # noqa: E402
from bowtie_mcp.controller import Controller  # noqa: E402

from bowtie_mcp import connection as _connection  # noqa: E402

# The controller the environment variables above point at.
ENV_CONNECTION = _connection._from_env()


@pytest.fixture(autouse=True)
def private_home(tmp_path, monkeypatch):
    """Never touch the real home folder or keychain from a test."""
    monkeypatch.setenv("BOWTIE_MCP_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BOWTIE_MCP_SECRETS", "file")
    # A test never asks the Bowtie client that may be running on this computer.
    from bowtie_mcp import local_client

    monkeypatch.setattr(local_client, "local_pending_device", lambda hostname: None)


@pytest.fixture(autouse=True)
def _reset_client():
    """Reset the cached API clients between tests."""
    import bowtie_mcp.server as server_mod
    from bowtie_mcp import redact

    server_mod._clients.clear()
    # Credentials one test handled are not credentials in the next.
    redact._raw.clear()
    redact._forms.clear()
    yield
    server_mod._clients.clear()


@pytest.fixture()
def mock_client():
    """Return a mock BowtieClient whose methods are all AsyncMocks."""
    from bowtie_mcp.client import BowtieClient

    mock = AsyncMock(spec=BowtieClient)
    mock.connection = ENV_CONNECTION
    # There is no Controller behind the mock to read a state mark from, and a test never goes looking for one.
    with patch("bowtie_mcp.server._get_client", return_value=mock), \
            patch("bowtie_mcp.app.state_fingerprint", return_value="0" * 32):
        yield mock


@pytest.fixture
def fake():
    return FakeController()


@pytest.fixture
def ctl(fake):
    controller = Controller(fake.host, fake.email, fake.password, transport=fake.transport)
    yield controller
    controller.close()


@pytest.fixture
def live(fake):
    """A deployment record pointing at the fake controller."""
    state.save("acme", {"name": "acme", "cloud": "existing", "phase": "ready",
                        "hostname": fake.host, "admin_email": fake.email})
    state.set_secret("acme", "admin_password", fake.password)
    return "acme"
