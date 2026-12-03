# Contributing to bowtie-mcp

Thanks for your interest in contributing! This MCP server lets admins manage their Bowtie cluster through any MCP-capable LLM client.

## Development Setup

```bash
# Clone the repo
git clone https://github.com/bowtiesecurity/bowtie-mcp.git
cd bowtie-mcp

# Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install in development mode with test dependencies
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest
```

Tests use `pytest-httpx` and a stand-in controller (`tests/fake_controller.py`) — no running Bowtie controller or cloud account needed.

## Testing Against a Real Controller

```bash
export BOWTIE_HOST="https://your-controller"
export BOWTIE_USERNAME="admin@example.com"
export BOWTIE_PASSWORD="your-password"
python -m bowtie_mcp
```

To test an HTTP transport locally instead of stdio:

```bash
python -m bowtie_mcp --transport streamable-http --port 8080
```

Use `--transport sse` if you specifically need the legacy SSE transport.

## Project Structure

```
src/bowtie_mcp/
├── __init__.py       # Package metadata
├── __main__.py       # CLI: the server (stdio + HTTP transports), plus connect, show-login, list, status, destroy
├── app.py            # The one MCP server every tool registers on; shared helpers; staged changes
├── connection.py     # Which controller a call talks to and how it signs in (keychain, or BOWTIE_* variables)
├── server.py         # Controller tools and prompts: reads, logs, single-object writes
├── client.py         # Async HTTP client wrapping the Bowtie REST API, used by server.py
├── access_tools.py   # list_rules, check_access, propose_change, apply_change, recent_changes
├── policy.py         # Checks a set of rule changes, turns it into API steps, applies it
├── controller.py     # Sync session client used by policy.py and the deploy code; secret scrubbing
├── deploy_tools.py   # plan/apply/status/destroy a deployment; install_client, enroll_this_device
├── deploy.py         # The deployment state machine
├── aws.py, gcp.py    # What each cloud needs created and removed
├── cloudinit.py      # First-boot data for an unattended controller
├── bootstrap.py      # Settings applied the first time a new controller answers
├── cluster.py        # Adding a Controller to a running cluster, and taking it out
├── wizard.py         # The setup wizard, for the bowtie.direct naming option
├── local_client.py   # Download, verify and install the Bowtie client on this computer; approve it
├── state.py          # Deployment records, proposals, the change record, secrets
```

- **`client.py`** is a thin HTTP wrapper. No business logic — just auth and request/response handling.
- **`server.py`** owns its tool definitions, input construction, and error formatting.
- **`policy.py`** is where a rule change is validated. The controller does not check that a rule points at things that exist, so that happens here.

## How writes work

Nothing a tool does on first call changes the controller. A write tool returns a `change_id` and a preview; `apply_change` carries it out and appends to the local change record.

- Rule, destination, resource, user-group and device-approval changes go through `propose_change` in `access_tools.py`. Add new kinds in `policy.py`, and add the route to `_STEP_ROUTES` there.
- Any other write is one API call, staged with `_change()` in `server.py`. The client method must be listed in `STAGED_CALLS`.
- A staged record is bound to one Controller address and one signed-in user, is removed from the store before it runs, and lapses after 30 minutes.
- Its preview is built from the exact calls it will make. It carries a mark of the Controller's state and is sealed to the server process that made it.
- A tool that takes a list of objects names the fields it accepts (`_typed` in `server.py`). Free-form objects are not passed to the Controller.

## Rules for anything that arrives from outside

Tool arguments, Controller answers, download metadata, environment variables and files on disk are all input.

- Parse it with `validate.py` before it goes into a URL path, a query, a file name or a command: `object_id()` for ids, `origin()` and `hostname()` for addresses.
- Never build a script or a shell string from it. The administrator step in `local_client.py` is fixed text that takes its values as arguments.
- Show text written by other people through `validate.display()`.
- Return results through `scrub()`, and register any credential you handle with `redact.remember()`.
- Raw output (console text, installer messages, response bodies) goes to `state.diagnostic()`, never into a tool result.

## Adding a New Tool

1. Add the HTTP method to `client.py`
2. Add the tool handler to `server.py` with the `@app.tool()` decorator
3. For write tools, end with `return await _change(tool_name, action, details, "client_method", [args])`. Do not send anything to the controller before that.
4. If the tool takes a device id and assigns, deletes or otherwise changes the device, call `_refuse_controller()` first. Controllers appear in the device list and must never be assigned to a user.
5. Add tests in `tests/test_client.py` and `tests/test_server.py`

## Code Style

- Format with `ruff format`
- Lint with `ruff check`
- Type check with `mypy` (not enforced in CI yet, but appreciated)

## Submitting Changes

1. Fork the repo and create a feature branch
2. Make your changes with tests
3. Run `pytest` to verify
4. Open a pull request with a clear description of what changed and why
