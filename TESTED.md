# What has been tested

Unit tests say the code does what its author meant. This page says what has been run against real cloud accounts, real controllers and real computers, and what has not.

Controller and client release: 26.11.003. Dates: 2026-12-01 and 2026-12-02.

## 0.2.1: what changed and what has been run

0.2.1 is a hardening release. It changes how the client is installed, how this
computer is recognised on the Controller, how plans and changes are bound to
what was shown, how cloud resources are found and removed, and it removes the
unencrypted fallback in first-time setup.

Checked against real things:

| Path | Result |
|---|---|
| Signature check, macOS | Bowtie's published `Bowtie.pkg` 26.11.003 is accepted as signed with Bowtie's Apple Developer ID. |
| Signature check, Debian and Ubuntu | Bowtie's published `bowtie-service` and `bowtie-core` packages 26.11.003 are accepted as signed by Bowtie's release key. |
| Signature check, RPM | Bowtie's published `bowtie-service` RPM 26.11.003 is accepted with rpm 4.18 and rpm 6.1. A copy with one byte changed and a copy with its signature removed are refused by both. |
| Signature check, Windows | On a Windows 11 laptop, the query the code runs and the administrator step's own checks accept Bowtie's published `bowtie.msi` 26.11.003, and refuse a file signed by Microsoft and a different expected issuer. The laptop has no Python, so the PowerShell was run by hand, not through the package. |
| The administrator step, as a program | It parses, and refuses a host name, file name, checksum or package type outside the expected form before touching anything. |
| The release steps | The publish job's build and test steps were run locally from hash-pinned dependencies; the built wheel passed every test. |

Not yet run against anything real in 0.2.1:

- The new administrator step installing a client on macOS, Windows or Linux.
- Recognising this computer by its tunnel key. It depends on the client's own `bowtie-cli wg` reporting the key, which has not been observed on a live client.
- A deployment and removal with the new per-deployment ids and create-only DNS record.
- The token-protected HTTP modes with a real MCP client.
- A bowtie.direct deployment. Where a Controller does not offer its temporary certificate on its bare address, setup now stops; in 0.2.0 that case continued unencrypted.

Until those have run, treat 0.2.0's results below as describing the old code paths.

## Run for real with 0.2.0


Driven by an AI agent from plain sentences, with the person only answering its questions.

| Path | Result |
|---|---|
| Deploy on AWS, own domain in a Route 53 zone in the account | One sentence to a correct plan in about 20 seconds; "yes" to a live, configured controller in 2 minutes 17 seconds. Sign-in stored in the macOS keychain with no prompt. |
| Read tools | Organization, sites, controllers, DNS configs, users, user groups, group members, API keys, route exclusions, threat feed config and categories, verdict logging status, all against the live controller. |
| Single-object writes through `apply_change` | A DNS config and a user were staged, shown, applied after a yes, and recorded. |
| `propose_change` and `apply_change` | A resource, a destination, a user group with one member and a rule. The proposal was refused while the member did not exist yet, and accepted once the user had been created. |
| `check_access`, `recent_changes`, `list_rules` | Answered from the live controller. |
| `destroy_deployment` | Nothing left in the cloud account, on disk or in the keychain. |
| The built wheel | Installed into a clean environment and served all 70 tools over stdio. |

## Run for real with the same code before it moved into this package (before 0.2.0)

The deploy, client and rule-change modules were tested under another package name and then moved here. The moves were renames; the unit tests came with them.

| Path | Result |
|---|---|
| AWS with a bowtie.direct name | Live about 4 minutes after launch. |
| Google Cloud, own domain, DNS record added by hand elsewhere | Controller live about 3 minutes after the plan was agreed. |
| Google Cloud with a bowtie.direct name | Worked end to end. |
| macOS client (Apple silicon) | Download, checksum, config and silent install in 20 seconds; approved with no web console; reached the controller's private network through the tunnel. |
| Windows client (x64, Windows 11) | Same, in 16 seconds, including from a folder with a space in its path. |
| Linux client (Ubuntu 24.04 server, the package with no desktop tray) | Installed, approved, reached the private network. This is what found the need to refresh package lists first. |
| A rule change, seen in real traffic | After narrowing a rule to one address on TCP 443, both a Windows and a Linux client could still open 443 and could no longer ping or open port 80. |
| `bowtie-mcp connect` on a second computer (Linux and Windows) | Password typed at the hidden prompt, stored with owner-only access, never shown. |
| A computer already set up for another controller | Refused on macOS and Windows; nothing changed. |

## Not yet run against anything real

- The log tools with data. The test controller answered `Sync PSK not configured` (HTTP 503) to log queries and had verdict logging off.
- Most single-object write tools: device groups, collections, DNS block lists, threat intelligence, route exclusions, pre-approval by serial number, device assignment and deletion, user deletion. They are tested against mocks.
- Signing in with an API key.
- The HTTP transports.
- `add_members` / `remove_members` and collection locations in `propose_change` (tested against the stand-in controller).
- The client install since the code moved into this package (unit tests only).
- An agent and this server on the same computer for the client install. In the agent runs the agent sat on one computer and the server ran on the computer being connected.
- The macOS admin-password prompt (the test Mac had passwordless sudo), RPM-family Linux, and a hostname in a Cloud DNS zone.
- An agent-driven deployment on Google Cloud or with a bowtie.direct name; those paths were driven by a script calling the tools.
- A deployment with telemetry left on, which is the default. Every live run above had it switched off.

## Automated

227 tests, passing on Python 3.11, 3.12 and 3.13. They use `pytest-httpx` and a stand-in controller whose answers were corrected to match a live one. `tests/test_hardening.py` has one test for each property the 0.2.0 security review found broken.
