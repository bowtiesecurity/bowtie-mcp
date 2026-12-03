# What has been tested

Unit tests say the code does what its author meant. This page says what has been run against real cloud accounts, real controllers and real computers, and what has not.

Controller and client release: 26.11.003. Dates: 2026-12-01 and 2026-12-02.

## 0.2.1: what changed and what has been run

0.2.1 is a hardening release after two security reviews of 0.2.0. It changes
how the client is installed, how this computer is recognised, how plans and
changes are bound to what was shown, how cloud resources are found and
removed, and how a new Controller is reached while it is set up.

Run against real things on 2026-12-02, with the code as released (lab AWS
account, Controller and client release 26.11.003):

| Path | Result |
|---|---|
| Deploy on AWS, own domain | Plan, apply with the plan id, ready in about 2.5 minutes. A wrong plan id is refused. Every resource carries the deployment's own id. The admin sign-in went only to the reserved address, with the certificate checked against the name. The tunnel port opened only once the Controller's rules were set. |
| Changes on a live Controller | A single change and a three-step rule change were prepared and applied. The state mark stayed steady while nothing changed. A second apply of the same change is refused, and so is an apply from another server process. |
| Linux client (Ubuntu 24.04, headless) | Installed in 33 seconds: signature checked with the system's gpgv, administrator step through sudo. The computer recognised itself as the Controller's waiting device by id and key, was approved after the checks at apply, and reached the Controller's private address through the tunnel. A second Controller was refused by the administrator step itself. A reinstall kept it connected. Nothing was left behind. |
| Windows client (Windows 11) | Installed in 15 seconds through the elevated step, signature checked. The state folder got an owner-only access list. Recognition, approval and the tunnel ran earlier the same day, before the last changes to approval. |
| Remove the deployment | The DNS record went first, the zone confirmed it, and the address was given up a minute later. Nothing remained in the account. |
| Administrator step on macOS, checks only | Run as root on a Mac without installing: accepts Bowtie's package, refuses one with a payload byte changed, refuses another signer, and refuses a Mac whose client belongs to another Controller. |
| Administrator step for RPM, checks only | With rpm 4.18 and rpm 6.1: accepts Bowtie's package; refuses a changed one, one with its signature removed, another key and a wrong hash. |
| Signature checks | Bowtie's published macOS, Windows, Debian and RPM installers are accepted. Forged Debian archives with an extra member are refused. |
| HTTP mode | A real MCP client connects with the token and lists the tools; without it, with a wrong one, or with a foreign Host or Origin, it is refused. |
| The release steps | The publish job's build and test steps were run locally from hash-pinned wheels; the built wheel passed every test. |

Not run against anything real in 0.2.1:

- Anything on Google Cloud. The same changes were made there as on AWS and are covered only by tests.
- A full client install on macOS. The checking half of the administrator step ran there as root; the install itself and the password prompt did not.
- Recognition and approval on Windows with the final code. The second Windows run met another test on the same laptop and was stopped.
- An RPM install, as opposed to its checks.
- A bowtie.direct deployment. Where a Controller does not offer its temporary certificate on its bare address, setup now stops; in 0.2.0 that case continued unencrypted.
- A record made by 0.2.0. The refusal to change its cloud resources is covered only by tests.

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

372 tests, passing on Python 3.11, 3.12 and 3.13 against the built wheel. They use `pytest-httpx`, a stand-in controller whose answers were corrected to match a live one, and local TLS servers. `tests/test_hardening.py` has a test for each property the security reviews found broken.
