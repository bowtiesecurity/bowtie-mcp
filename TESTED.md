# What has been tested

Unit tests say the code does what its author meant. This page says what has been run against real cloud accounts, real controllers and real computers, and what has not.

Controller and client release: 26.11.003. Dates: 2026-12-01 to 2026-12-03.

## 0.3.0: adding a Controller to a running deployment

Run against real things on 2026-12-03 in a lab AWS account, Controller release 26.11.003, with the
design that ships: on AWS every Controller these tools start is set up through its own setup wizard,
and a sync key never goes in start-up data. A cluster with a sync key, made with the previous build of 0.3.0, stood in for a
customer's cluster and required approval for joining Controllers. It was attached the way a customer
attaches theirs: `bowtie-mcp connect`, then `bowtie-mcp sync-key`.

| Path | Result |
|---|---|
| The sync key | `sync-key` refused a wrong key, with the Controller itself saying so, and stored the right one after the Controller confirmed it. |
| Start-up data | Read back from AWS for each added Controller: `#cloud-config {}`. Nothing of the cluster's. |
| A second Controller in the same site (us-west-2) | Read its setup key from the console, recorded the ids and tunnel key it reported, gave it its name, then gave it the sync key on that name once it had a trusted certificate. The cluster's record carried exactly those ids and that key; the tool approved it and the new Controller finished joining. Ready about 2.3 minutes after launch. |
| A third Controller in a new site (us-east-1) | The site was made under its planned name before launch, and the Controller joined into it. Ready about 3.8 minutes after launch. No temporary site was left. |
| A Controller stopped while waiting for approval (us-west-2) | While it waited, its record in the cluster showed no site, its device was pending with the reported key, and a temporary site "Joining: <hostname>" existed. Removing it took out its machine and its two records in the cluster, and named the temporary site for a person to remove, without removing it. |
| Removing the added Controllers | Each removal took out its machine, address, firewall group and DNS record, then its device and Controller records in the cluster, and for the new site, the site. The original Controller and its records were untouched. Removing the attached cluster's record was refused while Controllers added to it remained. |
| A first deployment, own domain on AWS, through the setup wizard | Ready about 4 minutes after apply. Start-up data read back from AWS: `#cloud-config {}`, no password hash. The Controller confirmed it holds the sync key these tools made and kept, and refused a made-up key. The organization got the domain; the wizard's allow-everything rule was switched off; joining Controllers need approval. |
| A Controller added to that deployment | Planned against the deployment itself, no `sync-key` step. Joined its site and was ready about 3 minutes after apply. Both were then removed, the added one first; nothing remained. |
| The same two again after the review of PR 9 (run twice, the second time with the full set of checks) | The fresh deployment's setup was checked before it was finished (name, first admin, no other Controller asked to join, the device range given, the site, the certificate mode, no uploaded files), the wizard made that range, and once running the Controller confirmed it holds the sync key it was given. The added Controller joined through the Controller these tools reach the cluster through, after its plan was checked against the cluster again, that peer was checked for redirects, and its setup was checked before approval and before finishing. Both removed; nothing remained. |
| An unattended first deployment, without a sync key (the path Google Cloud takes; run on AWS) | Ready in about 1.5 minutes. It refused a made-up sync key, and adding a Controller to it was refused with the reason. |

An earlier run the same day, with a design that put the sync key in start-up data, also covered: a
client tunnelled to three Controllers that kept reaching the site's network with the original
Controller's instance stopped; and planning refusing a subnet whose internet route is broken.

Found by running it, and fixed: a Controller that is still starting reports no site yet; the cluster
called a new site "New Site" until its name was given to it; a subnet without a working internet route
was accepted; a waiting Controller's record does not name the temporary site its setup makes, so
removal points that site out by name instead of looking for it by id. The joined Controller removes that site itself, within a minute or two of joining.

Not run against anything real in 0.3.0:

- Anything on Google Cloud with this version. Adding a Controller there is refused: in earlier tests its image's setup wizard did not offer its temporary certificate. Its first deployments take the unattended path, as in 0.2.1.
- A bowtie.direct deployment with the sync key now handed to it. Covered by tests.
- Adding a Controller to a cluster on Google Cloud (the new Controller on AWS).
- A cluster that lets Controllers in on the key alone, with this design. Covered by tests: the new Controller is still checked before it is told to join.
- An admin rejecting the new Controller, or its device key changing during approval. Covered by tests.
- A cluster with a large organization. How long joining takes, and the load it puts on the Controller it joins through, are unmeasured.
- A cluster whose Controllers use certificates from a private authority, or private DNS names. A new Controller has to trust the one it joins through.
- The route to a new site's network, end to end, and keeping a site's route while another Controller is in it. The lab's two regions use the same default network range. Covered by tests.

## 0.2.1: what changed and what has been run

0.2.1 is a hardening release after four rounds of security review of 0.2.0.
It changes how the client is installed, how this computer is recognised, how
plans and changes are bound to what was shown, how cloud resources and DNS
records are found and removed, and how a new Controller is reached while it
is set up.

Run against real things on 2026-12-02 (a lab AWS account and a Google Cloud
project of our own, Controller and client release 26.11.003). Rows marked
"one revision earlier" ran before the last two changes, the install lock and
the rule for when an address is given up, which did not touch what they
test:

| Path | Result |
|---|---|
| Deploy on AWS, own domain | Plan, apply with the plan id, ready in about 3 minutes. The Controller confirmed its access rules were in force before the tunnel port was opened. |
| Linux client (Ubuntu 24.04, headless) | Installed through the install lock in about 20 seconds. The computer recognised itself as the Controller's waiting device, with Linux confirming that the Bowtie service, running as root, held the connection the answer came on. Approved after the same checks at apply; the tunnel came up. |
| Two installs at once (Linux) | Started four seconds apart. The first installed. The second was refused while the first was running and changed nothing. A third, afterwards, went through. |
| Remove the deployment (AWS) | One call, 94 seconds: the record went, Route 53 reported it gone from all its name servers, the record's 60 second lifetime passed, and the address was released with the rest. Nothing remained in the account. |
| Deploy on Google Cloud, hostname in a Cloud DNS zone | Plan and apply into a named project; ready within two minutes of apply. The A record was created in the Cloud DNS zone. The firewall rule applied to the new instance only, held TCP 80 and 443 until the Controller confirmed its rules, then gained UDP 443. |
| Remove it (Google Cloud) | The first call removed the record through Cloud DNS, then the instance and the firewall rule, and kept the address reserved, saying why. Called again, it changed nothing. Called with `accept_dangling_dns=true`, it released the address. Nothing of it remained in the project. |
| Windows 11, the install lock | Run with the installed client left alone. The administrator step parses. A second holder of the lock is refused; the lock is free again when the first finishes, and when the first is killed. |
| Something else answering on the client's port (Linux; one revision earlier) | With the client stopped and an ordinary user's program answering in its place, nothing was believed and nothing was prepared for approval. |
| A client that is already set up (Linux; one revision earlier) | A file in the form the client's own window writes, naming another Controller, was refused by the administrator step itself; the folder cannot be read without administrator rights there. A reinstall beside a settings file that names no Controller went ahead and stayed connected. |
| A record with a long lifetime (AWS; one revision earlier) | The record's lifetime was raised by hand to 240 seconds. The record went, Route 53 reported it gone about 30 seconds later, and the address was released 243 seconds after that report, on a second call. At that revision the Controller was kept until then; it is now removed at once and only the address waits. |
| Windows 11, checks only (one revision earlier) | Run in a temporary folder with the installed client left alone. Windows reports the Bowtie service as holding a connection to the real client's port, and not a listener of our own. The configuration rule gave the expected answer in 40 of 40 cases, the same cases the other two implementations are tested with. The configuration is put back when the installer fails or cannot be started. |
| macOS 26, checks only (one revision earlier) | macOS reports the Bowtie service as holding a connection to a real client's port, and not a listener of the user's own. The configuration rule finds the file a client set up through its own window keeps. |
| The release's lock file (one revision earlier) | Built as the workflow builds it: installs by hash into an empty environment and starts the server. A wheel with any other hash is refused. |

Run the same day on the code before the last round of review changes:

| Path | Result |
|---|---|
| Changes on a live Controller | A single change and a three-step rule change were prepared and applied. The state mark stayed steady while nothing changed. A second apply of the same change is refused, and so is an apply from another server process. |
| Windows client (Windows 11) | Installed in 15 seconds through the elevated step, signature checked; the state folder got an owner-only access list. Recognition, approval and the tunnel ran on a still earlier revision. The administrator step has changed since (see the Windows checks above). |
| Administrator step on macOS, checks only | Run as root on a Mac without installing: accepts Bowtie's package, refuses one with a payload byte changed and refuses another signer. |
| Administrator step for RPM, checks only | With rpm 4.18 and rpm 6.1: accepts Bowtie's package; refuses a changed one, one with its signature removed, another key and a wrong hash. |
| Signature checks | Bowtie's published macOS, Windows, Debian and RPM installers are accepted. Forged Debian archives with an extra member are refused. |
| HTTP mode | A real MCP client connects with the token and lists the tools; without it, with a wrong one, or with a foreign Host or Origin, it is refused. |

Found by running it, and fixed:

- A client that is waiting for approval has no tunnel key to read from its command line, so the computer could not be recognised that way. Its local status interface is used instead.
- A client set up through its own window keeps its Controller in a `.toml` file. Only `.conf` files were looked at, so `install_client` would have added a second organization to such a computer and stopped its client working. 0.2.0 has this fault.
- The sign-in cookie was lost on the connection used while a Controller is set up.
- The names on Bowtie's Windows certificate and the wording of newer `rpm` releases were not what the first checks expected.

Not run against anything real in 0.2.1:

- A client connected to a Controller on Google Cloud, and a bowtie.direct name there.
- The install lock on macOS under a real install. It runs there in the tests, with the system's own `lockf`.
- A client install on Windows with the administrator step as released, and recognition and approval there. The laptop was in use by another test, so only the checks above were run.
- A full client install on macOS. The checks ran there; the install itself and the password prompt did not.
- An RPM install, as opposed to its checks.
- A bowtie.direct deployment. Where a Controller does not offer its temporary certificate on its bare address, setup now stops; in 0.2.0 that case continued unencrypted.
- A record made by 0.2.0. The refusal to change its cloud resources is covered only by tests.
- The rule that keeps state inside the user's folder on Windows.
- The release workflow's signing step and the lock file on a release page. The first release will be the first time they run.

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

530 tests, passing on Python 3.11, 3.12 and 3.13 against the built wheel, and with outside network access blocked. They use `pytest-httpx`, a stand-in controller whose answers were corrected to match a live one, local TLS servers, and a real listener on a loopback port. `tests/test_hardening.py` has a test for each property the security reviews found broken. The administrator step's configuration rule is run through `/bin/sh` on the same cases as the rule in Python.
