# Security

## Reporting a vulnerability

Email security@bowtie.works. Please do not open a public issue for a vulnerability. Say what you found, how to reproduce it and which version you used. We will confirm receipt and tell you what we plan to do.

## What this server is trusted with

It runs on your computer and holds your cloud credentials, your Controller's administrator sign-in and, while the client installs, administrator rights on the computer. The design assumes the AI model can be misled by text it reads, so:

- Secrets are never returned by a tool. Known credentials are removed from every result, whatever field they appear in.
- Nothing is created, removed or changed by a first call. Each apply runs exactly one stored plan or change, once, on the Controller and as the user it was made for.
- The installer runs only if it matches its published checksum and carries Bowtie's signature. The administrator step is a fixed program that takes its values as data and installs a copy it has checked itself.
- This computer is recognised on the Controller by the device id and tunnel key its own client reports on a loopback port, never by its name.
- Cloud resources are found and removed by a random id made for each deployment. Existing DNS records are never replaced.
- Controller addresses must be `https://`. First-time setup on a bare address uses a pinned certificate or stops.
- The HTTP transports require a token on every request and listen on this computer only.

Approval prompts are shown by your MCP client. Keep `apply_deployment`, `apply_change`, `destroy_deployment` and `install_client` on "ask every time".
