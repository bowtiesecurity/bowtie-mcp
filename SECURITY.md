# Security

## Reporting a vulnerability

Email security@bowtie.works. Please do not open a public issue for a vulnerability. Say what you found, how to reproduce it and which version you used. We will confirm receipt and tell you what we plan to do.

## What this server is trusted with

It runs on your computer and holds your cloud credentials, your Controller's administrator sign-in and, while the client installs, administrator rights on the computer. The design assumes the AI model can be misled by text it reads, and that a download service, a network or another user of the computer may be hostile. Another process running as you is inside the boundary: it could do all of this itself.

- Secrets are never returned by a tool. Credentials this process has handled are removed from every result, as they are, encoded, or inside something encoded as a whole. Text shaped like a credential is removed too.
- Nothing is created, removed or changed by a first call. Each apply runs exactly one stored plan or change, once, on the Controller and as the user it was made for, by the server that prepared it. The preview lists every field that will be sent, and the change is refused if the Controller's state moved on.
- One deployment runs one operation at a time, and an interrupted one can be finished or removed.
- The installer runs only if it matches its published checksum and carries Bowtie's signature. The administrator step is a fixed program that takes its values as data, installs a copy it has checked itself, and runs only the operating system's own tools. Downloads follow redirects only to Bowtie's hosts.
- This computer is recognised on the Controller by the device id and tunnel key its own client reports on a loopback port, never by its name, and that is checked again at the moment of approval.
- Cloud resources are found and removed by a random id made for each deployment. Existing DNS records are never replaced, and an address is given up only after the name has stopped leading to it.
- Controller addresses must be `https://`. While a Controller is set up, the admin sign-in goes only to the address reserved for it, with the certificate checked against its name. First-time setup on a bare address uses a pinned certificate or stops.
- Answers from a Controller are bounded in size and time.
- The HTTP transports require a token you make, on every request, and listen on this computer only.
- State is private to you: owner-only files, no links followed, nothing kept beneath a folder others can change.

Approval prompts are shown by your MCP client. Keep `apply_deployment`, `apply_change`, `destroy_deployment` and `install_client` on "ask every time".
