# Security

## Reporting a vulnerability

Email security@bowtie.works. Please do not open a public issue for a vulnerability. Say what you found, how to reproduce it and which version you used. We will confirm receipt and tell you what we plan to do.

## What this server is trusted with

It runs on your computer and holds your cloud credentials, your Controller's administrator sign-in and, while the client installs, administrator rights on the computer. The design assumes the AI model can be misled by text it reads, and that a download service, a network or another user of the computer may be hostile. Another process running as you is inside the boundary: it could do all of this itself.

- Secrets are never returned by a tool. Credentials this process has handled are removed from every result, as they are, encoded, or inside something encoded as a whole. Text shaped like a credential is removed too.
- Nothing is created, removed or changed by a first call. Each apply runs exactly one stored plan or change, once, on the Controller and as the user it was made for, by the server that prepared it. The preview lists every field that will be sent, and the change is refused if the Controller's state moved on.
- One deployment runs one operation at a time, and an interrupted one can be finished or removed.
- The installer runs only if it matches its published checksum and carries Bowtie's signature. The administrator step is a fixed program that takes its values as data, installs a copy it has checked itself, and runs only the operating system's own tools. Downloads follow redirects only to Bowtie's hosts.
- This computer is recognised on the Controller by the device id and tunnel key its own client reports on a loopback port, never by its name. The answer is used only when the operating system shows that the Bowtie service itself holds the other end of that connection: any program can listen on the port while the client is not running. Both are checked again at the moment of approval. Otherwise approval is left to a person in the web console.
- A client that is already set up is left alone. Every file its client would read is looked at, by one rule applied both here and in the administrator step. That step holds a system-wide lock from its first check to its last change, so two installs cannot both find the computer free.
- Cloud resources are found and removed by a random id made for each deployment. Existing DNS records are never replaced. An address is given up only after the DNS provider confirms the record is gone from its name servers and the record's own lifetime has passed. Where that cannot be established, the address is kept reserved, with everything else removed, until you say to release it. A record in a form these tools do not interpret stops removal.
- Controller addresses must be `https://`. While a Controller is set up, the admin sign-in goes only to the address reserved for it, with the certificate checked against its name. First-time setup on a bare address uses a pinned certificate or stops.
- Answers from a Controller and from the download service are bounded in size, and each exchange has one time limit from the request to the last byte.
- The HTTP transports require a token you make, on every request, and listen on this computer only.
- State is private to you: owner-only files, no links followed, nothing kept beneath a folder others can change. The folders above it are checked by their real names before anything is made there. On Windows it lives only inside your own user folder, under an access list that names you, the system and administrators.
- A cluster's sync key is held only for a deployment these tools set up through its wizard, which they gave the key, or after you type it at a hidden prompt (`bowtie-mcp sync-key`). It is checked with the cluster, never returned by a tool, never put in start-up data, and sent only to a Controller's own name at its own address, with a trusted certificate. A Controller added to a cluster is approved only when the cluster's record carries the ids and tunnel key the new Controller reported through its console-authenticated setup, before and after approval; removing it touches no other Controller.
- Each release comes with a lock file that names the package and every dependency by hash, and a signed record of the workflow run that built them.

Approval prompts are shown by your MCP client. Keep `apply_deployment`, `apply_change`, `destroy_deployment` and `install_client` on "ask every time".
