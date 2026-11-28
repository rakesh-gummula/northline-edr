# Security policy

Northline 0.1.x is a pilot release. Report suspected security issues privately through the repository's **Security → Report a vulnerability** flow when enabled. If the repository owner has not enabled private reporting, open a public issue asking for a private contact channel and withhold technical details until one is established.

Include the affected version, component, observed behavior, impact and a sanitized fixture if available. Remove credentials, machine names, account identifiers, internal addresses and live endpoint logs before sharing.

## Trust boundaries

- Each endpoint has its own high-entropy bearer key. The hub stores SHA-256 digests and accepts at most one live key per principal. Rotation and revocation are immediate for subsequent requests. Operators authenticate separately and use role-scoped APIs.
- Endpoint credentials authorize telemetry and receipts for one host. A compromised endpoint can forge that host's events, health and outcomes. Treat endpoint reports as evidence that may need independent corroboration.
- The hub and its database administrators are trusted. The audit table records application operations and remains writable by administrators with database access. Export records to an independently protected system when tamper-evident retention is required.
- The browser holds the operator key in memory for the current page session. Reloading clears it. Transport security, rate limits, encrypted storage, identity provisioning and secret distribution belong to the deployment.
- Field selection limits collection. Command lines are opt-in. User names, paths, source addresses, process and DNS metadata can still identify people or expose sensitive business information. Apply your organization's access and retention controls.
- A privileged local user can stop the polling agent or alter its queue. Native sensor tamper protection, kernel telemetry, identity federation, full host isolation, file quarantine management, and multi-node failover are outside this release's coverage. Defender can independently remediate threats according to local policy.

See the deployment guide for pilot validation and recovery procedures. [Deployment and operations](docs/deployment.md)
