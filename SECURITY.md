# Security

Gloriole reads a repository and writes a report. It never runs code from the
repository it reads, and it sends nothing anywhere: no telemetry, no AI service.
The local page listens on 127.0.0.1 only and refuses requests from other sites.
A git address is cloned read-only (`--depth 1`, no prompts) into a temporary
folder and removed after the scan.

To report a vulnerability, write to info@ecix.ee. Please do not open a public
issue for it. We answer within a few working days.
