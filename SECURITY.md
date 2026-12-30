# Security Policy

ZeroCI is a 100% offline, zero-egress static security auditor:
- Zero network/HTTP/TLS/socket imports
- Zero `child_process` / external binary execution
- Zero `eval()` or `new Function()`
- Realpath workspace containment (symlinks escaping the workspace are refused)
- Secret masking (`[REDACTED len=N]`) across JSON, Markdown, HTML, and SARIF 2.1.0 outputs

Please report security issues privately via https://liebreichsoftware.com/ (do not open public issues with exploit payloads or real secrets).
