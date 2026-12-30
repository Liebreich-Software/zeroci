# ZeroCI Privacy & Security Guarantees

- **Zero network egress:** ZeroCI imports zero HTTP/TLS/socket modules and requires no GitHub token or cloud account.
- **Zero subprocess execution:** ZeroCI imports zero `child_process` modules and executes no external binaries.
- **Zero eval / dynamic code:** Zero `eval()` or `new Function()` anywhere in extension or CLI sources.
- **Secret masking:** Matched hardcoded literal secret values in Dockerfiles, Compose files, and echoed secret references are replaced with `[REDACTED len=N]` across every diagnostic, JSON, Markdown, HTML, and SARIF output.
- **Path-jail containment:** Workspace discovery and file jumps enforce `realpathSync` root containment and refuse symlink escapes, null bytes, and oversized files.
- **Evidence integrity:** SHA-256 evidence manifests are computed locally over canonical JSON payloads without bundling any private signing key. Offline license JWT verification uses only the pinned Liebreich Software Ed25519 public key (`kid: lb-ed25519-50b16adf70182856`).
