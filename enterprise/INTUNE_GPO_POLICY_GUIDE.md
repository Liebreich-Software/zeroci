# ZeroCI Enterprise Managed Policy Guide (Intune / Jamf / GPO)

Deploy `zeroci_managed_policy.json` to a read-only path on developer endpoints (for example `/etc/zeroci/managed-policy.json` on Linux/macOS or `C:\ProgramData\ZeroCI\managed-policy.json` on Windows), then configure VS Code managed setting:

```json
{
  "zeroci.managedPolicyPath": "/etc/zeroci/managed-policy.json"
}
```

When `zeroci.managedPolicyPath` resolves to a valid regular JSON file (non-symlink, `<= 256 KB`), ZeroCI marks the session `POLICY LOCKED` and the policy overrides user `package.json` defaults (`requireShaPinning`, `maxFiles`, `approvedActionOwners`, `approvedRegistries`, `severityOverrides`, `disabledRules`).
