---
"ssh-mcp": minor
---

Add optional per-profile `sudoKeychainEntry` support, independent of SSH authentication. Retrieve the native keyring credential only for authorized privileged commands, without caching it on the connection or falling back to environment variables when an explicit entry is configured. The lookup is bounded and cancellable, and the credential is delivered over non-PTY stdin. Progress and final output use the shared best-effort redactor, whose literal masking requires a complete match of at least four characters. Existing profiles without the new field retain their environment-based sudo credential resolution.
