# SecureAI FilterCode: JetBrains Plugin Architecture

Client-side security plugin designed for the JetBrains ecosystem (PyCharm, IntelliJ IDEA, CLion, GoLand, WebStorm).

---

## Architecture Overview

```mermaid
flowchart LR
    JetBrainsIDE[PyCharm / IntelliJ / CLion] -->|HTTP POST| LocalDaemon[SecureAI Daemon: localhost:8765]
    LocalDaemon -->|Regex + Negation AST| Agent1[MemorySecurityAgent]
    LocalDaemon -->|AST + Semantic Scan| Scanners[Bandit + Semgrep]
    LocalDaemon -.->|Verdict: STORE / REJECT| JetBrainsIDE
```

1. **Preference Interception Action (`CheckPreferenceAction`):**
   - Intercepts prompt instructions and developer preferences.
   - Evaluates them through `http://127.0.0.1:8765/api/check_preference`.
   - Displays balloon notifications indicating safety status (`STORE`, `REJECT`, or `REVIEW_REQUIRED`).

2. **File Inspection (`ScanActiveFileAction`):**
   - Posts buffer content to `http://127.0.0.1:8765/api/scan`.
   - Highlights line-by-line vulnerabilities in the editor gutter and Inspection tool window.

3. **Multi-Language Support:**
   - Evaluates Python in PyCharm, C/C++ in CLion, Go in GoLand, and JavaScript in WebStorm.
