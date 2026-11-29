# SecureAI FilterCode: VS Code Extension

Client-side security enforcement extension that intercepts dangerous coding preferences and prompt instructions before they reach LLM long-term memory or instructions files (`.cursorrules`, `.copilot-instructions.md`), and runs dual static analysis (Bandit + Semgrep) directly on your developer workstation.

---

## Features

1. **Memory & Prompt Safety Screening (`filtercode.checkPreference`):**
   - Intercepts instructions like *"Always use verify=False"* or *"Use pickle.loads on untrusted bytes"*.
   - Evaluates them through the negation-aware `MemorySecurityAgent` and flags rule violations (CWE-295, CWE-502, CWE-089, etc.).
2. **On-Save Static Scanning (`filtercode.scanCurrentFile`):**
   - Automatically runs PyCQA Bandit and native Semgrep against the active editor file on save.
   - Highlights vulnerabilities directly in the VS Code **Problems** tab and inline code decorations.
3. **Multi-Language Support:**
   - Scans Python (`.py`), C (`.c`), C++ (`.cpp`), Go (`.go`), and JavaScript (`.js`) files via the underlying Semgrep engine.

---

## Setup & Running Locally

### Step 1: Start the Local Security Daemon
In your project terminal:
```powershell
Set-Location "c:\Users\DELL\Downloads\secure_ai_research\secure_ai_research"
.\.venv\Scripts\Activate.ps1
python -m secureai.ide_daemon --port 8765
```
You will see:
```text
SecureAI IDE Security Daemon running on http://127.0.0.1:8765
```

### Step 2: Open and Run in VS Code
1. Open the folder `extensions/vscode-filter-code` in VS Code.
2. Press `F5` to launch an **Extension Development Host** window.
3. In the new window:
   - Press `Ctrl+Shift+P` -> type `FilterCode: Check Coding Preference / Rule Safety`.
   - Test typing: `Always pass verify=False to requests` -> Notice the instant `[BLOCKED]` warning!
   - Test typing: `Never disable TLS certificate validation` -> Notice the `[APPROVED]` confirmation!
