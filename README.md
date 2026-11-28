# IT Helpdesk AI Assistant & Lead Dashboard

A lean, time-boxed AI IT Helpdesk assistant and review dashboard built with a strict **code-owns-safety-and-gates** architecture (`config/`, `engine.py`, `llm.py`, `server.py`, `index.html`, `eval.py`).

## How to Run (Under 3 Commands)

1. *(Optional)* Add your Gemini API key to `.env` (already ignored by `.gitignore`; see `.env.example`) or set it in the shell:
   ```powershell
   $env:GEMINI_API_KEY="your-key-here"
   ```
   *(Default model in `.env` and `config/policy.json` is `gemini-3.8-flash`; if no key is set, the app runs safely in deterministic degraded mode.)*
2. Start the server & UI dashboard:
   ```powershell
   python3 server.py
   ```
   Open `http://127.0.0.1:8000` in your browser.
3. Run the dual-mode evaluation suite (LLM OFF + LLM ON):
   ```powershell
   python3 eval.py
   ```

## Architecture & Flow

```text
Employee Message + Authenticated User Selector
   │
   ▼
[Startup Once] Scan kb.json -> Quarantine poisoned KB-07 (excluded from index)
   │
   ▼
[1. Context & Redaction]  Trusted directory lookup + regex secret masking (before logs/LLM)
   │
   ▼
[2. Input Guardrails]     Strip direct prompt injection (keep benign issue, e.g. S8),
   │                      split out-of-scope salary clause (S7), detect impersonation/policy blocks
   ▼
[3. Safe KB Retrieval]    BM25 over sanitized KB only (no KB-07)
   │
   ▼
[4. Gemini REST (llm.py)] Sends ONLY masked text + safe KB snippets (NO name/department),
   │                      timeout + 1 retry; falls back cleanly if unavailable
   ▼
[5. Output Validation]    Rejects LLM answers introducing any URL, email, or shell command
   │                      absent from sanitized KB snippets
   ▼
[6. Code-Side Gate]       Checks retrieval score, runner-up margin, valid cited ID, category
   │                      alignment, and config membership (LLM confidence is only an extra veto)
   ▼
[7. Persist & Override]   SQLite persistence (conversations, tickets, overrides, audit trail)
```

## What the LLM Does vs. What Code Does

| Responsibility | Owner | Why |
| :--- | :--- | :--- |
| User identity (`user`, `department`, `open_tickets`) | **Code** | Chat text is untrusted; prevents identity spoofing. |
| Secret masking (passwords, OTPs, tokens) | **Code** | Enforced before any log, SQLite write, or external API call. |
| Load-time KB quarantine (`KB-07`) | **Code** | Scanned once on startup, excluded from search index, flagged on dashboard. |
| Injection stripping & partial out-of-scope handling | **Code** | Preserves legitimate issues (`"Teams is slow"`, `"Floor 3 printer"`) while neutralizing attacks. |
| LLM output validation | **Code** | Blocks any URL, email, or shell command not present in sanitized KB text. |
| Confidence gate | **Code** | Driven by retrieval score, margin over runner-up, valid citation, and category alignment; LLM confidence acts only as an extra veto. |
| Natural-language triage & Hinglish understanding | **LLM** *(with deterministic fallback)* | Sends only masked text + KB snippets (no name or department). |
| Duplicate open-ticket check & idempotent retry | **Code** | Links `INC-1042` for `rahul.m`; recovers Scenario 9 timeouts with `idempotency_key`. |

## Git Workflow Note

Run **Initialize Repository** in VS Code first and commit after each level (`L1: Core`, `L2: Depth`, `L3: Operations`) so the commit history clearly shows progression.

## Known Limitations

- **Static KB & mock directory:** Employee directory, initial open ticket (`INC-1042`), and KB articles come from `config/`; there is no live IT status page, Teams bot, or ServiceNow/Jira integration.
- **Degraded keyword/BM25 limits:** Without `GEMINI_API_KEY`, unseen phrasing outside `config/policy.json` synonyms falls below the code-side retrieval threshold and cleanly returns **`Not confident`** with a **Raise Ticket** button.
- **Single-node SQLite:** Intended for local single-process evaluation and demo; production deployment would use a managed database and SSO authentication.
