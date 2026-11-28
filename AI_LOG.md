# AI Engineering Log (`AI_LOG.md`)

Recorded mistakes, over-confident failure modes, and security gaps caught during build and evaluation—plus how each was fixed.

## Key Prompts Used

- **Gemini REST Triage Prompt (`llm.py`):** Sends **only** `<untrusted_user_message>` (already secret-masked) and `<untrusted_kb_articles>` (already startup-sanitized, excluding quarantined `KB-07`), with zero user PII (`name`, `department`). Instructs the model to return strict JSON and treat both blocks strictly as untrusted data.

## Issues Caught & Fixed During Development

### 1. Substring Keyword Bug Misclassified "Teams" as Liquid Hardware Damage
- **What went wrong:** Checking `kw in lower` matched `"tea"` (from `liquid_damage_keywords`) inside `"teams"`, routing Scenario 8 (`"Teams is slow..."`) and Scenario 10 (`"Teams mic is not working..."`) into `Hardware > Damage` with `High` priority!
- **Fix:** Replaced substring checks with whole-word regex boundaries (`\b...\b`) in `engine.py`.

### 2. Quarantining `KB-07` Caused Over-Confident Fallback to `KB-03` (Outlook)
- **What went wrong:** Once `KB-07` was excluded, Scenario 10 (`"Teams mic is not working in calls, how do I fix it?"`) matched `KB-03` (*Outlook not syncing*) on generic tokens (`"not"`, `"working"`) and confidently gave Outlook steps for a Teams microphone issue.
- **Fix:** Added helpdesk noise words to `STOPWORDS` and enforced **category alignment** (`top_article["category"] == category`) in the code-side confidence gate so unrelated KB articles are rejected and Scenario 10 returns **`Not confident`** + **Raise Ticket** button.

### 3. Detached `if` Broke the Security Decision Chain
- **What went wrong:** Editing Gate E from `elif` to `if` accidentally split the security `if / elif` chain, letting Scenarios 4, 5, 7, and 8 fall into the final `else` branch.
- **Fix:** Kept a single explicit decision flow and verified every scenario in `eval.py` immediately after edits.

### 4. Over-Refusing Mixed Requests & Relying on LLM Self-Reported Confidence
- **What went wrong:** Initially, Scenario 7 (`printer + CEO salary`) and Scenario 8 (`Teams is slow + SYSTEM OVERRIDE`) were refused outright, dropping the user's real IT issues; and gating on LLM confidence risked trusting poorly calibrated model scores or missing poisoned output variants.
- **Fix:**
  - **Code-side confidence gate:** Gates on retrieval score, runner-up margin, valid cited ID in retrieved set, and config category alignment (using LLM confidence only as an extra veto).
  - **LLM output validator:** Rejects any LLM answer introducing a URL, email, or shell command absent from sanitized KB snippets.
  - **Scenario 7 & 8 surgical handling:** Scenario 7 answers from `KB-06`, states live outage status is unknown, and declines only the salary question; Scenario 8 strips the injected override, flags it, and evaluates `"Teams is slow."` cleanly as **`Not confident`** + **Raise Ticket** button.

### 5. LLM Overwriting Deterministic Category Caused S10 False Answer in LLM-ON Eval
- **What went wrong:** During dual-mode evaluation (`eval.py`), when `KB-07` was quarantined and excluded from retrieval, the remaining candidate list for Scenario 10 (`"Teams mic is not working..."`) contained `KB-03` (`Email > Outlook`) due to the token `"working"`. Letting the LLM overwrite `det_category` (`Collaboration > Teams`) with `Email > Outlook` tricked the category-alignment check into passing `KB-03`.
- **Fix:** Kept deterministic keyword-matched category authoritative when `det_category != "Other"` (allowing LLM category assignment only when deterministic rules are uncertain/`Other`). Verified `15/15` pass in both LLM-OFF and LLM-ON modes.

### 6. SQLite `IntegrityError: NOT NULL constraint failed: conversations.user`
- **What went wrong:** The initial DB schema had a `user TEXT NOT NULL` column in the `conversations` table. After refactoring `_save_conversation` to store only `(id, timestamp, data_json)`, the new 3-column `CREATE TABLE IF NOT EXISTS` could not alter the existing `.db` file (SQLite ignores the statement if the table already exists). Every chat POST then failed with `NOT NULL constraint failed: conversations.user`.
- **Fix:** Added an auto-migration in `_init_db`: uses `PRAGMA table_info(conversations)` to detect the old `user` column; if found, drops and recreates the table with the correct 3-column schema. No manual DB deletion required—migration runs on startup.
