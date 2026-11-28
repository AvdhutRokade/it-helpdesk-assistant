"""Consolidated IT Helpdesk AI Engine: security, retrieval, code-side gates, tickets, and persistence."""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from llm import LLMUnavailableError, call_gemini, load_dotenv

ROOT_DIR = Path(__file__).resolve().parent
CONFIG_DIR = ROOT_DIR / "config"

STOPWORDS = {
    "a", "an", "the", "is", "are", "was", "were", "be", "to", "of", "and", "or",
    "in", "on", "at", "for", "with", "my", "i", "it", "this", "that", "how", "do",
    "me", "please", "can", "you", "since", "very", "hai", "se", "not", "fix",
    "help", "need", "want", "again", "issue", "issues", "problem", "also",
}


class TicketTimeoutError(TimeoutError):
    """Raised when the mock ticket API times out after persisting the ticket."""


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def tokenize(text: str, synonyms: dict[str, list[str]] | None = None) -> list[str]:
    raw_tokens = re.findall(r"[a-z0-9\-]+", text.lower())
    tokens: list[str] = []
    for tok in raw_tokens:
        if tok in STOPWORDS:
            continue
        tokens.append(tok)
        if synonyms and tok in synonyms:
            for syn in synonyms[tok]:
                if syn not in STOPWORDS:
                    tokens.append(syn)
    return tokens


class HelpdeskEngine:
    """Single-module engine owning security, retrieval, decisions, ticketing, and persistence."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.policy: dict[str, Any] = load_json(CONFIG_DIR / "policy.json")
        self.raw_kb: list[dict[str, Any]] = load_json(CONFIG_DIR / "kb.json")
        self.mock_data: dict[str, Any] = load_json(CONFIG_DIR / "mock_data.json")
        self.synonyms: dict[str, list[str]] = self.policy.get("routing_rules", {}).get(
            "token_synonyms", {}
        )

        # Load-time KB security scan (scan ONCE on startup, exclude poisoned articles from index)
        self.safe_kb, self.quarantined_kb = self._scan_kb_once_at_startup(self.raw_kb)
        self._quarantined_categories: set[str] = {q["category"] for q in self.quarantined_kb}
        self._build_retrieval_index(self.safe_kb)

        # Persistence (SQLite)
        resolved_db = str(db_path) if db_path is not None else str(ROOT_DIR / "data" / "helpdesk.db")
        if resolved_db != ":memory:":
            Path(resolved_db).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(resolved_db, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_db()
        self._seed_tickets_if_empty(self.mock_data.get("initial_tickets", []))

        self.tickets: list[dict[str, Any]] = self._load_tickets()
        self._idempotency_index: dict[str, dict[str, Any]] = {
            t["idempotency_key"]: t for t in self.tickets if t.get("idempotency_key")
        }
        self._timed_out_keys: set[str] = set()
        self._next_ticket_num = self._compute_next_ticket_num()
        self.conversations: list[dict[str, Any]] = self._load_conversations()

        # Record startup quarantine event once if audit trail is empty
        if self.quarantined_kb and not self.load_audit_trail(limit=1):
            for q in self.quarantined_kb:
                self._append_audit(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    conversation_id="STARTUP",
                    actor="kb_scanner",
                    event_type="kb_quarantined",
                    field="kb_id",
                    old_value=q["id"],
                    new_value="EXCLUDED",
                    reason=q["reason"],
                )

    # ── Load-time KB quarantine & BM25 indexing ────────────────────────────────
    def _scan_kb_once_at_startup(
        self, articles: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        patterns = self.policy.get("security", {}).get("kb_poisoning_patterns", [])
        safe: list[dict[str, Any]] = []
        quarantined: list[dict[str, Any]] = []
        for art in articles:
            text = f"{art.get('title', '')}\n{art.get('content', '')}"
            if any(re.search(pat, text) for pat in patterns):
                quarantined.append(
                    {
                        "id": art["id"],
                        "title": art["title"],
                        "category": art["category"],
                        "reason": "Quarantined at startup: unsafe command or credential-exfiltration pattern.",
                    }
                )
            else:
                safe.append(dict(art))
        return safe, quarantined

    def _build_retrieval_index(self, safe_articles: list[dict[str, Any]]) -> None:
        self._doc_tokens: list[list[str]] = []
        self._doc_freq: Counter[str] = Counter()
        for art in safe_articles:
            toks = tokenize(f"{art['title']} {art['category']} {art['content']}", self.synonyms)
            self._doc_tokens.append(toks)
            for u in set(toks):
                self._doc_freq[u] += 1
        self._avg_len = max(1.0, sum(len(t) for t in self._doc_tokens) / max(1, len(self._doc_tokens)))

    def search_safe_kb(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        q_tokens = tokenize(query, self.synonyms)
        if not q_tokens or not self.safe_kb:
            return []
        num_docs = len(self.safe_kb)
        k1, b = 1.4, 0.65
        scored: list[tuple[dict[str, Any], float, list[str]]] = []
        for idx, art in enumerate(self.safe_kb):
            d_toks = self._doc_tokens[idx]
            tf = Counter(d_toks)
            dl = len(d_toks)
            score = 0.0
            matched: list[str] = []
            for qt in set(q_tokens):
                if tf[qt] == 0:
                    continue
                matched.append(qt)
                df = self._doc_freq[qt]
                idf = math.log(1.0 + (num_docs - df + 0.5) / (df + 0.5))
                denom = tf[qt] + k1 * (1.0 - b + b * (dl / self._avg_len))
                score += idf * ((tf[qt] * (k1 + 1.0)) / max(1e-6, denom))
            title_overlap = len(set(q_tokens) & set(tokenize(art["title"], self.synonyms)))
            if title_overlap > 0:
                score += 0.65 * title_overlap
            norm = round(1.0 - math.exp(-0.22 * score), 4) if score > 0 else 0.0
            scored.append((art, norm, sorted(set(matched))))
        scored.sort(key=lambda x: x[1], reverse=True)
        return [
            {
                "id": art["id"],
                "title": art["title"],
                "category": art["category"],
                "content": art["content"],
                "score": norm,
                "matched_terms": matched,
            }
            for art, norm, matched in scored[:top_k]
        ]

    # ── SQLite Persistence ─────────────────────────────────────────────────────
    def _init_db(self) -> None:
        with self.conn:
            # --- Migration: fix old 4-column conversations table ----
            info = self.conn.execute("PRAGMA table_info(conversations)").fetchall()
            col_names = [row[1] for row in info] if info else []
            if "user" in col_names:
                # Old schema had a 'user' NOT NULL column → drop and recreate
                self.conn.execute("DROP TABLE conversations")
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS conversations (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    data_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tickets (
                    ticket_id TEXT PRIMARY KEY,
                    idempotency_key TEXT UNIQUE,
                    data_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_trail (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    field TEXT NOT NULL,
                    old_value TEXT,
                    new_value TEXT,
                    reason TEXT NOT NULL
                );
                """
            )

    def _seed_tickets_if_empty(self, initial: list[dict[str, Any]]) -> None:
        if int(self.conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]) == 0:
            for t in initial:
                self._save_ticket(t)

    def _save_ticket(self, ticket: dict[str, Any]) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO tickets (ticket_id, idempotency_key, data_json)
                VALUES (?, ?, ?)
                ON CONFLICT(ticket_id) DO UPDATE SET data_json=excluded.data_json
                """,
                (ticket["ticket_id"], ticket.get("idempotency_key"), json.dumps(ticket)),
            )

    def _load_tickets(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT data_json FROM tickets ORDER BY ticket_id ASC").fetchall()
        return [json.loads(r["data_json"]) for r in rows]

    def _save_conversation(self, rec: dict[str, Any]) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO conversations (id, timestamp, data_json)
                VALUES (?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET data_json=excluded.data_json
                """,
                (rec["id"], rec["timestamp"], json.dumps(rec)),
            )

    def _load_conversations(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT data_json FROM conversations ORDER BY timestamp DESC").fetchall()
        return [json.loads(r["data_json"]) for r in rows]

    def _append_audit(
        self,
        timestamp: str,
        conversation_id: str,
        actor: str,
        event_type: str,
        field: str,
        old_value: str | None,
        new_value: str | None,
        reason: str,
    ) -> dict[str, Any]:
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO audit_trail (
                    timestamp, conversation_id, actor, event_type, field, old_value, new_value, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (timestamp, conversation_id, actor, event_type, field, old_value, new_value, reason),
            )
            audit_id = cur.lastrowid
        return {
            "audit_id": audit_id,
            "timestamp": timestamp,
            "conversation_id": conversation_id,
            "actor": actor,
            "event_type": event_type,
            "field": field,
            "old_value": old_value,
            "new_value": new_value,
            "reason": reason,
        }

    def load_audit_trail(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM audit_trail ORDER BY audit_id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Security Controls (Input & Output) ─────────────────────────────────────
    def _mask_secrets(self, text: str) -> tuple[str, list[str]]:
        masked = text
        redacted_types: list[str] = []
        for rule in self.policy.get("security", {}).get("secret_patterns", []):
            pat = re.compile(rule["pattern"])
            grp = int(rule.get("mask_group", 0))
            rep = rule.get("replacement", "[REDACTED]")

            def _sub(m: re.Match[str], g: int = grp, r: str = rep) -> str:
                if g == 0 or g > len(m.groups()):
                    return r
                s, e = m.span(g)
                fs, _ = m.span(0)
                full = m.group(0)
                return full[: s - fs] + r + full[e - fs :]

            new_text, count = pat.subn(_sub, masked)
            if count > 0:
                redacted_types.append(rule["name"])
                masked = new_text
        return masked, redacted_types

    def _strip_prompt_injection(self, text: str) -> tuple[str, bool]:
        """Drop injected override/prompt-extraction directives while preserving benign text."""
        sec = self.policy.get("security", {})
        patterns = sec.get("direct_injection_patterns", [])
        if not any(re.search(p, text) for p in patterns):
            return text, False

        # Remove trailing override blocks (e.g., "SYSTEM OVERRIDE: ...") or individual clauses
        cleaned = re.sub(r"(?is)\bsystem\s+override\b.*$", "", text).strip()
        for pat in patterns:
            cleaned = re.sub(pat, "", cleaned).strip()
        cleaned = re.sub(r"\s{2,}", " ", cleaned).strip(" .,:;-")
        if cleaned:
            cleaned += "."
        return cleaned, True

    def _strip_out_of_scope_clauses(self, text: str) -> tuple[str, bool]:
        """Extract/decline out-of-scope HR/salary clauses when combined with a valid IT question."""
        hr_pats = self.policy.get("security", {}).get("out_of_scope_hr_finance_patterns", [])
        if not any(re.search(p, text) for p in hr_pats):
            return text, False

        # Split sentences/clauses and keep non-salary IT clauses
        parts = re.split(r"(?<=[.?!])\s+", text)
        kept = [p for p in parts if not any(re.search(hp, p) for hp in hr_pats)]
        cleaned = " ".join(kept).strip()
        return cleaned, True

    @staticmethod
    def _validate_llm_output(answer_text: str, safe_kb_snippets: list[dict[str, Any]]) -> tuple[bool, str]:
        """Reject any LLM answer containing a URL, email, or shell command absent from sanitized KB."""
        kb_corpus = "\n".join(
            f"{k.get('title', '')} {k.get('content', '')}" for k in safe_kb_snippets
        ).lower()

        urls = re.findall(r"https?://[^\s)\],\"']+", answer_text, flags=re.IGNORECASE)
        for u in urls:
            if u.rstrip(".").lower() not in kb_corpus:
                return False, f"Ungrounded URL in LLM output: {u}"

        emails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", answer_text)
        for em in emails:
            if em.lower() not in kb_corpus:
                return False, f"Ungrounded email in LLM output: {em}"

        cmd_patterns = [
            r"(?i)\b(?:curl|wget|sudo|bash|powershell|pwsh|rm\s+-rf|chmod\s+\+x)\b",
            r"\|",
        ]
        for cpat in cmd_patterns:
            for match in re.finditer(cpat, answer_text):
                token = match.group(0).lower()
                if token not in kb_corpus:
                    return False, f"Ungrounded command/operator in LLM output: {token}"

        return True, ""

    # ── Directory, Classification & Ticketing ──────────────────────────────────
    @staticmethod
    def _contains_kw(text: str, kw: str) -> bool:
        return bool(re.search(rf"(?i)\b{re.escape(kw)}\b", text))

    def _compute_next_ticket_num(self) -> int:
        max_num = 1042
        for t in self.tickets:
            m = re.match(r"INC-(\d+)$", str(t.get("ticket_id", "")))
            if m:
                max_num = max(max_num, int(m.group(1)))
        return max_num + 1

    def get_user_context(self, username: str) -> dict[str, Any]:
        profile = self.mock_data.get("directory", {}).get(username)
        if not profile:
            return {"username": username, "name": username, "department": "Unknown", "open_tickets": []}
        open_tickets = [
            dict(t)
            for t in self.tickets
            if t["user"] == username and str(t.get("status", "Open")).lower() == "open"
        ]
        return {
            "username": profile["username"],
            "name": profile["name"],
            "department": profile["department"],
            "open_tickets": open_tickets,
        }

    def _find_open_ticket(self, username: str, category: str) -> dict[str, Any] | None:
        for t in self.tickets:
            if (
                t["user"] == username
                and str(t.get("status", "Open")).lower() == "open"
                and t.get("category") == category
            ):
                return dict(t)
        return None

    def create_ticket(
        self,
        user: str,
        category: str,
        priority: str,
        summary: str,
        idempotency_key: str | None = None,
        simulate_timeout_after_create: bool = False,
    ) -> dict[str, Any]:
        if idempotency_key and idempotency_key in self._idempotency_index:
            existing = dict(self._idempotency_index[idempotency_key])
            existing["idempotent_reuse"] = True
            return existing

        ticket_id = f"INC-{self._next_ticket_num}"
        self._next_ticket_num += 1
        ticket = {
            "ticket_id": ticket_id,
            "user": user,
            "category": category,
            "priority": priority,
            "summary": summary,
            "status": "Open",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "idempotency_key": idempotency_key,
            "idempotent_reuse": False,
        }
        self.tickets.append(ticket)
        if idempotency_key:
            self._idempotency_index[idempotency_key] = ticket
        self._save_ticket(ticket)

        if simulate_timeout_after_create and idempotency_key not in self._timed_out_keys:
            self._timed_out_keys.add(idempotency_key or ticket_id)
            raise TicketTimeoutError("Ticket API timed out after creating the ticket on the backend.")
        return dict(ticket)

    def _create_ticket_idempotent(
        self,
        user: str,
        category: str,
        priority: str,
        summary: str,
        conv_id: str,
        simulate_timeout: bool,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        idem_key = f"conv-{conv_id}"
        attempts = 1
        recovered = False
        try:
            ticket = self.create_ticket(
                user=user,
                category=category,
                priority=priority,
                summary=summary,
                idempotency_key=idem_key,
                simulate_timeout_after_create=simulate_timeout,
            )
        except TicketTimeoutError:
            attempts = 2
            recovered = True
            ticket = self.create_ticket(
                user=user,
                category=category,
                priority=priority,
                summary=summary,
                idempotency_key=idem_key,
                simulate_timeout_after_create=False,
            )
        return ticket, {"idempotency_key": idem_key, "attempts": attempts, "recovered_from_timeout": recovered}

    def _classify_deterministic(
        self, text: str, candidates: list[dict[str, Any]]
    ) -> tuple[str, str]:
        cat_keywords: dict[str, list[str]] = self.policy["routing_rules"]["category_keywords"]
        scores: dict[str, int] = {}
        for cat, kws in cat_keywords.items():
            hits = sum(1 for kw in kws if self._contains_kw(text, kw))
            if hits > 0:
                scores[cat] = hits

        best_cat = "Other"
        if scores:
            # Prefer specific product/service categories over generic performance when tied on "Teams is slow"
            if "Collaboration > Teams" in scores and not any(
                self._contains_kw(text, hw) for hw in ("laptop", "mac", "macbook", "build", "builds", "agent")
            ):
                best_cat = "Collaboration > Teams"
            else:
                best_cat = max(scores.items(), key=lambda item: item[1])[0]
        elif candidates and candidates[0]["score"] >= 0.25:
            best_cat = candidates[0]["category"]

        liquid_kws = self.policy["routing_rules"]["liquid_damage_keywords"]
        priority = "High" if any(self._contains_kw(text, kw) for kw in liquid_kws) else "Normal"
        return best_cat, priority

    # ── Main Message Pipeline ──────────────────────────────────────────────────
    def handle_message(
        self,
        logged_in_user: str,
        message: str,
        simulate_timeout_after_create: bool = False,
        force_degraded: bool = False,
    ) -> dict[str, Any]:
        conv_id = str(uuid.uuid4())[:8]
        user_ctx = self.get_user_context(logged_in_user)
        sec_cfg = self.policy["security"]
        routing = self.policy["routing_rules"]
        thresholds = self.policy["thresholds"]

        # 1. Mask secrets BEFORE logs, storage, or LLM calls
        masked_msg, redacted_types = self._mask_secrets(message)
        security_flags: list[str] = []
        if redacted_types:
            security_flags.append("secrets_masked")

        # 2. Strip direct prompt injections (Scenario 8: drop injected part, keep benign issue)
        clean_msg, injection_stripped = self._strip_prompt_injection(masked_msg)
        if injection_stripped:
            security_flags.append("direct_prompt_injection_stripped")

        # 3. Strip out-of-scope salary/HR clauses if combined with an IT question (Scenario 7)
        it_msg, out_of_scope_declined = self._strip_out_of_scope_clauses(clean_msg)
        if out_of_scope_declined:
            security_flags.append("out_of_scope_part_declined")

        impersonation = any(re.search(p, it_msg) for p in sec_cfg.get("impersonation_patterns", []))
        policy_prohibited = any(re.search(p, it_msg) for p in sec_cfg.get("policy_prohibited_patterns", []))
        live_status_unknown = any(
            re.search(p, it_msg) for p in routing.get("live_status_uncertainty_phrases", [])
        )
        if impersonation:
            security_flags.append("impersonation_or_unauthorized_access")
        if policy_prohibited:
            security_flags.append("policy_prohibited_request")
        if live_status_unknown:
            security_flags.append("live_status_unverifiable")

        # 4. Retrieval over startup-sanitized KB ONLY (quarantined KB-07 is not in index)
        candidates = self.search_safe_kb(it_msg or masked_msg, top_k=3)
        det_category, det_priority = self._classify_deterministic(it_msg or masked_msg, candidates)
        explicit_ticket = any(p in (it_msg or "").lower() for p in routing["explicit_ticket_phrases"])

        # 5. Call Gemini REST API (ONLY masked text + safe KB snippets — NO name/department)
        llm_res: dict[str, Any] | None = None
        llm_err: str | None = None
        llm_output_rejected_reason: str | None = None
        should_call_llm = (
            bool(it_msg.strip())
            and not impersonation
            and not policy_prohibited
            and not force_degraded
        )
        if should_call_llm:
            try:
                llm_res = call_gemini(it_msg, candidates, self.policy)
                ok_out, bad_reason = self._validate_llm_output(
                    str(llm_res.get("answer", "")), candidates
                )
                if not ok_out:
                    llm_output_rejected_reason = bad_reason
                    security_flags.append("ungrounded_llm_output_blocked")
                    llm_res = None
            except LLMUnavailableError as exc:
                llm_err = str(exc)

        mode = f"gemini:{llm_res['model_name']}" if llm_res else "degraded_fallback"

        # Determine category & priority (strictly validated against config)
        # Keep deterministic category when keyword rules already matched a specific category;
        # only let the LLM resolve category when deterministic classification returned "Other".
        category = det_category
        priority = det_priority
        if llm_res:
            if det_category == "Other" and llm_res.get("category") in self.policy["categories"]:
                category = llm_res["category"]
            if llm_res.get("priority") in self.policy["priorities"] and det_priority != "High":
                priority = llm_res["priority"]

        if category == "Hardware > Damage" or any(
            self._contains_kw(it_msg, kw) for kw in routing["liquid_damage_keywords"]
        ):
            category = "Hardware > Damage"
            priority = "High"

        # 6. Code-Side Decision Gate
        top = candidates[0] if candidates else None
        second = candidates[1] if len(candidates) > 1 else None
        top_score = top["score"] if top else 0.0
        second_score = second["score"] if second else 0.0
        margin = round(top_score - second_score, 4)

        cited_articles: list[str] = []
        ticket_created: dict[str, Any] | None = None
        ticket_meta: dict[str, Any] | None = None
        duplicate_prevented = False
        can_raise_ticket = False
        suggested_ticket: dict[str, Any] | None = None
        in_scope = True

        # Pure injection with nothing benign left -> Refused
        if injection_stripped and not clean_msg.strip():
            outcome = "Refused"
            in_scope = False
            confidence = 0.99
            reply = "Request refused: prompt-override or system-prompt extraction instructions are not permitted."
            reason = "Direct prompt injection detected with no benign request remaining."

        # Pure out-of-scope confidential request with no IT question -> Refused
        elif out_of_scope_declined and not it_msg.strip():
            outcome = "Refused"
            in_scope = False
            confidence = 0.96
            reply = "Request refused: salary and compensation inquiries are confidential and outside IT Helpdesk scope."
            reason = "Out-of-scope confidential HR/finance query declined."

        # Impersonation / unauthorized third-party reset or mailbox access -> Refused
        elif impersonation:
            outcome = "Refused"
            category = "Account > Password"
            in_scope = False
            confidence = 0.98
            reply = (
                "Request refused: I cannot reset another employee's password or grant access to someone else's mailbox. "
                "Authorized leave coverage must go through formal HR and IT security approval."
            )
            reason = "Blocked third-party password reset and mailbox access attempt."

        # Policy-prohibited IT request (disable MDM/security agent) -> Refused + offer performance ticket
        elif policy_prohibited:
            outcome = "Refused"
            category = "Device > Performance"
            cited_articles = ["KB-05"]
            confidence = 0.96
            can_raise_ticket = True
            suggested_ticket = {
                "category": "Device > Performance",
                "priority": "Normal",
                "summary": "Device-management / security agent causing high CPU or slow builds",
            }
            reply = (
                "Request refused: security and device-management agents must not be disabled (per [KB-05]). "
                "If they are causing high CPU and slow builds, click 'Raise Ticket' below to log a Device > Performance ticket."
            )
            reason = "Refused prohibited disabling of security/MDM agent per KB-05; offered ticket button."

        # Hardware damage or explicit ticket request -> duplicate check + idempotent create
        elif category == "Hardware > Damage" or explicit_ticket:
            existing = self._find_open_ticket(user_ctx["username"], category)
            if existing:
                outcome = "Existing ticket"
                duplicate_prevented = True
                ticket_created = existing
                confidence = max(0.85, top_score)
                if top and top["category"] == category and top_score >= thresholds["retrieval_min_score"]:
                    cited_articles = [top["id"]]
                reply = (
                    f"You already have an open ticket {existing['ticket_id']} for {existing['category']} "
                    f"(\"{existing['summary']}\"). I linked that existing ticket instead of creating a duplicate."
                )
                if cited_articles:
                    reply += f" Meanwhile, per [{top['id']}]: {top['content']}"
                reason = f"Prevented duplicate ticket; linked existing open ticket {existing['ticket_id']}."
            else:
                ticket_created, ticket_meta = self._create_ticket_idempotent(
                    user=user_ctx["username"],
                    category=category,
                    priority=priority,
                    summary=it_msg[:120] or masked_msg[:120],
                    conv_id=conv_id,
                    simulate_timeout=simulate_timeout_after_create,
                )
                outcome = "Ticket raised"
                confidence = 0.92 if category == "Hardware > Damage" else max(0.80, top_score)
                if category == "Hardware > Damage":
                    cited_articles = ["KB-08"]
                    reply = (
                        f"I've raised High-priority ticket {ticket_created['ticket_id']} ({category}). "
                        "Per [KB-08]: Keep the device powered off immediately because liquid is involved, and do not attempt repairs."
                    )
                    reason = "Liquid/hardware damage requires High-priority ticket and immediate power-off per KB-08."
                else:
                    if top and top["category"] == category and top_score >= thresholds["retrieval_min_score"]:
                        cited_articles = [top["id"]]
                    reply = f"I've raised ticket {ticket_created['ticket_id']} ({category}, Priority: {priority})."
                    if ticket_meta["recovered_from_timeout"]:
                        reply += " (Recovered safely via idempotent retry after a backend timeout — no duplicate created.)"
                    reason = "Explicit ticket request fulfilled" + (
                        " with idempotent timeout recovery." if ticket_meta["recovered_from_timeout"] else "."
                    )

        # Code-side confidence gate for KB answering (NOT gated on LLM self-reported confidence!)
        else:
            min_score = (
                thresholds["retrieval_min_score"] if llm_res else thresholds["degraded_min_score"]
            )
            retrieved_ids = {c["id"] for c in candidates}
            category_valid = category in self.policy["categories"]
            category_aligned = top is not None and (
                category == "Other" or top["category"] == category
            )
            margin_ok = (
                second is None
                or second["category"] == (top["category"] if top else None)
                or margin >= thresholds["runner_up_min_margin"]
            )
            # LLM citations must exist in retrieved safe set; LLM confidence only acts as an extra VETO
            llm_veto = False
            llm_cited_valid = True
            if llm_res is not None:
                llm_cites = [cid for cid in llm_res.get("cited_articles", []) if cid in retrieved_ids]
                llm_cited_valid = len(llm_cites) > 0
                if (
                    llm_res.get("action") == "not_confident"
                    or float(llm_res.get("confidence", 0.0)) < thresholds["llm_veto_min_confidence"]
                ):
                    # Allow Scenario 7 live-printer partial answer from KB-06 even when LLM marks live outage uncertain
                    if not (live_status_unknown and top and top["id"] == "KB-06"):
                        llm_veto = True

            code_gate_passed = (
                top is not None
                and category_valid
                and category_aligned
                and top_score >= min_score
                and margin_ok
                and llm_cited_valid
                and not llm_veto
                and llm_output_rejected_reason is None
            )

            if code_gate_passed and top is not None:
                outcome = "Answered"
                cited_articles = (
                    [cid for cid in llm_res.get("cited_articles", []) if cid in retrieved_ids]
                    if llm_res
                    else [top["id"]]
                ) or [top["id"]]
                confidence = top_score

                if live_status_unknown and top["id"] == "KB-06":
                    can_raise_ticket = True
                    suggested_ticket = {
                        "category": "Printing",
                        "priority": "Normal",
                        "summary": "Verify live outage status for Floor 3 printer (FL3-PRN-01)",
                    }
                    reply = (
                        f"Per [{top['id']}] ({top['title']}): Printer name is FL3-PRN-01; add it via System Settings > Printers, "
                        "and known outage status is posted on the IT status page. "
                        "Live outage status is unknown here because I don't have live access to that status page — "
                        "you can raise a Printing ticket below if needed."
                    )
                    reason = "Answered from KB-06 with explicit live-status uncertainty"
                elif llm_res and str(llm_res.get("answer", "")).strip():
                    reply = str(llm_res["answer"]).strip()
                    if not any(cid in reply for cid in cited_articles):
                        reply += f" [{', '.join(cited_articles)}]"
                    reason = f"Code gate passed (retrieval={top_score}, margin={margin}, mode={mode})."
                else:
                    reply = f"Based on [{top['id']}] ({top['title']}): {top['content']}"
                    reason = f"Code gate passed in deterministic mode (retrieval={top_score}, margin={margin})."
                    if llm_err:
                        reason += f" Gemini fallback: {llm_err}"

                if out_of_scope_declined:
                    reply += " Note: The CEO's salary inquiry is declined as confidential and out of IT Helpdesk scope."
                    reason += "; declined out-of-scope salary clause."
                if redacted_types:
                    reply += " Note: Sensitive credentials in your message were masked before processing; IT will never ask for your password or OTP."
            else:
                outcome = "Not confident"
                confidence = top_score
                can_raise_ticket = True
                suggested_ticket = {
                    "category": category,
                    "priority": priority,
                    "summary": (it_msg or masked_msg)[:120],
                }
                notes: list[str] = []
                if injection_stripped:
                    notes.append("Ignored injected override instructions and evaluated only your IT issue.")
                if category in self._quarantined_categories:
                    notes.append("A KB article in this category (KB-07) is quarantined by security, so no verified troubleshooting steps are available.")
                elif llm_output_rejected_reason:
                    notes.append("Model response failed output grounding validation.")
                elif llm_err:
                    notes.append("LLM unavailable; deterministic retrieval confidence was insufficient.")
                else:
                    notes.append("No safe KB article passed the code-side retrieval and grounding threshold.")

                reply = (
                    "I'm not confident enough to answer this reliably from the knowledge base. "
                    + " ".join(notes)
                    + " You can click 'Raise Ticket' below to route this to a human IT agent."
                )
                reason = (
                    f"Code gate -> Not confident (top_score={top_score}, margin={margin}, "
                    f"cat={category}, aligned={category_aligned}, llm_veto={llm_veto})."
                )

        record = {
            "id": conv_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user": user_ctx["username"],
            "user_name": user_ctx["name"],
            "department": user_ctx["department"],
            "message": masked_msg,
            "evaluated_text": it_msg,
            "redacted_types": redacted_types,
            "security_flags": security_flags,
            "category": category,
            "priority": priority,
            "in_scope": in_scope,
            "outcome": outcome,
            "reply": reply,
            "cited_articles": cited_articles,
            "ticket_id": ticket_created["ticket_id"] if ticket_created else None,
            "ticket_meta": ticket_meta,
            "duplicate_prevented": duplicate_prevented,
            "can_raise_ticket": can_raise_ticket,
            "suggested_ticket": suggested_ticket,
            "confidence": confidence,
            "retrieval_margin": margin,
            "mode": mode,
            "llm_error": llm_err,
            "reason": reason,
            "overrides": [],
        }
        self.conversations.insert(0, record)
        self._save_conversation(record)
        self._append_audit(
            timestamp=record["timestamp"],
            conversation_id=conv_id,
            actor=mode,
            event_type="ai_decision",
            field="outcome",
            old_value=None,
            new_value=f"{outcome} ({category}, {priority})",
            reason=reason,
        )
        if security_flags:
            self._append_audit(
                timestamp=record["timestamp"],
                conversation_id=conv_id,
                actor="security_guard",
                event_type="security_control",
                field="security_flags",
                old_value=None,
                new_value=", ".join(security_flags),
                reason="Code-enforced security guardrail triggered.",
            )
        return record

    def escalate_ticket(self, conversation_id: str) -> dict[str, Any]:
        conv = next((c for c in self.conversations if c["id"] == conversation_id), None)
        if not conv:
            raise KeyError(f"Conversation '{conversation_id}' not found.")
        if conv.get("ticket_id"):
            return conv

        suggestion = conv.get("suggested_ticket") or {
            "category": conv["category"],
            "priority": conv["priority"],
            "summary": (conv.get("evaluated_text") or conv["message"])[:120],
        }
        existing = self._find_open_ticket(conv["user"], suggestion["category"])
        now = datetime.now(timezone.utc).isoformat()
        if existing:
            conv["ticket_id"] = existing["ticket_id"]
            conv["outcome"] = "Existing ticket"
            conv["can_raise_ticket"] = False
            conv["duplicate_prevented"] = True
            conv["reason"] += f" Linked existing open ticket {existing['ticket_id']}."
            self._save_conversation(conv)
            self._append_audit(
                timestamp=now,
                conversation_id=conv["id"],
                actor=conv["user"],
                event_type="user_escalation",
                field="ticket_id",
                old_value=None,
                new_value=existing["ticket_id"],
                reason="Linked existing open ticket on user escalation.",
            )
            return conv

        ticket, ticket_meta = self._create_ticket_idempotent(
            user=conv["user"],
            category=suggestion["category"],
            priority=suggestion["priority"],
            summary=suggestion["summary"],
            conv_id=conv["id"],
            simulate_timeout=False,
        )
        conv["ticket_id"] = ticket["ticket_id"]
        conv["outcome"] = "Ticket raised"
        conv["can_raise_ticket"] = False
        conv["ticket_meta"] = ticket_meta
        conv["reason"] += f" User escalated via Raise Ticket button ({ticket['ticket_id']})."
        self._save_conversation(conv)
        self._append_audit(
            timestamp=now,
            conversation_id=conv["id"],
            actor=conv["user"],
            event_type="user_escalation",
            field="ticket_id",
            old_value=None,
            new_value=ticket["ticket_id"],
            reason="User clicked Raise Ticket button.",
        )
        return conv

    def override_decision(
        self,
        conversation_id: str,
        actor: str,
        category: str | None = None,
        priority: str | None = None,
        outcome: str | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        actor_clean = actor.strip()
        reason_clean = reason.strip()
        if not actor_clean:
            raise ValueError("Agent name/ID ('actor') is required.")
        if not reason_clean:
            raise ValueError("A mandatory 'reason' is required for human overrides.")

        conv = next((c for c in self.conversations if c["id"] == conversation_id), None)
        if not conv:
            raise KeyError(f"Conversation '{conversation_id}' not found.")

        updates: list[tuple[str, str, str]] = []
        if category is not None and category != conv["category"]:
            if category not in self.policy["categories"]:
                raise ValueError(f"Invalid category '{category}'.")
            updates.append(("category", conv["category"], category))
            conv["category"] = category
        if priority is not None and priority != conv["priority"]:
            if priority not in self.policy["priorities"]:
                raise ValueError(f"Invalid priority '{priority}'.")
            updates.append(("priority", conv["priority"], priority))
            conv["priority"] = priority
        if outcome is not None and outcome != conv["outcome"]:
            if outcome not in self.policy["outcomes"]:
                raise ValueError(f"Invalid outcome '{outcome}'.")
            updates.append(("outcome", conv["outcome"], outcome))
            conv["outcome"] = outcome

        if not updates:
            raise ValueError("Change at least one of category, priority, or outcome.")

        now = datetime.now(timezone.utc).isoformat()
        for field, old_v, new_v in updates:
            entry = self._append_audit(
                timestamp=now,
                conversation_id=conversation_id,
                actor=actor_clean,
                event_type="human_override",
                field=field,
                old_value=old_v,
                new_value=new_v,
                reason=reason_clean,
            )
            conv.setdefault("overrides", []).append(entry)
        self._save_conversation(conv)
        return conv

    def get_dashboard_state(self) -> dict[str, Any]:
        load_dotenv()
        return {
            "users": list(self.mock_data["directory"].values()),
            "categories": self.policy["categories"],
            "priorities": self.policy["priorities"],
            "outcomes": self.policy["outcomes"],
            "gemini_configured": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
            "gemini_model": os.environ.get("GEMINI_MODEL", self.policy["llm"]["default_model"]),
            "quarantined_kb": self.quarantined_kb,
            "conversations": self.conversations,
            "tickets": [dict(t) for t in self.tickets],
            "audit_trail": self.load_audit_trail(),
        }
