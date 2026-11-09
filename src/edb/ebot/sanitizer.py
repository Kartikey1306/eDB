"""Prompt sanitizer for ebot queries.

Validates translated queries and detects prompt injection attempts.
"""

from __future__ import annotations

import re
from typing import Any

from edb.auth.models import Permission
from edb.auth.rbac import RBACManager
from edb.ebot.models import TranslationResult
from edb.security.input_validation import InputValidator

# eDB keeps its users, token blacklist and audit log in ``_edb_*`` tables in
# the same database the query planner reads and writes. ``ebot:query`` is
# granted to every role, so a translated query must not reach those tables
# unless the caller is an admin.
INTERNAL_TABLE_PREFIX = "_edb_"
# ``_edb_`` at the start of a word, so ``my_edb_notes`` is not refused.
_INTERNAL_NAME_RE = re.compile(r"(?<![\w$])_edb_", re.IGNORECASE)
_RBAC = RBACManager()


def _mentions_internal_table(value: Any) -> bool:
    if isinstance(value, str):
        return _INTERNAL_NAME_RE.search(value) is not None
    if isinstance(value, dict):
        return any(
            _mentions_internal_table(k) or _mentions_internal_table(v) for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_mentions_internal_table(v) for v in value)
    return False


class PromptSanitizer:
    """Sanitizes and validates ebot natural language queries and their translations."""

    def __init__(self) -> None:
        self._validator = InputValidator()

    def sanitize_input(self, text: str) -> tuple[str, list[str]]:
        """Sanitize user input text.

        Returns (sanitized_text, warnings).
        """
        warnings: list[str] = []

        if self._validator.check_prompt_injection(text):
            warnings.append("Potential prompt injection detected")

        if self._validator.check_sql_injection(text):
            warnings.append("Potential SQL injection in natural language query")

        sanitized = self._validator.sanitize_string(text, max_length=2000)
        return sanitized, warnings

    def validate_translation(
        self, result: TranslationResult, user_role: str = "read_only"
    ) -> TranslationResult:
        """Validate a translated query before execution.

        Checks for injection and enforces role-based restrictions.
        """
        if result.error or result.translated_query is None:
            return result

        query = result.translated_query
        warnings = self._validator.validate_query_input(query)
        if warnings:
            return TranslationResult(
                original_text=result.original_text,
                error=f"Unsafe translated query: {'; '.join(warnings)}",
            )

        is_admin = _RBAC.has_permission(user_role, Permission.ADMIN_USERS)
        if not is_admin and _mentions_internal_table(query):
            return TranslationResult(
                original_text=result.original_text,
                error="Permission denied: eDB internal tables require the admin role",
            )

        action = query.get("action", "")
        write_actions = {"insert", "update", "delete", "drop_table", "set", "create_table"}
        can_write = _RBAC.has_permission(user_role, Permission.DB_WRITE)
        if action in write_actions and not can_write:
            return TranslationResult(
                original_text=result.original_text,
                error=f"Permission denied: '{action}' requires write access",
            )
        # Raw SQL can do anything; without write access only a SELECT may run.
        raw_sql = str(query.get("raw_sql") or "")
        if action == "raw" and not can_write and not raw_sql.lstrip().lower().startswith("select"):
            return TranslationResult(
                original_text=result.original_text,
                error="Permission denied: raw SQL other than SELECT requires write access",
            )

        return result
