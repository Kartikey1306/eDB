"""SQL API routes for eDB."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from edb.api.dependencies import (
    AppState,
    get_app_state,
    require_permission,
)
from edb.auth.models import Permission

router = APIRouter()

# eDB keeps its users, token blacklist and audit log in ``_edb_*`` tables inside
# the same SQLite database as user data (``edb.auth.users``,
# ``edb.auth.token_blacklist``, ``edb.security.audit``). Only an admin may reach
# them through this router: anyone else could read password hashes, give
# themselves the admin role or rewrite the audit log.
INTERNAL_TABLE_PREFIX = "_edb_"
# ``_edb_`` at the start of a word: an identifier (bare, quoted, bracketed,
# backticked or schema-qualified) or string literal that begins with the
# prefix. ``my_edb_notes`` or ``is_edb_flag`` do not match.
_INTERNAL_NAME_RE = re.compile(r"(?<![\w$])_edb_", re.IGNORECASE)


def _forbid_internal() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="eDB internal tables can only be accessed by an admin",
    )


class _InternalTableAuthorizer:
    """SQLite authorizer that refuses ``_edb_*`` tables and ``writable_schema``.

    SQLite reports every table a statement touches, however the name is spelled
    (case, quotes, ``main.`` prefix, a subquery hidden in a column or WHERE key),
    so this is the main check. It does not see the body of a CREATE TRIGGER or
    CREATE VIEW, which runs later with no authorizer; ``execute_sql`` therefore
    also refuses non-admin SQL whose text names an ``_edb_`` object, and
    ``writable_schema`` is refused so stored schema text cannot be edited.
    """

    def __init__(self) -> None:
        self.denied = False

    def __call__(
        self,
        action: int,
        arg1: str | None,
        arg2: str | None,
        db_name: str | None,
        trigger: str | None,
    ) -> int:
        if action == sqlite3.SQLITE_PRAGMA and (arg1 or "").lower() == "writable_schema":
            self.denied = True
            return sqlite3.SQLITE_DENY
        for arg in (arg1, arg2):
            if arg and arg.lower().startswith(INTERNAL_TABLE_PREFIX):
                self.denied = True
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK


@contextmanager
def _internal_tables_guard(state: AppState, user: dict[str, Any]) -> Iterator[None]:
    """Run the enclosed database call with ``_edb_*`` tables blocked for non-admins.

    Wrap only the user's own query: the audit log write that follows must run
    without the authorizer, because it writes to ``_edb_audit_log`` itself.
    """
    if state.rbac.has_permission(user.get("role", ""), Permission.ADMIN_USERS):
        yield
        return
    authorizer = _InternalTableAuthorizer()
    conn = state.database.engine.conn
    conn.set_authorizer(authorizer)
    try:
        yield
    except sqlite3.DatabaseError as e:
        if authorizer.denied:
            raise _forbid_internal() from e
        raise
    finally:
        conn.set_authorizer(None)


class SQLExecuteRequest(BaseModel):
    sql: str
    params: list[Any] | None = None


class CreateTableRequest(BaseModel):
    name: str
    columns: list[dict[str, Any]]


class InsertRequest(BaseModel):
    data: dict[str, Any]


class UpdateRequest(BaseModel):
    data: dict[str, Any]
    where: dict[str, Any]


class DeleteRequest(BaseModel):
    where: dict[str, Any]


class SelectRequest(BaseModel):
    columns: list[str] | None = None
    where: dict[str, Any] | None = None
    order_by: str | None = None
    limit: int | None = None
    offset: int | None = None


@router.post("/execute")
def execute_sql(
    request: SQLExecuteRequest,
    state: Annotated[AppState, Depends(get_app_state)],
    user: Annotated[dict[str, Any], Depends(require_permission(Permission.DB_WRITE))],
) -> dict[str, Any]:
    """Execute raw SQL (requires write permission)."""
    warnings = state.validator.validate_query_input({"sql": request.sql})
    if warnings:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=warnings)

    is_admin = state.rbac.has_permission(user.get("role", ""), Permission.ADMIN_USERS)
    if not is_admin and _INTERNAL_NAME_RE.search(request.sql):
        raise _forbid_internal()

    try:
        params = tuple(request.params) if request.params else ()
        with _internal_tables_guard(state, user):
            result = state.database.sql.execute_raw(request.sql, params)
        state.audit.log(
            event_type="query",
            action="sql_execute",
            user_id=user.get("sub"),
            username=user.get("username"),
            details={"sql": request.sql[:200]},
        )
        # QueryResult is a plain dataclass (not pydantic), so serialize
        # with dataclasses.asdict.
        return cast(dict[str, Any], asdict(result))
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e


@router.post("/tables")
def create_table(
    request: CreateTableRequest,
    state: Annotated[AppState, Depends(get_app_state)],
    user: Annotated[dict[str, Any], Depends(require_permission(Permission.DB_CREATE_TABLE))],
) -> dict[str, str]:
    """Create a new SQL table."""
    from edb.core.models import ColumnDefinition, TableSchema

    try:
        columns = [ColumnDefinition(**col) for col in request.columns]
        schema = TableSchema(name=request.name, columns=columns)
        with _internal_tables_guard(state, user):
            state.database.sql.create_table(schema)
        state.audit.log(
            event_type="schema",
            action="table_created",
            user_id=user.get("sub"),
            details={"table": request.name},
        )
        return {"message": f"Table '{request.name}' created"}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e


@router.get("/tables")
def list_tables(
    state: Annotated[AppState, Depends(get_app_state)],
    user: Annotated[dict[str, Any], Depends(require_permission(Permission.DB_READ))],
) -> dict[str, list[str]]:
    """List all SQL tables."""
    tables = state.database.sql.list_tables()
    return {"tables": tables}


@router.get("/tables/{table_name}")
def get_table_data(
    table_name: str,
    state: Annotated[AppState, Depends(get_app_state)],
    user: Annotated[dict[str, Any], Depends(require_permission(Permission.DB_READ))],
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """Get data from a table."""
    try:
        with _internal_tables_guard(state, user):
            result = state.database.sql.select(table_name, limit=limit, offset=offset)
        # select() always returns QueryResult; no hasattr fallback needed.
        return {"columns": result.columns, "rows": result.rows, "row_count": len(result.rows)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e


@router.post("/tables/{table_name}/select")
def select_from_table(
    table_name: str,
    request: SelectRequest,
    state: Annotated[AppState, Depends(get_app_state)],
    user: Annotated[dict[str, Any], Depends(require_permission(Permission.DB_READ))],
) -> dict[str, Any]:
    """Select rows from a table with filtering."""
    try:
        with _internal_tables_guard(state, user):
            result = state.database.sql.select(
                table=table_name,
                columns=request.columns,
                where=request.where,
                order_by=request.order_by,
                limit=request.limit,
                offset=request.offset,
            )
        return {"columns": result.columns, "rows": result.rows, "row_count": len(result.rows)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e


@router.post("/tables/{table_name}/insert")
def insert_into_table(
    table_name: str,
    request: InsertRequest,
    state: Annotated[AppState, Depends(get_app_state)],
    user: Annotated[dict[str, Any], Depends(require_permission(Permission.DB_WRITE))],
) -> dict[str, Any]:
    """Insert a row into a table."""
    try:
        with _internal_tables_guard(state, user):
            result = state.database.sql.insert(table_name, request.data)
        state.audit.log(
            event_type="query",
            action="sql_insert",
            user_id=user.get("sub"),
            details={"table": table_name},
        )
        return {"last_row_id": result.last_row_id, "affected_rows": 1}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e


@router.put("/tables/{table_name}/update")
def update_table(
    table_name: str,
    request: UpdateRequest,
    state: Annotated[AppState, Depends(get_app_state)],
    user: Annotated[dict[str, Any], Depends(require_permission(Permission.DB_WRITE))],
) -> dict[str, Any]:
    """Update rows in a table."""
    try:
        with _internal_tables_guard(state, user):
            result = state.database.sql.update(table_name, request.data, request.where)
        state.audit.log(
            event_type="query",
            action="sql_update",
            user_id=user.get("sub"),
            details={"table": table_name},
        )
        return {"affected_rows": result.affected_rows}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e


@router.delete("/tables/{table_name}/delete")
def delete_from_table(
    table_name: str,
    request: DeleteRequest,
    state: Annotated[AppState, Depends(get_app_state)],
    user: Annotated[dict[str, Any], Depends(require_permission(Permission.DB_DELETE))],
) -> dict[str, Any]:
    """Delete rows from a table."""
    try:
        with _internal_tables_guard(state, user):
            result = state.database.sql.delete(table_name, request.where)
        state.audit.log(
            event_type="query",
            action="sql_delete",
            user_id=user.get("sub"),
            details={"table": table_name},
        )
        return {"affected_rows": result.affected_rows}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)) from e

