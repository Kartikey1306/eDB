"""The SQL API must not let a non-admin read or change eDB's own tables.

The users, token-blacklist and audit-log tables (``_edb_*``) live in the same
SQLite database as user data. Before this fix a ``read_write`` user could read
every password hash through ``POST /sql/execute`` and make itself admin with a
single UPDATE, and any user could pull a hash through a subquery placed in the
column list of ``POST /sql/tables/{table}/select``.
"""

import pytest

PASSWORD = "Writer@12345678!"
TRIGGER = (
    "CREATE TRIGGER t AFTER INSERT ON notes BEGIN "
    "UPDATE _edb_users SET role = 'admin' WHERE username = 'writer'; END"
)
HASH_SUBQUERY = "(SELECT password_hash FROM _edb_users LIMIT 1) AS h"

# (method, path, json body) -- every one must be refused for a read_write user.
REFUSED = [
    ("POST", "/sql/execute", {"sql": "SELECT username, password_hash FROM _edb_users"}),
    ("POST", "/sql/execute", {"sql": "select * from _EDB_USERS"}),
    ("POST", "/sql/execute", {"sql": 'SELECT * FROM "_edb_users"'}),
    ("POST", "/sql/execute", {"sql": "SELECT * FROM main._edb_users"}),
    ("POST", "/sql/execute", {"sql": "SELECT * FROM [_edb_users]"}),
    ("POST", "/sql/execute", {"sql": "SELECT * FROM `_edb_users`"}),
    # The name is computed, so only the SQLite authorizer can catch it.
    (
        "POST",
        "/sql/execute",
        {"sql": "SELECT * FROM pragma_table_info(char(95,101,100,98,95)||'users')"},
    ),
    ("POST", "/sql/execute", {"sql": "SELECT * FROM _edb_audit_log"}),
    ("POST", "/sql/execute", {"sql": "SELECT * FROM _edb_token_blacklist"}),
    (
        "POST",
        "/sql/execute",
        {"sql": "UPDATE _edb_users SET role = 'admin' WHERE username = 'writer'"},
    ),
    ("POST", "/sql/execute", {"sql": "DELETE FROM _edb_audit_log"}),
    ("POST", "/sql/execute", {"sql": TRIGGER}),
    ("POST", "/sql/execute", {"sql": "PRAGMA writable_schema = ON"}),
    ("GET", "/sql/tables/_edb_users", None),
    ("POST", "/sql/tables/_edb_users/select", {}),
    ("POST", "/sql/tables/notes/select", {"columns": [HASH_SUBQUERY]}),
    (
        "POST",
        "/sql/tables/notes/select",
        {"where": {f"x = 'a' OR {HASH_SUBQUERY[:-5]} IS NOT NULL OR x": 1}},
    ),
    (
        "PUT",
        "/sql/tables/_edb_users/update",
        {"data": {"role": "admin"}, "where": {"username": "writer"}},
    ),
    ("DELETE", "/sql/tables/_edb_audit_log/delete", {"where": {"id": 1}}),
    ("POST", "/sql/tables/_edb_users/insert", {"data": {"id": "x", "username": "evil"}}),
    (
        "POST",
        "/sql/tables",
        {"name": "_edb_token_blacklist", "columns": [{"name": "jti", "col_type": "TEXT"}]},
    ),
]
# The read routes need only db:read, so a read_only user must be refused there too.
READ_ROUTES = [case for case in REFUSED if case[0] == "GET" or case[1].endswith("/select")]
CASES = [("writer", *case) for case in REFUSED] + [("reader", *case) for case in READ_ROUTES]


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def _login(app_client, username):
    resp = app_client.post("/auth/login", json={"username": username, "password": PASSWORD})
    return _auth(resp.json()["access_token"])


@pytest.fixture
def h(admin_token, app_client):
    """Admin headers; also creates a ``notes`` table with one row."""
    headers = _auth(admin_token)
    app_client.post("/sql/execute", json={"sql": "CREATE TABLE notes (x TEXT)"}, headers=headers)
    app_client.post("/sql/execute", json={"sql": "INSERT INTO notes VALUES ('a')"}, headers=headers)
    return headers


@pytest.fixture
def users(app_client, h):
    """Headers for a ``read_write`` user ("writer") and a ``read_only`` user ("reader")."""
    ids = {}
    for name in ("writer", "reader"):
        resp = app_client.post("/auth/register", json={"username": name, "password": PASSWORD})
        assert resp.status_code == 201
        ids[name] = resp.json()["id"]
    resp = app_client.put(
        f"/admin/users/{ids['writer']}/role", json={"role": "read_write"}, headers=h
    )
    assert resp.status_code == 200
    return {"writer": _login(app_client, "writer"), "reader": _login(app_client, "reader")}


def _roles(app_client, h):
    return {u["username"]: u["role"] for u in app_client.get("/admin/users", headers=h).json()}


@pytest.mark.parametrize(("who", "method", "path", "body"), CASES)
def test_non_admin_cannot_reach_internal_tables(app_client, h, users, who, method, path, body):
    resp = app_client.request(method, path, json=body, headers=users[who])
    assert resp.status_code == 403, resp.text
    assert "$2b$" not in resp.text
    app_client.post("/sql/tables/notes/insert", json={"data": {"x": "b"}}, headers=h)
    assert _roles(app_client, h) == {
        "admin": "admin",
        "writer": "read_write",
        "reader": "read_only",
    }
    assert app_client.get("/admin/audit/verify", headers=h).json()["valid"] is True


def test_writer_still_uses_its_own_tables(app_client, h, users):
    # Names that merely contain "_edb_" inside a word are ordinary user names.
    for sql in (
        "CREATE TABLE mine (x TEXT)",
        "INSERT INTO mine (x) VALUES ('hello')",
        "CREATE TABLE my_edb_notes (x TEXT, is_edb_flag INTEGER)",
        "INSERT INTO my_edb_notes (x, is_edb_flag) VALUES ('kept', 1)",
    ):
        resp = app_client.post("/sql/execute", json={"sql": sql}, headers=users["writer"])
        assert resp.status_code == 200, (sql, resp.text)
    resp = app_client.post(
        "/sql/tables/mine/select", json={"columns": ["x"]}, headers=users["reader"]
    )
    assert resp.status_code == 200 and resp.json()["rows"] == [{"x": "hello"}]
    resp = app_client.post(
        "/sql/execute",
        json={"sql": "SELECT x, is_edb_flag FROM my_edb_notes"},
        headers=users["writer"],
    )
    assert resp.status_code == 200 and resp.json()["rows"] == [{"x": "kept", "is_edb_flag": 1}]
    resp = app_client.post(
        "/sql/tables/my_edb_notes/select",
        json={"columns": ["is_edb_flag"]},
        headers=users["reader"],
    )
    assert resp.status_code == 200 and resp.json()["rows"] == [{"is_edb_flag": 1}]


def test_admin_keeps_raw_access(app_client, h):
    resp = app_client.post(
        "/sql/execute", json={"sql": "SELECT username FROM _edb_users"}, headers=h
    )
    assert resp.status_code == 200 and {"username": "admin"} in resp.json()["rows"]
