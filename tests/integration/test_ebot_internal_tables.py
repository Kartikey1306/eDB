"""POST /ebot/query must not return eDB's own tables to a non-admin.

``ebot:query`` is granted to every role, so before this fix a read_only user
could send "show all from _edb_users" and get every password hash back.
"""

PASSWORD = "Reader@12345678!"


def test_reader_cannot_read_users_table_through_ebot(app_client, admin_token):
    assert (
        app_client.post(
            "/auth/register", json={"username": "reader", "password": PASSWORD}
        ).status_code
        == 201
    )
    token = app_client.post(
        "/auth/login", json={"username": "reader", "password": PASSWORD}
    ).json()["access_token"]
    resp = app_client.post(
        "/ebot/query",
        json={"text": "show all from _edb_users"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "$2b$" not in resp.text
    assert body["success"] is False
    assert body["error"] == "Permission denied: eDB internal tables require the admin role"


def test_admin_can_still_query_users_table_through_ebot(app_client, admin_token):
    resp = app_client.post(
        "/ebot/query",
        json={"text": "show all from _edb_users"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["result"]["success"] is True


def test_list_tables_does_not_show_internal_tables(app_client, admin_token):
    resp = app_client.post(
        "/ebot/query",
        json={"text": "list tables"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp.status_code == 200
    names = [row["name"] for row in resp.json()["result"]["data"] or []]
    assert not any(name.startswith("_") for name in names)
