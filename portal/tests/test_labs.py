"""Self-serve lab setup, schema migration, staff view and MCP client labs."""
import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile

TMP = tempfile.mkdtemp()
os.environ.update(PORTAL_DB=os.path.join(TMP, "portal.db"), PORTAL_INSECURE_COOKIES="1", PORTAL_NO_EMAIL="1",
                  PORTAL_BOOTSTRAP_SHA256=hashlib.sha256(b"TESTCODE").hexdigest(), PUBLIC_URL="http://testserver")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app import db  # noqa: E402


def csrf_of(html: str) -> str:
    return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)


def test_migration_preserves_existing_accounts():
    path = os.path.join(tempfile.mkdtemp(), "legacy.db")
    c = sqlite3.connect(path)
    c.executescript("""
    CREATE TABLE accounts (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'employer',
      plan TEXT NOT NULL DEFAULT 'ess',
      notes TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    INSERT INTO accounts(name, notes, created_at)
    VALUES('Existing Co', 'keep this note', '2026-01-01T00:00:00+00:00');
    """)
    c.commit()
    c.close()
    old = db.DB_PATH
    db.DB_PATH = path
    try:
        db.init_db()
        db.init_db()  # second run must stay safe
        with db.ro() as conn:
            row = conn.execute("SELECT name, notes FROM accounts WHERE id=1").fetchone()
            assert row["name"] == "Existing Co" and row["notes"] == "keep this note"
            cols = {r[1] for r in conn.execute("PRAGMA table_info(accounts)")}
            assert "source" in cols and "contact_phone" in cols
            lab_cols = {r[1] for r in conn.execute("PRAGMA table_info(client_labs)")}
            assert {"id", "account_id", "lab_name", "account_number", "created_at"} <= lab_cols
            assert conn.execute("SELECT COUNT(*) FROM client_labs").fetchone()[0] == 0
    finally:
        db.DB_PATH = old


def test_lab_setup_flow():
    with TestClient(app) as staff, TestClient(app) as client, TestClient(app) as other:
        r = staff.get("/portal/labs", follow_redirects=False)
        assert r.status_code == 303 and "/portal/login" in r.headers["location"]

        staff.post("/portal/setup-admin", data=dict(code="test-code", name="Robin Arora", email="robin@x.com",
                                                    password="longpassword1", confirm="longpassword1"))
        page = staff.get("/portal/admin/accounts").text
        r = staff.post("/portal/admin/accounts", data=dict(csrf=csrf_of(page), name="Lab Client Co",
                                                           kind="employer", plan="ess"))
        aid = int(re.search(r"/admin/accounts/(\d+)", str(r.url)).group(1))
        r = staff.post(f"/portal/admin/accounts/{aid}/users",
                       data=dict(csrf=csrf_of(r.text), name="Casey Client", email="casey@x.com"))
        setup_link = re.search(r"/portal/setup/[A-Za-z0-9_-]+", r.text).group(0)
        client.post(setup_link, data=dict(password="caseypassword1", confirm="caseypassword1"))

        # Lab setup is available before the service agreement is signed.
        page = client.get("/portal/labs")
        assert page.status_code == 200 and "Lab setup" in page.text
        assert "Quest Diagnostics" in page.text and "LabCorp / MedTox" in page.text and "CRL" in page.text
        assert "Robin Arora, MD" in page.text and "2828 1st Ave, Suite 204, Huntington, WV 25702" in page.text
        assert "info@assuredmro.com" in page.text
        removed_phone = ("718" + "-213-" + "2964", "718" + "2132964")
        assert all(token not in page.text for token in removed_phone)

        r = client.post("/portal/labs", data=dict(lab_name="Quest Diagnostics", account_number="Q-1001"))
        assert "try that again" in r.text
        r = client.post("/portal/labs", data=dict(csrf=csrf_of(page.text), lab_name="", account_number=""))
        assert r.status_code == 400 and "lab name and the lab account number" in r.text
        r = client.post("/portal/labs", data=dict(csrf=csrf_of(page.text), lab_name="Quest Diagnostics",
                                                  account_number="Q-1001"))
        assert "Lab saved" in r.text and "Quest Diagnostics" in r.text and "Q-1001" in r.text
        r = client.post("/portal/labs", data=dict(csrf=csrf_of(r.text), lab_name="LabCorp",
                                                  account_number="L-2002"))
        assert "LabCorp" in r.text and "L-2002" in r.text

        staff_page = staff.get(f"/portal/admin/accounts/{aid}").text
        assert "Quest Diagnostics" in staff_page and "Q-1001" in staff_page
        assert "LabCorp" in staff_page and "L-2002" in staff_page

        # A second client cannot see or remove the first client's labs.
        page = staff.get("/portal/admin/accounts").text
        r = staff.post("/portal/admin/accounts", data=dict(csrf=csrf_of(page), name="Other Lab Co",
                                                           kind="employer", plan="ess"))
        aid2 = int(re.search(r"/admin/accounts/(\d+)", str(r.url)).group(1))
        r = staff.post(f"/portal/admin/accounts/{aid2}/users",
                       data=dict(csrf=csrf_of(r.text), name="Other Person", email="other@x.com"))
        other_link = re.search(r"/portal/setup/[A-Za-z0-9_-]+", r.text).group(0)
        other.post(other_link, data=dict(password="otherpassword1", confirm="otherpassword1"))
        other_labs = other.get("/portal/labs").text
        assert "Q-1001" not in other_labs and "L-2002" not in other_labs
        assert "No labs saved yet" in other_labs
        stolen = other.post("/portal/labs/1/delete", data=dict(csrf=csrf_of(other_labs)))
        assert "on your account" in stolen.text and "Lab removed" not in stolen.text
        assert "Q-1001" in client.get("/portal/labs").text

        page = client.get("/portal/labs").text
        r = client.post("/portal/labs/1/delete", data=dict(csrf=csrf_of(page)))
        assert "Lab removed" in r.text and "Q-1001" not in r.text and "L-2002" in r.text

        # MCP client view includes saved labs and still has no donor fields.
        r = staff.post("/portal/admin/settings/mcp-key", data=dict(csrf=csrf_of(staff.get("/portal/admin/settings").text)))
        key = re.search(r'<code id="k"[^>]*>([^<]+)</code>', r.text).group(1)
        mcp = TestClient(app)
        detail = mcp.post("/portal/mcp", headers={"Authorization": f"Bearer {key}"},
                          json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                "params": {"name": "get_client", "arguments": {"client": "Lab Client Co"}}})
        body = json.loads(detail.json()["result"]["content"][0]["text"])
        assert body["labs"] == [{"lab_name": "LabCorp", "account_number": "L-2002"}]
        dumped = json.dumps(body)
        assert "donor" not in dumped.lower()


if __name__ == "__main__":
    test_migration_preserves_existing_accounts()
    test_lab_setup_flow()
    print("lab tests passed")
