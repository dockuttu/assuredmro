"""Spruce fax alerts: signed webhook in, email alert out, no fax content."""
import base64, hashlib, hmac, json, os, re, sys, tempfile
TMP = tempfile.mkdtemp()
os.environ.update(PORTAL_DB=os.path.join(TMP, "portal.db"), PORTAL_INSECURE_COOKIES="1", PORTAL_NO_EMAIL="1",
                  PORTAL_BOOTSTRAP_SHA256=hashlib.sha256(b"TESTCODE").hexdigest(), PUBLIC_URL="http://testserver")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient  # noqa: E402
import app.main as m  # noqa: E402
from app import mailer  # noqa: E402


def csrf_of(html):
    return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)


def signed(secret, body):
    return {"X-Spruce-Signature": base64.b64encode(hmac.new(secret.encode(), body, hashlib.sha256).digest()).decode(),
            "Content-Type": "application/json"}


def test_spruce_auth_order():
    assert m._spruce_auth_headers(" sek ") == ["Bearer sek"]
    pair = base64.b64encode(b"aid_x:sek").decode()
    assert m._spruce_auth_headers("Bearer sek", "aid_x") == ["Bearer sek", f"Bearer {pair}", f"Basic {pair}"]


def test_spruce():
    with TestClient(m.app) as staff, TestClient(m.app) as spruce:
        staff.post("/portal/setup-admin", data=dict(code="test-code", name="Staff One", email="staff@example.test",
                                                    password="longpassword1", confirm="longpassword1"))
        assert spruce.post("/portal/hooks/spruce", content=b"{}").status_code == 404   # not set up yet
        seen = {}
        def fake(token, url, access_id=""):
            seen.update(token=token, url=url)
            return {"endpoint": {"id": "we_1", "signingSecrets": [{"id": "ss_1", "value": "s3cr3t"}]}}
        real = m._spruce_create_endpoint
        m._spruce_create_endpoint = fake
        try:
            page = staff.get("/portal/admin/settings").text
            r = staff.post("/portal/admin/settings/spruce", data=dict(csrf=csrf_of(page), spruce_token="tok_abc",
                                                                       fax_alert_emails="alerts@example.test"))
        finally:
            m._spruce_create_endpoint = real
        assert "Fax alerts are on" in r.text and seen["url"].endswith("/portal/hooks/spruce")
        assert "tok_abc" not in json.dumps(m._settings())          # token is not stored
        fax = json.dumps({"type": "conversationItem.created", "data": {"object": {
            "object": "conversationItem", "direction": "inbound", "author": {"displayName": "(866) 218-7823"},
            "pages": [1, 2], "text": "SECRET RESULT TEXT", "conversation": {"type": "fax"}}}}).encode()
        assert spruce.post("/portal/hooks/spruce", content=fax, headers={"X-Spruce-Signature": "bad"}).status_code == 401
        mailer.SENT_IN_TESTS.clear()
        assert spruce.post("/portal/hooks/spruce", content=fax, headers=signed("s3cr3t", fax)).status_code == 200
        sent = [e for e in mailer.SENT_IN_TESTS if e["what"] == "fax_alert"]
        assert len(sent) == 1 and sent[0]["to"] == ["alerts@example.test"]
        assert "(866) 218-7823" in sent[0]["subject"] and "Pages: 2" in sent[0]["body"] and "SECRET" not in sent[0]["body"]
        # texts, calls and outbound faxes don't alert
        mailer.SENT_IN_TESTS.clear()
        for obj in ({"direction": "inbound", "conversation": {"type": "phone"}},
                    {"direction": "outbound", "conversation": {"type": "fax"}}):
            b = json.dumps({"type": "conversationItem.created", "data": {"object": obj}}).encode()
            assert spruce.post("/portal/hooks/spruce", content=b, headers=signed("s3cr3t", b)).status_code == 200
        assert not [e for e in mailer.SENT_IN_TESTS if e["what"] == "fax_alert"]


if __name__ == "__main__":
    test_spruce_auth_order()
    test_spruce()
    print("spruce tests passed")
