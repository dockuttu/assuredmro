"""One-click sign-in for the Grok connector: discovery, registration, consent, PKCE, refresh, revoke."""
import base64
import hashlib
import os
import re
import secrets
import sys
import tempfile
from urllib.parse import parse_qs, urlparse

TMP = tempfile.mkdtemp()
os.environ.update(PORTAL_DB=os.path.join(TMP, "portal.db"), PORTAL_INSECURE_COOKIES="1", PORTAL_NO_EMAIL="1",
                  PORTAL_BOOTSTRAP_SHA256=hashlib.sha256(b"TESTCODE").hexdigest(), PUBLIC_URL="http://testserver")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402

REDIRECT = "https://bot.example/mcp/oauth/callback"


def csrf_of(html):
    return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)


def test_oauth_flow():
    with TestClient(app) as staff, TestClient(app) as bot:
        staff.post("/portal/setup-admin", data=dict(code="test-code", name="Staff One", email="staff@example.test",
                                                    password="longpassword1", confirm="longpassword1"))
        # 401 points to the protected-resource document, which points to the sign-in server
        r = bot.post("/portal/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r.status_code == 401 and "resource_metadata=" in r.headers["www-authenticate"]
        prm = bot.get("/.well-known/oauth-protected-resource/portal/mcp").json()
        assert prm["resource"].endswith("/portal/mcp")
        asm = bot.get("/.well-known/oauth-authorization-server/portal").json()
        assert asm["code_challenge_methods_supported"] == ["S256"] and asm["registration_endpoint"].endswith("/oauth/register")

        # dynamic registration; bad redirect refused
        assert bot.post("/portal/oauth/register", json={"redirect_uris": ["http://evil.example/cb"]}).status_code == 400
        reg = bot.post("/portal/oauth/register", json={"client_name": "Grok Bot", "redirect_uris": [REDIRECT]})
        assert reg.status_code == 201
        cid = reg.json()["client_id"]

        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        q = dict(response_type="code", client_id=cid, redirect_uri=REDIRECT, code_challenge=challenge,
                 code_challenge_method="S256", state="xyz", scope="mro.read")
        # a wrong redirect is refused outright
        assert staff.get("/portal/oauth/authorize", params=dict(q, redirect_uri="https://other.example/cb")).status_code == 400
        # signed-out people go to the sign-in page first
        assert "/portal/login" in bot.get("/portal/oauth/authorize", params=q, follow_redirects=False).headers["location"]
        page = staff.get("/portal/oauth/authorize", params=q)
        assert "Connect Grok Bot?" in page.text and "can't</b> see donor" in page.text
        form = dict(csrf=csrf_of(page.text), client_id=cid, redirect_uri=REDIRECT, code_challenge=challenge, state="xyz")
        r = staff.post("/portal/oauth/authorize", data=dict(form, allow="1"), follow_redirects=False)
        loc = urlparse(r.headers["location"])
        assert loc.netloc == "bot.example"
        params = parse_qs(loc.query)
        code = params["code"][0]
        assert params["state"] == ["xyz"]

        # wrong verifier fails and burns the code
        bad = bot.post("/portal/oauth/token", data=dict(grant_type="authorization_code", code=code, client_id=cid,
                                                        redirect_uri=REDIRECT, code_verifier="nope"))
        assert bad.status_code == 400
        # fresh code, right verifier
        page = staff.get("/portal/oauth/authorize", params=q)
        r = staff.post("/portal/oauth/authorize", data=dict(form, csrf=csrf_of(page.text), allow="1"), follow_redirects=False)
        code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
        tok = bot.post("/portal/oauth/token", data=dict(grant_type="authorization_code", code=code, client_id=cid,
                                                        redirect_uri=REDIRECT, code_verifier=verifier),
                       headers={"origin": "https://bot.example"}).json()
        assert tok["token_type"] == "Bearer" and tok["refresh_token"]
        # the code can't be used twice
        again = bot.post("/portal/oauth/token", data=dict(grant_type="authorization_code", code=code, client_id=cid,
                                                          redirect_uri=REDIRECT, code_verifier=verifier))
        assert again.status_code == 400

        h = {"Authorization": f"Bearer {tok['access_token']}"}
        r = bot.post("/portal/mcp", headers=h, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert r.status_code == 200 and r.json()["result"]["tools"]

        # refresh rotates the refresh token
        new = bot.post("/portal/oauth/token", data=dict(grant_type="refresh_token", refresh_token=tok["refresh_token"],
                                                        client_id=cid)).json()
        assert new["access_token"] != tok["access_token"]
        assert bot.post("/portal/oauth/token", data=dict(grant_type="refresh_token", refresh_token=tok["refresh_token"],
                                                         client_id=cid)).status_code == 400

        # settings shows the connected app; disconnecting locks it out
        settings = staff.get("/portal/admin/settings").text
        assert "Connected apps" in settings and "Grok Bot" in settings
        staff.post("/portal/admin/settings/oauth-revoke", data=dict(csrf=csrf_of(settings)))
        r = bot.post("/portal/mcp", headers={"Authorization": f"Bearer {new['access_token']}"},
                     json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert r.status_code == 401

        # "Don't allow" sends the app an access_denied error
        page = staff.get("/portal/oauth/authorize", params=q)
        r = staff.post("/portal/oauth/authorize", data=dict(form, csrf=csrf_of(page.text)), follow_redirects=False)
        assert "error=access_denied" in r.headers["location"]


if __name__ == "__main__":
    test_oauth_flow()
    print("oauth tests passed")
