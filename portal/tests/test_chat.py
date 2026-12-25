"""Website chat qualifier, lead capture, and public landing-page checks."""
import hashlib
import os
import sys
import tempfile
from pathlib import Path

TMP = tempfile.mkdtemp()
os.environ.update(PORTAL_DB=os.path.join(TMP, "portal.db"), PORTAL_INSECURE_COOKIES="1", PORTAL_NO_EMAIL="1",
                  PORTAL_BOOTSTRAP_SHA256=hashlib.sha256(b"TESTCODE").hexdigest(), PUBLIC_URL="http://testserver")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app, CHAT_SYSTEM  # noqa: E402
from app import mailer  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "site"
PORTAL = ROOT / "portal"
REMOVED_PHONE = ("718" + "-213-" + "2964", "718" + "2132964")
PAGES = {
    "switch-mro": "How to switch your MRO without disrupting drug testing",
    "mro-pricing-explained": "MRO pricing explained",
    "fmcsa-clearinghouse-mro": "FMCSA Clearinghouse MRO reporting",
    "non-dot-testing-guide": "Non-DOT drug testing and policy-based MRO review",
    "west-virginia-mro-services": "West Virginia MRO services from our Huntington office",
    "ohio-mro-services": "Ohio MRO services from our nearby Huntington, WV office",
    "kentucky-mro-services": "Kentucky MRO services from our Tri-State Huntington, WV base",
    "switch-mro/quest-diagnostics": "Keep your Quest Diagnostics account when you switch MROs",
    "switch-mro/labcorp": "Keep your Labcorp account when you switch MROs",
    "switch-mro/medtox": "Keep your MedTox account when you switch MROs",
    "switch-mro/crl": "Keep your CRL account when you switch MROs",
}


def test_chat_system_qualifies_and_guards_privacy():
    text = CHAT_SYSTEM.lower()
    assert "employer" in text and "c/tpa" in text and "lab / collection site" in text
    assert "how many drug test results" in text
    assert "never invent discounts" in text or "never invent" in text
    assert "/portal/signup" in CHAT_SYSTEM
    assert all(token not in CHAT_SYSTEM for token in REMOVED_PHONE)
    assert "donor names" in text and "drug test results" in text
    assert "$49" in CHAT_SYSTEM and "$149" in CHAT_SYSTEM and "$199" in CHAT_SYSTEM
    assert "$919" in CHAT_SYSTEM and "$999" in CHAT_SYSTEM
    assert "$35" in CHAT_SYSTEM and "$95" in CHAT_SYSTEM and "$75" in CHAT_SYSTEM
    assert "$150" in CHAT_SYSTEM and "$350" in CHAT_SYSTEM


def test_chat_lead_captures_org_and_volume():
    with TestClient(app) as visitor:
        mailer.SENT_IN_TESTS.clear()
        r = visitor.post("/portal/chat/lead", json={
            "name": "Alex Kim", "company": "Kim Logistics", "email": "alex@kim.example",
            "org_type": "C/TPA", "volume": "40", "message": "Need a plan recommendation",
            "transcript": [{"role": "user", "content": "I'm a C/TPA"}],
        })
        assert r.json()["ok"]
        sent = [e for e in mailer.SENT_IN_TESTS if e["what"] == "chat_lead"][0]
        assert "C/TPA" in sent["body"] and "40" in sent["body"]
        assert "Kim Logistics" in sent["body"]


def test_chat_widget_has_chips_and_privacy_copy():
    js = (SITE / "assets" / "chat.js").read_text(encoding="utf-8")
    for chip in ("I'm a C/TPA", "Employer MRO pricing", "How to switch MROs", "Talk to Dr. Arora"):
        assert chip in js
    assert "never enter donor names or specific drug test results" in js.lower()
    assert "org_type" in js and "volume" in js
    assert "/portal/signup" in js and "mailto:info@assuredmro.com" in js
    assert all(token not in js for token in REMOVED_PHONE)


def test_seo_landing_pages_and_sitemap():
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    home = (SITE / "index.html").read_text(encoding="utf-8")
    pricing = (SITE / "pricing" / "index.html").read_text(encoding="utf-8")
    for slug, heading in PAGES.items():
        html = (SITE / slug / "index.html").read_text(encoding="utf-8")
        assert heading.lower() in html.lower()
        assert all(token not in html for token in REMOVED_PHONE)
        assert "mailto:info@assuredmro.com" in html
        assert "/portal/signup" in html
        assert 'application/ld+json' in html
        assert "FAQPage" in html and "MedicalBusiness" in html and '"Service"' in html
        assert f"https://assuredmro.com/{slug}/" in sitemap
        if slug in {"switch-mro", "mro-pricing-explained", "fmcsa-clearinghouse-mro", "non-dot-testing-guide",
                    "west-virginia-mro-services", "ohio-mro-services", "kentucky-mro-services"}:
            assert f"/{slug}/" in home
        assert "donor name" not in html.lower() or "do not send donor" in html.lower() or "please do not send donor" in html.lower()
        assert "2828 1st Ave, Suite 204" in html
        assert "telephone" not in html.lower()
    assert "2026-12-25" in sitemap
    assert "/mro-pricing-explained/" in pricing
    switch = (SITE / "switch-mro" / "index.html").read_text(encoding="utf-8")
    assert "Robin Arora, MD" in switch and "no setup fee" in switch.lower()
    for lab in ("quest-diagnostics", "labcorp", "medtox", "crl"):
        assert f"/switch-mro/{lab}/" in switch
        lab_html = (SITE / "switch-mro" / lab / "index.html").read_text(encoding="utf-8")
        assert "/portal/labs" in lab_html and "/portal/signup" in lab_html
        assert "/switch-mro/" in lab_html and "/mro-pricing-explained/" in lab_html
    price = (SITE / "mro-pricing-explained" / "index.html").read_text(encoding="utf-8")
    for token in ("$49", "$149", "$199", "$919", "$999", "$35", "$95", "$75", "$150", "$350"):
        assert token in price
    clearing = (SITE / "fmcsa-clearinghouse-mro" / "index.html").read_text(encoding="utf-8")
    assert "49 CFR Part 40" in clearing and "Part 382" in clearing
    nondot = (SITE / "non-dot-testing-guide" / "index.html").read_text(encoding="utf-8")
    assert "written consent" in nondot.lower() and "fentanyl" in nondot.lower()
    nginx = (SITE / "_conf" / "default.conf").read_text(encoding="utf-8")
    assert "try_files $uri $uri/ =404;" in nginx
    assert "gzip on;" in nginx
    assert "absolute_redirect off;" in nginx
    assert "error_page 404 /404.html;" in nginx
    assert "https://assuredmro.com/" in nginx
    not_found = (SITE / "404.html").read_text(encoding="utf-8")
    assert 'content="noindex"' in not_found
    for href in ("/", "/pricing/", "/switch-mro/", "/portal/signup"):
        assert f'href="{href}"' in not_found
    home = (SITE / "index.html").read_text(encoding="utf-8")
    assert "FAQPage" in home and "PostalAddress" in home
    assert "49 CFR § 40.121(a)" in home


def test_public_site_and_portal_have_no_removed_phone():
    hits = []
    for folder in (SITE, PORTAL):
        for path in folder.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in {".html", ".js", ".css", ".py", ".md", ".txt", ".xml"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if any(token in text for token in REMOVED_PHONE):
                hits.append(str(path.relative_to(ROOT)))
    assert hits == []


if __name__ == "__main__":
    test_chat_system_qualifies_and_guards_privacy()
    test_chat_lead_captures_org_and_volume()
    test_chat_widget_has_chips_and_privacy_copy()
    test_seo_landing_pages_and_sitemap()
    test_public_site_and_portal_have_no_removed_phone()
    print("chat tests passed")
