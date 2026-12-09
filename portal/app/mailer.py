"""Email from the info@assuredmro.com mailbox (Hostinger mail).

Settings live in the settings table (Admin > Email settings); environment variables override them.
Emails never contain donor names or results, only a note that something is waiting in the portal.
Sending runs on a background thread so a slow mail server never holds up a page.
"""
import os
import smtplib
import ssl
import threading
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from . import db

DEFAULTS = {
    "smtp_host": "smtp.hostinger.com",
    "smtp_port": "465",
    "smtp_user": "info@assuredmro.com",
    "smtp_pass": "",
    "staff_emails": "info@assuredmro.com",
}


def config() -> dict:
    with db.ro() as c:
        s = db.get_settings(c)
    out = {k: (s.get(k) if s.get(k) not in (None, "") else v) for k, v in DEFAULTS.items()}
    for k in DEFAULTS:
        env = os.environ.get(k.upper())
        if env:
            out[k] = env
    return out


def ready(cfg: dict | None = None) -> bool:
    cfg = cfg or config()
    return bool(cfg["smtp_user"] and cfg["smtp_pass"])


def staff(cfg: dict) -> list[str]:
    return [a.strip() for a in cfg["staff_emails"].replace(";", ",").split(",") if "@" in a]


def _send(cfg: dict, to: list[str], subject: str, body: str):
    msg = EmailMessage()
    msg["From"] = formataddr(("Assured MRO", cfg["smtp_user"]))
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain=cfg["smtp_user"].split("@")[-1])
    msg.set_content(body)
    ctx = ssl.create_default_context()
    port = int(cfg["smtp_port"] or 465)
    if port == 465:
        s = smtplib.SMTP_SSL(cfg["smtp_host"], port, context=ctx, timeout=20)
    else:
        s = smtplib.SMTP(cfg["smtp_host"], port, timeout=20)
    try:
        s.ehlo()
        if port != 465:
            s.starttls(context=ctx)
            s.ehlo()
        s.login(cfg["smtp_user"], cfg["smtp_pass"])
        s.send_message(msg)
    finally:
        try:
            s.quit()
        except Exception:
            pass


def send_now(to: list[str], subject: str, body: str) -> str | None:
    """Returns None on success, or a short plain-English error."""
    cfg = config()
    if not ready(cfg):
        return "Email isn't set up yet. Add the mailbox password under Email settings."
    if not to:
        return "No one to send to."
    try:
        _send(cfg, to, subject, body)
        return None
    except smtplib.SMTPAuthenticationError:
        return "The mail server turned down the email address or password."
    except Exception as e:
        return f"Couldn't send: {str(e)[:300]}"


def send_later(to: list[str], subject: str, body: str, what: str):
    if os.environ.get("PORTAL_NO_EMAIL") == "1":
        return
    def run():
        err = send_now(to, subject, body)
        try:
            with db.tx() as c:
                db.audit(c, None, "email_failed" if err else "email_sent", what=what, to=to, error=err)
        except Exception:
            pass
    threading.Thread(target=run, daemon=True).start()
