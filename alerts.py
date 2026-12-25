"""Email and Microsoft Teams alerts. Settings come only from environment variables (.env), never from the browser."""
import os
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import urlparse

import requests

ENV = os.environ.get


def _list(value):
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def email_settings():
    return {"host": ENV("SMTP_HOST", ""), "port": int(ENV("SMTP_PORT", "587") or 587),
            "starttls": ENV("SMTP_STARTTLS", "true").lower() != "false",
            "user": ENV("SMTP_USER", ""), "password": ENV("SMTP_PASSWORD", ""),
            "sender": ENV("ALERT_FROM", ""), "to": _list(ENV("ALERT_TO", ""))}


def teams_url():
    url = ENV("TEAMS_WEBHOOK_URL", "").strip()
    return url if url and urlparse(url).scheme == "https" else ""


def status():
    """What the UI may show: whether each channel is set up, and the recipients. Never the password or the webhook URL."""
    e = email_settings()
    return {"email": bool(e["host"] and e["sender"] and e["to"]), "email_to": e["to"],
            "teams": bool(teams_url())}


def send_email(subject, lines):
    e = email_settings()
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, e["sender"], ", ".join(e["to"])
    msg.set_content("\n".join(lines) + "\n\n-- Domain Search (local tool). Treat this message as internal.")
    ctx = ssl.create_default_context()
    if e["port"] == 465:
        server = smtplib.SMTP_SSL(e["host"], e["port"], timeout=20, context=ctx)
    else:
        server = smtplib.SMTP(e["host"], e["port"], timeout=20)
        if e["starttls"]:
            server.starttls(context=ctx)
    with server:
        if e["user"]:
            server.login(e["user"], e["password"])
        server.send_message(msg)


def send_teams(subject, lines):
    body = [{"type": "TextBlock", "text": subject, "weight": "Bolder", "size": "Medium", "wrap": True}]
    body += [{"type": "TextBlock", "text": line, "wrap": True, "spacing": "Small"} for line in lines[:40]]
    card = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "body": body}}]}
    r = requests.post(teams_url(), json=card, timeout=20)
    r.raise_for_status()


def send(subject, lines):
    """Send to every configured channel. Returns {channel: "sent" | error text}."""
    st, out = status(), {}
    if st["email"]:
        try:
            send_email(subject, lines); out["email"] = "sent"
        except Exception as ex:
            out["email"] = f"failed: {type(ex).__name__}"
    if st["teams"]:
        try:
            send_teams(subject, lines); out["teams"] = "sent"
        except Exception as ex:
            out["teams"] = f"failed: {type(ex).__name__}"
    return out
