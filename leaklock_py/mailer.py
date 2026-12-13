from __future__ import annotations

import html
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

EMAIL_HEADER_SAFE_RE = re.compile(r"[\r\n\x00]")


def _parse_bool_env(name: str, default: bool = True) -> bool:
    raw = (os.environ.get(name) or "").strip().lower()
    if not raw:
        return default
    if raw in ("0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    return default


def get_smtp_status() -> dict[str, Any]:
    raw_host = (os.environ.get("SMTP_HOST") or "").strip()
    is_valid_host = bool(
        raw_host
        and not EMAIL_HEADER_SAFE_RE.search(raw_host)
        and (raw_host in ("localhost", "127.0.0.1") or ("." in raw_host and len(raw_host) >= 4))
    )

    raw_port = (os.environ.get("SMTP_PORT") or "").strip()
    port = 587
    if raw_port:
        try:
            parsed_port = int(raw_port)
            if 1 <= parsed_port <= 65535:
                port = parsed_port
        except ValueError:
            port = 587

    user = (os.environ.get("SMTP_USER") or "").strip()
    password = os.environ.get("SMTP_PASS") or ""
    raw_from = (os.environ.get("SMTP_FROM") or "").strip()
    from_addr = raw_from if ("@" in raw_from and not EMAIL_HEADER_SAFE_RE.search(raw_from)) else (
        user if ("@" in user and not EMAIL_HEADER_SAFE_RE.search(user)) else "no-reply@leaklock.local"
    )
    use_tls = _parse_bool_env("SMTP_USE_TLS", default=True)

    return {
        "configured": is_valid_host,
        "host": raw_host if is_valid_host else None,
        "port": port,
        "user": user if is_valid_host and user else None,
        "hasCredentials": bool(user and password),
        "fromAddress": from_addr,
        "useTls": use_tls,
    }


def _smtp_send(cfg: dict[str, Any], message: EmailMessage) -> None:
    host = cfg["host"]
    port = int(cfg["port"])
    use_tls = bool(cfg["useTls"])
    user = cfg.get("user")
    password = os.environ.get("SMTP_PASS") or ""

    context = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=10, context=context) as server:
            if user and password:
                server.login(user, password)
            server.send_message(message)
        return

    with smtplib.SMTP(host, port, timeout=10) as server:
        server.ehlo()
        if use_tls:
            server.starttls(context=context)
            server.ehlo()
        if user and password:
            server.login(user, password)
        server.send_message(message)


def send_password_reset_email(
    recipient_email: str,
    recipient_name: str,
    reset_link: str,
    reset_code: str,
    branch: str,
    reason: str = "",
) -> dict[str, Any]:
    if EMAIL_HEADER_SAFE_RE.search(recipient_email):
        return {
            "sent": False,
            "configured": False,
            "provider": "smtp",
            "error": "Invalid recipient email header.",
        }

    cfg = get_smtp_status()
    if not cfg["configured"]:
        return {
            "sent": False,
            "configured": False,
            "provider": "local-queue",
            "error": "SMTP_HOST is not configured on the server.",
        }

    safe_name = EMAIL_HEADER_SAFE_RE.sub(" ", recipient_name).strip() or "Analyst"
    safe_branch = EMAIL_HEADER_SAFE_RE.sub(" ", branch).strip() or "Headquarters"
    safe_reason = EMAIL_HEADER_SAFE_RE.sub(" ", reason).strip()

    subject = "Leak Lock — Password Reset Link & Verification Code"
    text_lines = [
        f"Hello {safe_name},",
        "",
        f"A password reset was requested for your Leak Lock account ({recipient_email}, Branch: {safe_branch}).",
        "",
        "Open the link below to set a new password (valid for 30 minutes):",
        reset_link,
        "",
        f"Or enter this one-time reset code on the Forgot Password screen: {reset_code}",
    ]
    if safe_reason:
        text_lines.extend(["", f"Request note: {safe_reason}"])
    text_lines.extend(
        [
            "",
            "If you did not request this password reset, you can ignore this email and your current password will remain unchanged.",
            "",
            "— Leak Lock Security Engine",
        ]
    )

    escaped_name = html.escape(safe_name)
    escaped_branch = html.escape(safe_branch)
    escaped_email = html.escape(recipient_email)
    escaped_link = html.escape(reset_link, quote=True)
    escaped_code = html.escape(reset_code)
    escaped_reason = html.escape(safe_reason)

    html_body = f"""<!doctype html>
<html>
  <body style="font-family: 'DM Sans', Arial, sans-serif; background:#f4f6fa; color:#0f172a; padding:24px;">
    <div style="max-width:560px; margin:0 auto; background:#ffffff; border:1px solid #e2e8f0; border-radius:12px; padding:28px;">
      <h2 style="margin:0 0 8px; color:#0b1528; font-size:20px;">Leak Lock Password Reset</h2>
      <p style="margin:0 0 16px; color:#475569; font-size:14px;">
        Hello {escaped_name}, a password reset was requested for <strong>{escaped_email}</strong> ({escaped_branch}).
      </p>
      <p style="margin:0 0 20px;">
        <a href="{escaped_link}" style="display:inline-block; background:#2563eb; color:#ffffff; text-decoration:none; padding:11px 18px; border-radius:8px; font-weight:600; font-size:14px;">
          Reset Account Password
        </a>
      </p>
      <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:12px 14px; margin-bottom:16px;">
        <div style="font-size:12px; color:#64748b; margin-bottom:4px;">One-time reset code (valid 30 minutes)</div>
        <div style="font-family: monospace; font-size:14px; font-weight:600; color:#0f172a; word-break:break-all;">{escaped_code}</div>
      </div>
      {f'<p style="font-size:12px; color:#64748b; margin:0 0 12px;">Request note: {escaped_reason}</p>' if escaped_reason else ''}
      <p style="font-size:12px; color:#64748b; margin:0;">
        If you did not request this reset, no changes have been made to your account.
      </p>
    </div>
  </body>
</html>"""

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["fromAddress"]
    msg["To"] = recipient_email
    msg.set_content("\n".join(text_lines))
    msg.add_alternative(html_body, subtype="html")

    try:
        _smtp_send(cfg, msg)
        return {
            "sent": True,
            "configured": True,
            "provider": "smtp",
            "error": None,
        }
    except (smtplib.SMTPException, OSError) as exc:
        return {
            "sent": False,
            "configured": True,
            "provider": "smtp",
            "error": f"{type(exc).__name__}",
        }
