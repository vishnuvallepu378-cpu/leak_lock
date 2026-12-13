from __future__ import annotations

import base64
import json
import os
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

os.environ["LEAKLOCK_DB_PATH"] = ":memory:"
os.environ["LEAKLOCK_ADMIN_PASSCODE"] = "InitialServerPass#99"
os.environ["LEAKLOCK_QUIET_LOGS"] = "1"

from leaklock_py.audit_logger import verify_audit_hash_chain
from leaklock_py.crypto import decrypt_audit_payload, encrypt_audit_payload
from leaklock_py.db import get_db, reset_db_for_tests
from server import create_server


def encode_b64(obj: Any) -> str:
    return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")


class LeakLockPythonTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        reset_db_for_tests()
        cls.httpd = create_server("127.0.0.1", 0)
        port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def req_json(
        self,
        path: str,
        method: str = "GET",
        token: str | None = None,
        body: Any = None,
    ) -> tuple[int, dict[str, Any]]:
        headers: dict[str, str] = {}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if token:
            headers["Authorization"] = f"Bearer {token}"

        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8")
            return err.code, (json.loads(raw) if raw else {})

    def test_00_aes256_gcm_audit_envelope_roundtrip_and_tamper_rejection(self) -> None:
        envelope = encrypt_audit_payload({"outcome": "Success", "actor": "analyst@leaklock.dev"})
        self.assertTrue(envelope.startswith("aes256gcm$"))
        decoded = decrypt_audit_payload(envelope)
        self.assertEqual(decoded, {"outcome": "Success", "actor": "analyst@leaklock.dev"})

        parts = envelope.split("$")
        tampered = "$".join([parts[0], parts[1], "0" * 32, parts[3]])
        self.assertIsNone(decrypt_audit_payload(tampered))

    def test_01_full_leaklock_governance_workflow(self) -> None:
        user_email = "analyst.test@leaklock.dev"
        admin_email = "admin.test@leaklock.dev"

        # 1. Registration hashes passcode with scrypt and enforces email verification
        status, reg = self.req_json(
            "/api/auth/register",
            method="POST",
            body={
                "fullName": "Test Analyst",
                "email": user_email,
                "password": "UserPass#2026",
                "acceptTerms": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(reg["user"]["role"], "User")
        self.assertEqual(reg["user"]["emailVerified"], False)
        user_token = reg["token"]
        verification_token = reg["verificationToken"]

        row = get_db().execute("SELECT password_hash FROM users WHERE email = ?", (user_email,)).fetchone()
        self.assertTrue(row["password_hash"].startswith("scrypt$"))

        status, ver = self.req_json(
            "/api/auth/verify-email",
            method="POST",
            body={"email": user_email, "token": verification_token},
        )
        self.assertEqual(status, 200)
        self.assertTrue(ver["emailVerified"])

        # 2. Login verifies passcode and rejects wrong credentials
        status, _ = self.req_json(
            "/api/auth/login",
            method="POST",
            body={"email": user_email, "password": "WrongPassword1"},
        )
        self.assertEqual(status, 401)

        status, ok_login = self.req_json(
            "/api/auth/login",
            method="POST",
            body={"email": user_email, "password": "UserPass#2026"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(ok_login["user"]["email"], user_email)
        user_token = ok_login["token"]

        # 3. Standard user cannot access Admin routes (RBAC 403)
        status, _ = self.req_json("/api/admin/overview", token=user_token)
        self.assertEqual(status, 403)

        # 4. SQL firewall blocks SQL injection and wildcard SELECT * while supporting encodedQuery
        status, sqli = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "encodedQuery": base64.b64encode(b"SELECT * FROM employees; DROP TABLE users;").decode("ascii"),
                "epsilonCost": 0.5,
            },
        )
        self.assertEqual(status, 400)
        self.assertEqual(sqli["status"], "Blocked")

        status, wildcard = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={"queryText": "SELECT * FROM employees", "epsilonCost": 0.5},
        )
        self.assertEqual(status, 400)
        self.assertEqual(wildcard["status"], "Blocked")

        # 5. Differentially private query executes and deducts budget atomically
        status, dp_res = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "encodedQuery": base64.b64encode(
                    b"SELECT AVG(salary) FROM employees WHERE department = 'Department A'"
                ).decode("ascii"),
                "epsilonCost": 0.5,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(dp_res["status"], "Allowed")
        self.assertEqual(dp_res["dpResult"]["unit"], "INR")
        self.assertEqual(dp_res["epsilonCost"], 0.5)
        self.assertEqual(dp_res["budget"]["remainingEpsilon"], 4.5)

        # 6. Cumulative complementary partition differencing attack is detected and blocked
        status, q1 = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Female'",
                "epsilonCost": 0.5,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(q1["status"], "Allowed")

        status, q2 = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Male'",
                "epsilonCost": 0.5,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(q2["status"], "Blocked")
        self.assertEqual(q2["riskLevel"], "Critical")

        # 7. Small-cohort k < 5 probe and repeated identical query are blocked
        status, small = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'",
                "epsilonCost": 0.4,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(small["status"], "Blocked")
        self.assertRegex(small["blockReason"], r"(?i)k-anonymity")

        status, repeat = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
                "epsilonCost": 0.5,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(repeat["status"], "Blocked")
        self.assertRegex(repeat["blockReason"], r"(?i)Repeated identical")

        # 8. Privacy budget exhaustion blocks further execution
        status, q_cnt = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={"queryText": "SELECT COUNT(*) FROM employees", "epsilonCost": 2.0},
        )
        self.assertEqual(status, 200)
        self.assertEqual(q_cnt["status"], "Allowed")

        status, q_bonus = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "queryText": "SELECT AVG(bonus) FROM employees WHERE department = 'Department B'",
                "epsilonCost": 2.0,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(q_bonus["status"], "Allowed")

        status, exhausted = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "queryText": "SELECT AVG(bonus) FROM employees WHERE department = 'Department C'",
                "epsilonCost": 0.5,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(exhausted["status"], "Blocked")
        self.assertRegex(exhausted["blockReason"], r"(?i)budget")

        # 9. Admin bootstrap, invalid GOOGLE_CLIENT_ID sanitization, and SHA-256 tamper detection
        os.environ["GOOGLE_CLIENT_ID"] = "not-a-valid-client-id"
        status, cfg = self.req_json("/api/auth/config")
        self.assertEqual(status, 200)
        self.assertIsNone(cfg["googleClientId"])
        self.assertTrue(cfg["googleClientIdInvalid"])

        status, boot = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "Lead Admin",
                        "email": admin_email,
                        "password": "AdminPass#2026",
                        "passcode": "InitialServerPass#99",
                    }
                )
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(boot["user"]["role"], "Admin")

        clean_check = verify_audit_hash_chain(get_db())
        self.assertTrue(clean_check["valid"])

        get_db().execute("UPDATE audit_logs SET action = 'TAMPERED_EVENT' WHERE id = 1")
        tamper_check = verify_audit_hash_chain(get_db())
        self.assertFalse(tamper_check["valid"])
        self.assertEqual(tamper_check["brokenLogId"], 1)

        # Reset DB for remaining tests
        reset_db_for_tests()
        _, u_reg = self.req_json(
            "/api/auth/register",
            method="POST",
            body={
                "fullName": "Test Analyst",
                "email": user_email,
                "password": "UserPass#2026",
                "acceptTerms": True,
            },
        )
        user_token = u_reg["token"]
        _, a_reg = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "Lead Admin",
                        "email": admin_email,
                        "password": "AdminPass#2026",
                        "passcode": "InitialServerPass#99",
                    }
                )
            },
        )
        admin_token = a_reg["token"]
        _, q_allowed = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
                "epsilonCost": 0.5,
            },
        )
        allowed_query_id = q_allowed["queryId"]

        # 10. Profile has empty default avatar, accepts PNG/JPEG, rejects SVG, and supports removal
        status, me = self.req_json("/api/auth/me", token=user_token)
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["avatarUrl"], "")

        status, _ = self.req_json(
            "/api/auth/profile",
            method="PATCH",
            token=user_token,
            body={"avatarUrl": "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="},
        )
        self.assertEqual(status, 400)

        valid_jpeg = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/"
        status, upload = self.req_json(
            "/api/auth/profile",
            method="PATCH",
            token=user_token,
            body={"avatarUrl": valid_jpeg},
        )
        self.assertEqual(status, 200)
        self.assertEqual(upload["user"]["avatarUrl"], valid_jpeg)

        status, remove = self.req_json(
            "/api/auth/profile",
            method="PATCH",
            token=user_token,
            body={"avatarUrl": ""},
        )
        self.assertEqual(status, 200)
        self.assertEqual(remove["user"]["avatarUrl"], "")

        # 11. Admin global query history redacts other users DP results while supporting encodedSearch
        encoded_search = urllib.parse.quote(base64.b64encode(b"salary").decode("ascii"))
        status, hist = self.req_json(
            f"/api/admin/queries/history?encodedSearch={encoded_search}",
            token=admin_token,
        )
        self.assertEqual(status, 200)
        found = next((i for i in hist["items"] if i["id"] == allowed_query_id), None)
        self.assertIsNotNone(found)
        self.assertIsNone(found["dpResult"])
        self.assertTrue(found["sensitiveResultRedacted"])

        # 12. Admin single and batch delete removes history while preserving epsilon and audit chain
        _, q_extra = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=user_token,
            body={
                "queryText": "SELECT AVG(bonus) FROM employees WHERE department = 'Department B'",
                "epsilonCost": 0.5,
            },
        )
        second_id = q_extra["queryId"]

        status, del_one = self.req_json(
            f"/api/admin/queries/{allowed_query_id}/delete",
            method="POST",
            token=admin_token,
            body={},
        )
        self.assertEqual(status, 200)
        self.assertEqual(del_one["deletedId"], allowed_query_id)

        status, del_batch = self.req_json(
            "/api/admin/queries/delete-batch",
            method="POST",
            token=admin_token,
            body={"ids": [second_id]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(del_batch["deletedCount"], 1)

        _, budget = self.req_json("/api/privacy/budget", token=user_token)
        self.assertEqual(budget["budget"]["usedEpsilon"], 1.0)
        self.assertTrue(verify_audit_hash_chain(get_db())["valid"])

        # 13. Only Admin can change passcodes and Server Admin Passcode rotation overrides env fallback
        status, _ = self.req_json(
            "/api/auth/change-password",
            method="POST",
            token=user_token,
            body={"currentPassword": "UserPass#2026", "newPassword": "NewUserPass#2026"},
        )
        self.assertEqual(status, 403)

        status, rotate = self.req_json(
            "/api/admin/settings/admin-passcode",
            method="POST",
            token=admin_token,
            body={"encodedPayload": encode_b64({"newPasscode": "RotatedServerPass#77"})},
        )
        self.assertEqual(status, 200)
        self.assertTrue(rotate["dbPasscodeSet"])

        status, _ = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "Second Admin",
                        "email": "admin2@leaklock.dev",
                        "password": "Admin2Pass#2026",
                        "passcode": "InitialServerPass#99",
                    }
                )
            },
        )
        self.assertEqual(status, 401)

        status, new_admin = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "Second Admin",
                        "email": "admin2@leaklock.dev",
                        "password": "Admin2Pass#2026",
                        "passcode": "RotatedServerPass#77",
                    }
                )
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(new_admin["user"]["role"], "Admin")

        # 14. Analyst Forgot Password submits request to Admin queue and Admin recovers with Server Passcode
        status, req_reset = self.req_json(
            "/api/auth/request-passcode-reset",
            method="POST",
            body={"email": user_email, "reason": "Locked out during audit"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(req_reset["ok"])

        _, overview = self.req_json("/api/admin/overview", token=admin_token)
        pending = next((r for r in overview["passcodeRequests"] if r["userEmail"] == user_email), None)
        self.assertIsNotNone(pending)

        status, _ = self.req_json(
            f"/api/admin/users/{pending['userId']}/passcode",
            method="POST",
            token=admin_token,
            body={"newPasscode": "AdminSetUser#2026"},
        )
        self.assertEqual(status, 200)

        status, _ = self.req_json(
            "/api/auth/login",
            method="POST",
            body={"email": user_email, "password": "AdminSetUser#2026"},
        )
        self.assertEqual(status, 200)

        status, rec_admin = self.req_json(
            "/api/auth/admin-recover-passcode",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "email": admin_email,
                        "passcode": "RotatedServerPass#77",
                        "newPassword": "AdminRecovered#2026",
                    }
                )
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(rec_admin["ok"])

        status, _ = self.req_json(
            "/api/auth/login",
            method="POST",
            body={"email": admin_email, "password": "AdminRecovered#2026"},
        )
        self.assertEqual(status, 200)

        status, _ = self.req_json(
            "/api/auth/admin-recover-passcode",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "email": user_email,
                        "passcode": "WrongServerPasscode",
                        "newPassword": "UserForgotReset#2026",
                    }
                )
            },
        )
        self.assertEqual(status, 401)

        status, user_rec = self.req_json(
            "/api/auth/admin-recover-passcode",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "email": user_email,
                        "passcode": "RotatedServerPass#77",
                        "newPassword": "UserForgotReset#2026",
                    }
                )
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(user_rec["role"], "User")

        status, _ = self.req_json(
            "/api/auth/login",
            method="POST",
            body={"email": user_email, "password": "UserForgotReset#2026"},
        )
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
