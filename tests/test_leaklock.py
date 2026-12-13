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

    def test_02_admin_sign_in_and_per_user_history_isolation(self) -> None:
        reset_db_for_tests()
        os.environ["LEAKLOCK_ADMIN_PASSCODE"] = "InitialServerPass#99"

        # Register User A and submit a query
        status, reg_a = self.req_json(
            "/api/auth/register",
            method="POST",
            body={
                "fullName": "User Alpha",
                "email": "alpha@leaklock.dev",
                "password": "AlphaPass#2026",
                "acceptTerms": True,
            },
        )
        self.assertEqual(status, 201)
        token_a = reg_a["token"]

        status, q_a = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=token_a,
            body={
                "queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
                "epsilonCost": 0.5,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(q_a["status"], "Allowed")

        # Register User B and submit a different query
        status, reg_b = self.req_json(
            "/api/auth/register",
            method="POST",
            body={
                "fullName": "User Beta",
                "email": "beta@leaklock.dev",
                "password": "BetaPass#2026",
                "acceptTerms": True,
            },
        )
        self.assertEqual(status, 201)
        token_b = reg_b["token"]

        status, q_b = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=token_b,
            body={
                "queryText": "SELECT AVG(bonus) FROM employees WHERE department = 'Department C'",
                "epsilonCost": 0.5,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(q_b["status"], "Allowed")

        # Re-login User A and confirm only User A's history is visible
        status, login_a = self.req_json(
            "/api/auth/login",
            method="POST",
            body={"email": "alpha@leaklock.dev", "password": "AlphaPass#2026"},
        )
        self.assertEqual(status, 200)
        _, hist_a = self.req_json("/api/queries/history", token=login_a["token"])
        self.assertEqual(hist_a["total"], 1)
        self.assertEqual(hist_a["items"][0]["id"], q_a["queryId"])

        # Confirm User B sees only User B's history
        _, hist_b = self.req_json("/api/queries/history", token=token_b)
        self.assertEqual(hist_b["total"], 1)
        self.assertEqual(hist_b["items"][0]["id"], q_b["queryId"])

        # Standard user rejected when using Admin Sign In (expectedRole='Admin')
        status, denied = self.req_json(
            "/api/auth/login",
            method="POST",
            body={
                "email": "alpha@leaklock.dev",
                "password": "AlphaPass#2026",
                "expectedRole": "Admin",
            },
        )
        self.assertEqual(status, 403)
        self.assertIn("Administrator", denied["error"])

        # Admin account created via bootstrap can sign in via Admin Sign In
        status, boot = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "Root Admin",
                        "email": "root.admin@leaklock.dev",
                        "password": "RootAdmin#2026",
                        "passcode": "InitialServerPass#99",
                    }
                )
            },
        )
        self.assertEqual(status, 201)

        status, admin_login = self.req_json(
            "/api/auth/login",
            method="POST",
            body={
                "email": "root.admin@leaklock.dev",
                "password": "RootAdmin#2026",
                "expectedRole": "Admin",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(admin_login["user"]["role"], "Admin")

    def test_03_admin_all_history_and_branch_management(self) -> None:
        reset_db_for_tests()
        os.environ["LEAKLOCK_ADMIN_PASSCODE"] = "InitialServerPass#99"

        # Register users across multiple branches (plus default Headquarters)
        status, reg_north = self.req_json(
            "/api/auth/register",
            method="POST",
            body={
                "fullName": "North Analyst",
                "email": "north@leaklock.dev",
                "branch": "North Branch",
                "password": "NorthPass#2026",
                "acceptTerms": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(reg_north["user"]["branch"], "North Branch")

        status, reg_south = self.req_json(
            "/api/auth/register",
            method="POST",
            body={
                "fullName": "South Analyst",
                "email": "south@leaklock.dev",
                "branch": "South Branch",
                "password": "SouthPass#2026",
                "acceptTerms": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(reg_south["user"]["branch"], "South Branch")

        status, reg_hq = self.req_json(
            "/api/auth/register",
            method="POST",
            body={
                "fullName": "HQ Analyst",
                "email": "hq@leaklock.dev",
                "password": "HqPass#2026",
                "acceptTerms": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(reg_hq["user"]["branch"], "Headquarters")

        # Each analyst submits a query
        _, q_north = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=reg_north["token"],
            body={
                "queryText": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
                "epsilonCost": 0.5,
            },
        )
        _, q_south = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=reg_south["token"],
            body={
                "queryText": "SELECT AVG(bonus) FROM employees WHERE department = 'Department B'",
                "epsilonCost": 0.5,
            },
        )
        _, q_hq = self.req_json(
            "/api/queries/submit",
            method="POST",
            token=reg_hq["token"],
            body={
                "queryText": "SELECT COUNT(*) FROM employees",
                "epsilonCost": 0.5,
            },
        )

        # Admin claims access and views ALL users' history
        status, boot = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "Branch Admin",
                        "email": "branch.admin@leaklock.dev",
                        "branch": "Headquarters",
                        "password": "BranchAdmin#2026",
                        "passcode": "InitialServerPass#99",
                    }
                )
            },
        )
        self.assertEqual(status, 201)
        admin_token = boot["token"]

        status, all_hist = self.req_json("/api/admin/queries/history", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(all_hist["total"], 3)
        returned_ids = {item["id"] for item in all_hist["items"]}
        self.assertEqual(returned_ids, {q_north["queryId"], q_south["queryId"], q_hq["queryId"]})
        branches_by_id = {item["id"]: item["userBranch"] for item in all_hist["items"]}
        self.assertEqual(branches_by_id[q_north["queryId"]], "North Branch")
        self.assertEqual(branches_by_id[q_south["queryId"]], "South Branch")
        self.assertEqual(branches_by_id[q_hq["queryId"]], "Headquarters")

        # Filter admin history by branch
        branch_q = urllib.parse.quote("North Branch")
        status, north_hist = self.req_json(
            f"/api/admin/queries/history?branch={branch_q}",
            token=admin_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(north_hist["total"], 1)
        self.assertEqual(north_hist["items"][0]["id"], q_north["queryId"])

        # Admin query detail includes userBranch
        status, detail = self.req_json(f"/api/admin/queries/{q_south['queryId']}", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(detail["query"]["userBranch"], "South Branch")

        # Admin reassigns North Analyst to East Branch
        north_user_id = reg_north["user"]["id"]
        status, branch_upd = self.req_json(
            f"/api/admin/users/{north_user_id}/branch",
            method="PATCH",
            token=admin_token,
            body={"branch": "East Branch"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(branch_upd["branch"], "East Branch")

        status, overview = self.req_json("/api/admin/overview", token=admin_token)
        self.assertEqual(status, 200)
        north_summary = next(u for u in overview["users"] if u["id"] == north_user_id)
        self.assertEqual(north_summary["branch"], "East Branch")
        self.assertIn("East Branch", overview["branches"])

        east_q = urllib.parse.quote("East Branch")
        status, east_hist = self.req_json(
            f"/api/admin/queries/history?branch={east_q}",
            token=admin_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(east_hist["total"], 1)
        self.assertEqual(east_hist["items"][0]["id"], q_north["queryId"])

    def test_04_unique_branch_admin_passcodes_and_database_connections(self) -> None:
        reset_db_for_tests()
        os.environ["LEAKLOCK_ADMIN_PASSCODE"] = "InitialServerPass#99"

        # Bootstrap Headquarters admin and register a North Branch analyst
        status, boot = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "HQ Admin",
                        "email": "hq.admin@leaklock.dev",
                        "branch": "Headquarters",
                        "password": "HqAdminPass#2026",
                        "passcode": "InitialServerPass#99",
                    }
                )
            },
        )
        self.assertEqual(status, 201)
        admin_token = boot["token"]

        status, reg_north = self.req_json(
            "/api/auth/register",
            method="POST",
            body={
                "fullName": "North Analyst",
                "email": "north.user@leaklock.dev",
                "branch": "North Branch",
                "password": "NorthUser#2026",
                "acceptTerms": True,
            },
        )
        self.assertEqual(status, 201)

        # User login verifies branch when provided
        status, wrong_branch_login = self.req_json(
            "/api/auth/login",
            method="POST",
            body={
                "email": "north.user@leaklock.dev",
                "password": "NorthUser#2026",
                "branch": "South Branch",
            },
        )
        self.assertEqual(status, 403)
        self.assertIn("North Branch", wrong_branch_login["error"])

        status, ok_branch_login = self.req_json(
            "/api/auth/login",
            method="POST",
            body={
                "email": "north.user@leaklock.dev",
                "password": "NorthUser#2026",
                "branch": "North Branch",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(ok_branch_login["user"]["branch"], "North Branch")

        # Assign unique passcodes to North Branch and South Branch
        status, set_north = self.req_json(
            "/api/admin/settings/admin-passcode",
            method="POST",
            token=admin_token,
            body={"encodedPayload": encode_b64({"branch": "North Branch", "newPasscode": "NorthBranchKey#11"})},
        )
        self.assertEqual(status, 200)
        self.assertEqual(set_north["branch"], "North Branch")

        # Duplicate passcode on another branch must be rejected (409)
        status, dup_err = self.req_json(
            "/api/admin/settings/admin-passcode",
            method="POST",
            token=admin_token,
            body={"encodedPayload": encode_b64({"branch": "South Branch", "newPasscode": "NorthBranchKey#11"})},
        )
        self.assertEqual(status, 409)
        self.assertIn("unique Server Admin Passcode", dup_err["error"])

        status, set_south = self.req_json(
            "/api/admin/settings/admin-passcode",
            method="POST",
            token=admin_token,
            body={"encodedPayload": encode_b64({"branch": "South Branch", "newPasscode": "SouthBranchKey#22"})},
        )
        self.assertEqual(status, 200)

        # Bootstrap for North Branch rejects South Branch passcode and accepts North Branch passcode
        status, bad_boot = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "North Admin",
                        "email": "north.admin@leaklock.dev",
                        "branch": "North Branch",
                        "password": "NorthAdmin#2026",
                        "passcode": "SouthBranchKey#22",
                    }
                )
            },
        )
        self.assertEqual(status, 401)

        status, ok_boot = self.req_json(
            "/api/auth/bootstrap",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "fullName": "North Admin",
                        "email": "north.admin@leaklock.dev",
                        "branch": "North Branch",
                        "password": "NorthAdmin#2026",
                        "passcode": "NorthBranchKey#11",
                    }
                )
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(ok_boot["user"]["branch"], "North Branch")

        # Recovering North Branch user's passcode requires North Branch's unique passcode
        status, bad_rec = self.req_json(
            "/api/auth/admin-recover-passcode",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "email": "north.user@leaklock.dev",
                        "passcode": "SouthBranchKey#22",
                        "newPassword": "NorthRecovered#2026",
                    }
                )
            },
        )
        self.assertEqual(status, 401)

        status, ok_rec = self.req_json(
            "/api/auth/admin-recover-passcode",
            method="POST",
            body={
                "encodedPayload": encode_b64(
                    {
                        "email": "north.user@leaklock.dev",
                        "passcode": "NorthBranchKey#11",
                        "newPassword": "NorthRecovered#2026",
                    }
                )
            },
        )
        self.assertEqual(status, 200)

        # Database connection list, test, create, activate (preserving session), and cleanup
        status, db_list = self.req_json("/api/admin/database-connections", token=admin_token)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(db_list["connections"]), 1)
        self.assertEqual(db_list["active"]["target"], ":memory:")

        temp_db = f"/tmp/leaklock_test_{os.getpid()}.db"
        for suffix in ("", "-wal", "-shm"):
            p = f"{temp_db}{suffix}"
            if os.path.exists(p):
                os.remove(p)

        try:
            status, test_res = self.req_json(
                "/api/admin/database-connections/test",
                method="POST",
                token=admin_token,
                body={"engine": "sqlite", "connectionTarget": temp_db},
            )
            self.assertEqual(status, 200)
            self.assertTrue(test_res["ok"])

            status, created = self.req_json(
                "/api/admin/database-connections",
                method="POST",
                token=admin_token,
                body={
                    "name": "Temp Branch SQLite",
                    "engine": "sqlite",
                    "connectionTarget": temp_db,
                    "branch": "North Branch",
                },
            )
            self.assertEqual(status, 201)
            new_conn_id = created["id"]

            status, activated = self.req_json(
                f"/api/admin/database-connections/{new_conn_id}/activate",
                method="POST",
                token=admin_token,
                body={},
            )
            self.assertEqual(status, 200)
            self.assertEqual(activated["active"]["target"], temp_db)

            # Session stays valid after live switch
            status, me_after = self.req_json("/api/auth/me", token=admin_token)
            self.assertEqual(status, 200)
            self.assertEqual(me_after["user"]["email"], "hq.admin@leaklock.dev")

            # Cannot delete active connection; non-active connection can be deleted
            active_conn_id = activated["activeConnectionId"]
            status, del_active = self.req_json(
                f"/api/admin/database-connections/{active_conn_id}",
                method="DELETE",
                token=admin_token,
            )
            self.assertEqual(status, 400)

            status, db_list_after = self.req_json("/api/admin/database-connections", token=admin_token)
            inactive = next(c for c in db_list_after["connections"] if not c["isActive"])
            status, del_inactive = self.req_json(
                f"/api/admin/database-connections/{inactive['id']}",
                method="DELETE",
                token=admin_token,
            )
            self.assertEqual(status, 200)
        finally:
            reset_db_for_tests()
            for suffix in ("", "-wal", "-shm"):
                p = f"{temp_db}{suffix}"
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass


if __name__ == "__main__":
    unittest.main()
