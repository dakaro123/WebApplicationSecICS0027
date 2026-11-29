import tempfile
import time
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

import app as app_module
import auth
import database
from crypto import (
    decrypt_entry,
    derive_vault_key,
    encrypt_entry,
    wipe_buffer,
)


MASTER_PASSWORD = "correct horse battery staple"


class Checkpoint3Tests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.original_database_path = database.DATABASE_PATH
        database.DATABASE_PATH = (
            Path(self.temporary_directory.name) / "test.db"
        )

        database.init_db()
        self.clear_session_keys()

        app_module.app.config.update(
            TESTING=True,
            PROPAGATE_EXCEPTIONS=False,
            DETAILED_ERROR_LOGS=False
        )
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.clear_session_keys()
        database.DATABASE_PATH = self.original_database_path
        app_module.app.config["DETAILED_ERROR_LOGS"] = False
        self.temporary_directory.cleanup()

    def clear_session_keys(self):
        for token in list(auth._session_keys):
            auth.remove_session_key(token)

    def get_csrf_token(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)

        cookie = self.client.get_cookie("csrf_token")
        self.assertIsNotNone(cookie)
        return cookie.value

    def register_and_login(self, username="alice"):
        csrf_token = self.get_csrf_token("/register")
        response = self.client.post(
            "/register",
            data={
                "username": username,
                "password": MASTER_PASSWORD,
                "csrf_token": csrf_token
            }
        )
        self.assertEqual(response.status_code, 302)

        self.login(username)

    def login(self, username="alice"):
        csrf_token = self.get_csrf_token("/login")
        response = self.client.post(
            "/login",
            data={
                "username": username,
                "password": MASTER_PASSWORD,
                "csrf_token": csrf_token
            }
        )
        self.assertEqual(response.status_code, 302)

    def test_encryption_and_wrong_key(self):
        key = derive_vault_key(
            MASTER_PASSWORD,
            b"0123456789abcdef"
        )
        wrong_key = derive_vault_key(
            "different password",
            b"0123456789abcdef"
        )

        encrypted_data, nonce = encrypt_entry(
            key,
            "Example",
            "alice@example.com",
            "vault password",
            "test notes"
        )

        decrypted = decrypt_entry(
            key,
            encrypted_data,
            nonce
        )

        self.assertEqual(decrypted["service"], "Example")
        self.assertEqual(
            decrypted["username"],
            "alice@example.com"
        )
        self.assertEqual(
            decrypted["password"],
            "vault password"
        )
        self.assertEqual(decrypted["notes"], "test notes")

        with self.assertRaises(InvalidTag):
            decrypt_entry(
                wrong_key,
                encrypted_data,
                nonce
            )

        wipe_buffer(key)
        wipe_buffer(wrong_key)

    def test_registration_validation(self):
        csrf_token = self.get_csrf_token("/register")

        cases = (
            ("ab", MASTER_PASSWORD, "at least 3"),
            ("u" * 51, MASTER_PASSWORD, "too long"),
            ("alice", "short", "at least 12"),
            ("alice", "p" * 129, "too long"),
        )

        for username, password, expected_error in cases:
            with self.subTest(expected_error=expected_error):
                response = self.client.post(
                    "/register",
                    data={
                        "username": username,
                        "password": password,
                        "csrf_token": csrf_token
                    }
                )

                self.assertEqual(response.status_code, 200)
                self.assertIn(
                    expected_error,
                    response.get_data(as_text=True)
                )

        connection = database.get_connection()
        user_count = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]
        connection.close()

        self.assertEqual(user_count, 0)

    def test_authentication_failure(self):
        self.assertTrue(
            auth.create_user("alice", MASTER_PASSWORD)
        )

        csrf_token = self.get_csrf_token("/login")
        response = self.client.post(
            "/login",
            data={
                "username": "alice",
                "password": "wrong password",
                "csrf_token": csrf_token
            }
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "Invalid username or password.",
            response.get_data(as_text=True)
        )
        self.assertIsNone(self.client.get_cookie("session_id"))

    def test_vault_input_validation(self):
        self.register_and_login()
        csrf_token = self.get_csrf_token("/vault/add")

        cases = (
            ({
                "service": "s" * 101,
                "username": "alice",
                "password": "password",
                "notes": "notes",
            }, "Service name is too long."),
            ({
                "service": "Example",
                "username": "u" * 101,
                "password": "password",
                "notes": "notes",
            }, "Username is too long."),
            ({
                "service": "Example",
                "username": "alice",
                "password": "p" * 257,
                "notes": "notes",
            }, "Password is too long."),
            ({
                "service": "Example",
                "username": "alice",
                "password": "password",
                "notes": "n" * 1001,
            }, "Notes are too long."),
        )

        for form_data, expected_error in cases:
            with self.subTest(expected_error=expected_error):
                form_data["csrf_token"] = csrf_token
                response = self.client.post(
                    "/vault/add",
                    data=form_data
                )

                self.assertEqual(response.status_code, 200)
                self.assertIn(
                    expected_error,
                    response.get_data(as_text=True)
                )

        connection = database.get_connection()
        entry_count = connection.execute(
            "SELECT COUNT(*) FROM vault_entries"
        ).fetchone()[0]
        connection.close()

        self.assertEqual(entry_count, 0)

    def test_access_control_on_record_operations(self):
        auth.create_user("alice", MASTER_PASSWORD)
        auth.create_user("bob", MASTER_PASSWORD)

        connection = database.get_connection()
        alice = connection.execute(
            "SELECT id, vault_salt FROM users WHERE username = ?",
            ("alice",)
        ).fetchone()
        bob = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("bob",)
        ).fetchone()
        connection.close()

        key = derive_vault_key(
            MASTER_PASSWORD,
            alice["vault_salt"]
        )
        encrypted_data, nonce = encrypt_entry(
            key,
            "Example",
            "alice",
            "password",
            "notes"
        )
        database.add_vault_entry(
            alice["id"],
            encrypted_data,
            nonce
        )

        connection = database.get_connection()
        entry_id = connection.execute(
            "SELECT id FROM vault_entries"
        ).fetchone()["id"]
        connection.close()

        self.assertIsNone(
            database.get_vault_entry(entry_id, bob["id"])
        )

        database.update_vault_entry(
            entry_id,
            bob["id"],
            b"changed",
            b"changed"
        )
        entry = database.get_vault_entry(
            entry_id,
            alice["id"]
        )
        self.assertEqual(
            bytes(entry["encrypted_data"]),
            encrypted_data
        )

        database.delete_vault_entry(
            entry_id,
            bob["id"]
        )
        self.assertIsNotNone(
            database.get_vault_entry(entry_id, alice["id"])
        )

        wipe_buffer(key)

    def test_copy_password_requires_owner_session_and_csrf(self):
        self.register_and_login()
        password = "  <example>& \u00f5  "
        csrf_token = self.get_csrf_token("/vault/add")
        response = self.client.post(
            "/vault/add",
            data={
                "service": "Example",
                "password": password,
                "csrf_token": csrf_token
            }
        )
        self.assertEqual(response.status_code, 302)
        session_token = self.client.get_cookie("session_id").value
        user = auth.get_user_by_session(session_token)
        entry = database.get_vault_entries(user["id"])[0]
        path = f"/vault/{entry['id']}/copy"

        vault = self.client.get("/vault").get_data(as_text=True)
        self.assertIn(path, vault)
        self.assertNotIn(password, vault)
        self.assertNotIn("&lt;example&gt;", vault)
        self.assertEqual(self.client.get(path).status_code, 405)
        self.assertEqual(self.client.post(path).status_code, 400)

        with self.assertLogs("password_manager", level="INFO") as logs:
            response = self.client.post(
                path,
                data={"csrf_token": csrf_token}
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"password": password})
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertNotIn(password, "\n".join(logs.output))

        self.client = app_module.app.test_client()
        csrf_token = self.get_csrf_token("/login")
        response = self.client.post(path, data={"csrf_token": csrf_token})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/login"))
        self.assertNotIn(password, response.get_data(as_text=True))

        self.register_and_login("bob")
        csrf_token = self.get_csrf_token("/vault")
        response = self.client.post(path, data={"csrf_token": csrf_token})
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(password, response.get_data(as_text=True))

    def test_vault_entry_lifecycle(self):
        self.register_and_login()
        csrf_token = self.get_csrf_token("/register")
        duplicate = self.client.post("/register", data={
            "username": "alice",
            "password": "another valid master password",
            "csrf_token": csrf_token
        })
        self.assertIn(b"Username already exists.", duplicate.data)

        data = {
            "service": "First service",
            "password": "first vault password",
            "csrf_token": csrf_token
        }
        self.assertEqual(self.client.post("/vault/add", data=data).status_code, 302)
        session = self.client.get_cookie("session_id").value
        user = auth.get_user_by_session(session)
        entry = database.get_vault_entries(user["id"])[0]
        path = f"/vault/{entry['id']}"
        form = self.client.get(path + "/edit")
        self.assertEqual(form.status_code, 200)
        self.assertNotIn(b"first vault password", form.data)

        data.update(service="Updated service", password="")
        self.assertEqual(self.client.post(path + "/edit", data=data).status_code, 302)
        csrf = {"csrf_token": csrf_token}
        copied = self.client.post(path + "/copy", data=csrf)
        self.assertEqual(copied.get_json(), {"password": "first vault password"})

        data["password"] = "replacement password"
        self.assertEqual(self.client.post(path + "/edit", data=data).status_code, 302)
        self.assertEqual(self.client.post("/logout", data=csrf).status_code, 302)
        self.assertEqual(self.client.get("/vault").status_code, 302)
        self.login()
        vault = self.client.get("/vault")
        self.assertIn(b"Updated service", vault.data)
        self.assertNotIn(b"replacement password", vault.data)
        csrf = {"csrf_token": self.client.get_cookie("csrf_token").value}
        copied = self.client.post(path + "/copy", data=csrf)
        self.assertEqual(copied.get_json(), {"password": "replacement password"})

        self.assertEqual(self.client.post(path + "/delete", data=csrf).status_code, 302)
        self.assertIn(b"Your vault is empty.", self.client.get("/vault").data)
        self.assertEqual(self.client.post(path + "/delete", data=csrf).status_code, 404)

    def test_unreadable_record_does_not_block_other_entries(self):
        self.register_and_login()
        csrf_token = self.get_csrf_token("/vault/add")
        for service in ("Healthy record", "Damaged record"):
            response = self.client.post("/vault/add", data={
                "service": service,
                "password": "vault password",
                "csrf_token": csrf_token
            })
            self.assertEqual(response.status_code, 302)

        session = self.client.get_cookie("session_id").value
        user = auth.get_user_by_session(session)
        damaged = database.get_vault_entries(user["id"])[0]
        entry_id = damaged["id"]
        database.update_vault_entry(
            entry_id, user["id"], b"invalid ciphertext", damaged["nonce"]
        )

        response = self.client.get("/vault")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Healthy record", response.data)
        self.assertIn(b"Unavailable entry", response.data)
        path = f"/vault/{entry_id}"
        csrf = {"csrf_token": csrf_token}
        self.assertEqual(self.client.get(path + "/edit").status_code, 404)
        self.assertEqual(self.client.post(path + "/copy", data=csrf).status_code, 404)
        self.assertEqual(self.client.post(path + "/delete", data=csrf).status_code, 302)
        self.assertNotIn(b"Unavailable entry", self.client.get("/vault").data)

    def test_logout_wipes_session_key(self):
        self.register_and_login()

        session_token = self.client.get_cookie(
            "session_id"
        ).value
        key = auth.get_session_key(session_token)
        self.assertIsInstance(key, bytearray)

        csrf_token = self.get_csrf_token("/vault")
        response = self.client.post(
            "/logout",
            data={"csrf_token": csrf_token}
        )

        self.assertEqual(response.status_code, 302)
        self.assertNotIn(session_token, auth._session_keys)
        self.assertTrue(all(value == 0 for value in key))

    def test_expired_session_wipes_key(self):
        self.register_and_login()

        session_token = self.client.get_cookie(
            "session_id"
        ).value
        key = auth.get_session_key(session_token)

        connection = database.get_connection()
        connection.execute(
            "UPDATE sessions SET expires_at = ? WHERE token = ?",
            (int(time.time()) - 1, session_token)
        )
        connection.commit()
        connection.close()

        removed = auth.cleanup_expired_sessions()

        self.assertEqual(removed, 1)
        self.assertNotIn(session_token, auth._session_keys)
        self.assertTrue(all(value == 0 for value in key))

    def test_logs_do_not_include_secrets(self):
        original_index = app_module.app.view_functions["index"]

        def failing_index():
            raise RuntimeError("secret-error-detail")

        try:
            with self.assertLogs(
                "password_manager",
                level="INFO"
            ) as captured_logs:
                self.register_and_login("secret-user")

                csrf_token = self.get_csrf_token("/vault/add")
                self.client.post(
                    "/vault/add",
                    data={
                        "service": "secret-service",
                        "username": "secret-vault-user",
                        "password": "secret-vault-password",
                        "notes": "secret-notes",
                        "csrf_token": csrf_token
                    }
                )

                app_module.app.view_functions["index"] = (
                    failing_index
                )
                response = self.client.get("/")

            self.assertEqual(response.status_code, 500)

        finally:
            app_module.app.view_functions["index"] = (
                original_index
            )

        logs = "\n".join(captured_logs.output)

        self.assertIn("event=registration_success", logs)
        self.assertIn("event=login_success", logs)
        self.assertIn("event=vault_entry_added", logs)
        self.assertIn("event=unexpected_error", logs)
        self.assertNotIn(MASTER_PASSWORD, logs)
        self.assertNotIn("secret-user", logs)
        self.assertNotIn("secret-service", logs)
        self.assertNotIn("secret-vault-password", logs)
        self.assertNotIn("secret-notes", logs)
        self.assertNotIn("secret-error-detail", logs)
        self.assertNotIn("Traceback", logs)


if __name__ == "__main__":
    unittest.main()
