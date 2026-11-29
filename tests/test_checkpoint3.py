import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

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
        auth._login_attempts.clear()

        app_module.app.config.update(
            TESTING=True,
            PROPAGATE_EXCEPTIONS=False,
            DETAILED_ERROR_LOGS=False
        )
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.clear_session_keys()
        auth._login_attempts.clear()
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

    def test_https_only(self):
        http_response = self.client.get("/", base_url="http://localhost")
        self.assertEqual(http_response.status_code, 400)
        self.assertNotIn("Set-Cookie", http_response.headers)
        self.assertNotIn("Strict-Transport-Security", http_response.headers)

        http_response = self.client.post("/login", base_url="http://localhost")
        self.assertEqual(http_response.status_code, 400)
        self.assertNotIn("Set-Cookie", http_response.headers)

        https_response = self.client.get("/", base_url="https://localhost")
        self.assertEqual(https_response.status_code, 200)
        self.assertEqual(
            https_response.headers["Strict-Transport-Security"],
            "max-age=31536000"
        )

        self.register_and_login()
        for name in ("session_id", "csrf_token"):
            cookie = self.client.get_cookie(name)
            self.assertIsNotNone(cookie)
            self.assertTrue(cookie.secure)
            self.assertTrue(cookie.http_only)
            self.assertEqual(cookie.same_site, "Strict")

    def test_csrf_rejects_invalid_tokens(self):
        csrf_token = self.get_csrf_token("/login")
        other_token = ("A" if csrf_token[0] != "A" else "B") + csrf_token[1:]
        for form_token in ("", other_token, "\u00e9" + csrf_token[1:]):
            with self.subTest(form_token_length=len(form_token)):
                response = self.client.post(
                    "/login", data={"csrf_token": form_token}
                )
                self.assertEqual(response.status_code, 400)

        self.client.set_cookie("csrf_token", "", secure=True)
        response = self.client.post("/login", data={"csrf_token": ""})
        self.assertEqual(response.status_code, 400)
        self.assertTrue(self.client.get_cookie("csrf_token").value)

    def test_login_accepts_apostrophe_in_username(self):
        self.register_and_login("O'Connor")
        session = self.client.get_cookie("session_id").value
        self.assertEqual(auth.get_user_by_session(session)["username"], "O'Connor")

    def test_login_limits_by_username_and_recovers(self):
        auth.create_user("alice", MASTER_PASSWORD)
        csrf_token = self.get_csrf_token("/login")
        data = {
            "username": "alice",
            "password": "incorrect password",
            "csrf_token": csrf_token
        }

        with patch("auth.monotonic", return_value=125):
            for _ in range(auth.LOGIN_ATTEMPTS_PER_USERNAME):
                response = self.client.post("/login", data=data)
                self.assertEqual(response.status_code, 200)
                self.assertIn(b'value="alice"', response.data)
                self.assertNotIn(b"incorrect password", response.data)
                self.assertEqual(response.headers["Cache-Control"], "no-store")

            data["password"] = MASTER_PASSWORD
            response = self.client.post(
                "/login", data=data,
                environ_overrides={"REMOTE_ADDR": "127.0.0.2"}
            )
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.headers["Retry-After"], "55")
            self.assertIn(b"Easy there, cowboy.", response.data)
            self.assertIn(b'value="alice"', response.data)
            self.assertNotIn(MASTER_PASSWORD.encode(), response.data)
            self.assertIsNone(self.client.get_cookie("session_id"))

        with patch("auth.monotonic", return_value=180):
            response = self.client.post("/login", data=data)
            self.assertEqual(response.status_code, 302)
            self.assertIsNotNone(self.client.get_cookie("session_id"))

    def test_login_limit_by_address_across_usernames(self):
        csrf_token = self.get_csrf_token("/login")
        data = {"password": "example password", "csrf_token": csrf_token}
        with patch("auth.monotonic", return_value=125):
            for number in range(auth.LOGIN_ATTEMPTS_PER_ADDRESS):
                data["username"] = f"test-user-{number}"
                response = self.client.post("/login", data=data)
                self.assertEqual(response.status_code, 200)

            data["username"] = "different-test-user"
            self.assertEqual(self.client.post("/login", data=data).status_code, 429)

    def test_registered_admin_is_reserved_case_insensitively(self):
        csrf_token = self.get_csrf_token("/register")
        response = self.client.post("/register", data={
            "username": "  AdMiN  ",
            "password": MASTER_PASSWORD,
            "csrf_token": csrf_token
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Nice username. But pick another one.", response.data)
        self.assertIsNone(auth.authenticate_user("AdMiN", MASTER_PASSWORD))

    def test_home_easter_eggs_and_safe_error_pages(self):
        home = self.client.get("/")
        for message in (
            b"Found a floppy?",
            b"The password manager with a personality.",
            b"This vault gives you a little time.",
            b"The session ends, the key must go.",
            b"The elk can knock. The vault says no.",
            b"no floppy required."
        ):
            self.assertIn(message, home.data)
        source_top = home.data.split(b"<html", 1)[0]
        self.assertIn(b"<!-- Nice try, bro.", source_top)
        self.assertIn(b"<!-- Zero PHP. Still had to check who owns the vault. -->", source_top)
        self.assertEqual(home.data.count(b"Zero PHP."), 1)

        invalid = self.client.post("/login")
        self.assertEqual(invalid.status_code, 400)
        self.assertIn(b"400 REQUEST REJECTED", invalid.data)
        self.assertIn(b"terminal-screen", invalid.data)

        missing = self.client.get("/missing-page")
        self.assertEqual(missing.status_code, 404)
        self.assertIn(b"Wrong door.", missing.data)
        self.assertNotIn(b"/missing-page", missing.data)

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

    def test_entry_form_keeps_non_secret_fields_and_normalizes_notes(self):
        self.register_and_login()
        csrf = self.get_csrf_token("/vault/add")
        crlf_notes = "a" * 500 + "\r\n" + "b" * 499
        data = {
            "service": "Demo service",
            "username": "Demo login",
            "notes": crlf_notes,
            "password": "password-marker-" * 20,
            "csrf_token": csrf
        }

        response = self.client.post("/vault/add", data=data)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Password is too long.", response.data)
        self.assertIn(b'Demo service', response.data)
        self.assertIn(b'Demo login', response.data)
        self.assertIn(crlf_notes.replace("\r\n", "\n").encode(), response.data)
        self.assertNotIn(b"password-marker-", response.data)

        data["password"] = "test vault password"
        self.assertEqual(self.client.post("/vault/add", data=data).status_code, 302)
        session = self.client.get_cookie("session_id").value
        user = auth.get_user_by_session(session)
        entry = database.get_vault_entries(user["id"])[0]
        path = f"/vault/{entry['id']}/edit"

        data["notes"] = "z" * 499 + "\r\n" + "y" * 500
        self.assertEqual(self.client.post(path, data=data).status_code, 302)
        self.assertIn(data["notes"].replace("\r\n", "\n").encode(),
                      self.client.get(path).data)

    def test_database_does_not_store_plaintext_vault_fields(self):
        self.register_and_login()
        fields = {
            "service": "unique service marker",
            "username": "unique username marker",
            "password": "unique password marker",
            "notes": "unique notes marker"
        }
        response = self.client.post("/vault/add", data={
            **fields, "csrf_token": self.get_csrf_token("/vault/add")
        })
        self.assertEqual(response.status_code, 302)
        session = self.client.get_cookie("session_id").value
        user = auth.get_user_by_session(session)
        entry = database.get_vault_entries(user["id"])[0]
        stored_bytes = database.DATABASE_PATH.read_bytes()
        for value in fields.values():
            self.assertNotIn(value.encode(), stored_bytes)

        key = auth.get_session_key(session)
        try:
            self.assertEqual(
                decrypt_entry(key, entry["encrypted_data"], entry["nonce"]),
                fields
            )
        finally:
            wipe_buffer(key)

    def test_vault_pages_escape_entry_fields_and_disable_caching(self):
        self.register_and_login()
        csrf_token = self.get_csrf_token("/vault/add")
        marker = "<b>Example</b>"
        response = self.client.post("/vault/add", data={
            "service": marker,
            "username": marker,
            "notes": marker,
            "password": "example password",
            "csrf_token": csrf_token
        })
        self.assertEqual(response.status_code, 302)
        session = self.client.get_cookie("session_id").value
        user = auth.get_user_by_session(session)
        entry = database.get_vault_entries(user["id"])[0]

        for path in ("/vault", f"/vault/{entry['id']}/edit"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertEqual(response.data.count(b"&lt;b&gt;Example&lt;/b&gt;"), 3)
                self.assertNotIn(marker.encode(), response.data)

    def test_other_user_cannot_edit_or_delete_through_routes(self):
        self.register_and_login()
        csrf_token = self.get_csrf_token("/vault/add")
        response = self.client.post("/vault/add", data={
            "service": "Private service",
            "password": "example password",
            "csrf_token": csrf_token
        })
        self.assertEqual(response.status_code, 302)
        session = self.client.get_cookie("session_id").value
        user = auth.get_user_by_session(session)
        entry = database.get_vault_entries(user["id"])[0]
        path = f"/vault/{entry['id']}"

        self.client = app_module.app.test_client()
        self.register_and_login("bob")
        csrf_token = self.get_csrf_token("/vault")
        response = self.client.get(path + "/edit")
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(b"Private service", response.data)
        self.assertEqual(response.data, self.client.get("/missing-page").data)
        response = self.client.post(path + "/edit", data={
            "service": "Changed service",
            "password": "changed password",
            "csrf_token": csrf_token
        })
        self.assertEqual(response.status_code, 404)
        response = self.client.post(path + "/delete", data={"csrf_token": csrf_token})
        self.assertEqual(response.status_code, 404)

        stored = database.get_vault_entry(entry["id"], user["id"])
        self.assertIsNotNone(stored)
        self.assertEqual(stored["encrypted_data"], entry["encrypted_data"])
        self.assertEqual(stored["nonce"], entry["nonce"])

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
        self.assertIn(b"A clean slate.", self.client.get("/vault").data)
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

    def test_session_key_snapshot_is_independent(self):
        stored_key = bytearray(range(1, 33))
        auth.store_session_key("test-session", stored_key)
        snapshot = auth.get_session_key("test-session")
        try:
            self.assertIsNot(snapshot, stored_key)
            self.assertEqual(snapshot, stored_key)
            auth.remove_session_key("test-session")
            self.assertIsNone(auth.get_session_key("test-session"))
            self.assertEqual(stored_key, bytearray(32))
            self.assertEqual(snapshot, bytearray(range(1, 33)))
        finally:
            wipe_buffer(snapshot)

    def test_request_key_is_wiped_even_when_request_is_rejected(self):
        self.register_and_login()
        session = self.client.get_cookie("session_id").value
        stored_key = auth._session_keys[session]
        request_keys = []

        def record_request_key(token):
            key = auth.get_session_key(token)
            request_keys.append(key)
            return key

        with patch.object(app_module, "get_session_key", side_effect=record_request_key):
            self.assertEqual(self.client.get("/vault").status_code, 200)
            self.assertEqual(self.client.post("/vault/add").status_code, 400)

        self.assertEqual(len(request_keys), 2)
        for key in request_keys:
            self.assertIsNot(key, stored_key)
            self.assertEqual(key, bytearray(32))
        self.assertTrue(any(stored_key))

    def test_logout_wipes_session_key(self):
        self.register_and_login()

        session_token = self.client.get_cookie(
            "session_id"
        ).value
        key = auth._session_keys[session_token]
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
        key = auth._session_keys[session_token]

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
        response = self.client.get("/vault", follow_redirects=True)
        self.assertIn(b"Vault locked. Log in to open it again.", response.data)

    def test_log_paths_escape_control_characters(self):
        with app_module.app.test_request_context():
            from flask import request
            request.path = "/sample\npath"
            with self.assertLogs("password_manager", level="INFO") as logs:
                app_module.log_request(app_module.app.response_class())

        message = logs.records[0].getMessage()
        self.assertIn(r"/sample\npath", message)
        self.assertNotIn("\n", message)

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
