import secrets
import sqlite3
import time
from functools import wraps
from math import ceil
from threading import Lock
from time import monotonic

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask import g, redirect, url_for

from crypto import wipe_buffer
from database import get_connection


password_hasher = PasswordHasher()

SESSION_LIFETIME = 30 * 60
LOGIN_WINDOW_SECONDS = 60
LOGIN_ATTEMPTS_PER_USERNAME = 5
LOGIN_ATTEMPTS_PER_ADDRESS = 30

_session_keys = {}
_session_keys_lock = Lock()
_login_attempts = {}
_login_window = None
_login_lock = Lock()


def check_login_limit(username, address):
    global _login_window

    username_key = ("username", username)
    address_key = ("address", address)

    with _login_lock:
        now = monotonic()
        window = int(now // LOGIN_WINDOW_SECONDS)
        if window != _login_window:
            _login_attempts.clear()
            _login_window = window

        username_attempts = _login_attempts.get(username_key, 0)
        address_attempts = _login_attempts.get(address_key, 0)
        if (
            username_attempts >= LOGIN_ATTEMPTS_PER_USERNAME
            or address_attempts >= LOGIN_ATTEMPTS_PER_ADDRESS
        ):
            return ceil((window + 1) * LOGIN_WINDOW_SECONDS - now)

        _login_attempts[username_key] = username_attempts + 1
        _login_attempts[address_key] = address_attempts + 1
        return 0


def create_user(username, password):
    password_hash = password_hasher.hash(password)
    vault_salt = secrets.token_bytes(16)

    connection = get_connection()

    try:
        connection.execute(
            """
            INSERT INTO users (username, password_hash, vault_salt)
            VALUES (?, ?, ?)
            """,
            (username, password_hash, vault_salt)
        )

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


def authenticate_user(username, password):
    connection = get_connection()

    user = connection.execute(
        """
        SELECT id, username, password_hash, vault_salt
        FROM users
        WHERE username = ?
        """,
        (username,)
    ).fetchone()

    connection.close()

    if user is None:
        return None

    try:
        password_hasher.verify(
            user["password_hash"],
            password
        )

        return user

    except VerifyMismatchError:
        return None


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    expires_at = int(time.time()) + SESSION_LIFETIME

    connection = get_connection()

    connection.execute(
        """
        INSERT INTO sessions (token, user_id, expires_at)
        VALUES (?, ?, ?)
        """,
        (token, user_id, expires_at)
    )

    connection.commit()
    connection.close()

    return token


def store_session_key(token, key):
    with _session_keys_lock:
        _session_keys[token] = key


def get_session_key(token):
    with _session_keys_lock:
        key = _session_keys.get(token)
        return None if key is None else bytearray(key)


def remove_session_key(token):
    with _session_keys_lock:
        key = _session_keys.pop(token, None)
        if key is not None:
            wipe_buffer(key)


def cleanup_expired_sessions():
    current_time = int(time.time())
    connection = get_connection()

    expired_sessions = connection.execute(
        """
        SELECT token
        FROM sessions
        WHERE expires_at <= ?
        """,
        (current_time,)
    ).fetchall()

    connection.execute(
        "DELETE FROM sessions WHERE expires_at <= ?",
        (current_time,)
    )

    connection.commit()
    connection.close()

    for session in expired_sessions:
        remove_session_key(session["token"])

    return len(expired_sessions)


def get_user_by_session(token):
    if token is None:
        return None

    current_time = int(time.time())

    connection = get_connection()

    user = connection.execute(
        """
        SELECT users.id, users.username
        FROM sessions
        JOIN users ON users.id = sessions.user_id
        WHERE sessions.token = ?
          AND sessions.expires_at > ?
        """,
        (token, current_time)
    ).fetchone()

    connection.close()

    return user


def delete_session(token):
    if token is None:
        return

    connection = get_connection()

    connection.execute(
        "DELETE FROM sessions WHERE token = ?",
        (token,)
    )

    connection.commit()
    connection.close()

    remove_session_key(token)


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            if g.session_token is not None:
                return redirect(url_for("login", locked="1"))
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped_view
