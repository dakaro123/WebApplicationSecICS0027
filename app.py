import logging
import secrets

from cryptography.exceptions import InvalidTag
from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for
)
from werkzeug.exceptions import HTTPException

from auth import (
    SESSION_LIFETIME,
    authenticate_user,
    cleanup_expired_sessions,
    create_session,
    create_user,
    delete_session,
    get_session_key,
    get_user_by_session,
    login_required,
    store_session_key,
)
from crypto import (
    decrypt_entry,
    derive_vault_key,
    encrypt_entry,
)
from database import (
    add_vault_entry,
    delete_vault_entry,
    get_vault_entries,
    get_vault_entry,
    init_db,
    update_vault_entry,
)


app = Flask(__name__)
USE_HTTPS = False
app.config["DETAILED_ERROR_LOGS"] = False

USERNAME_MIN_LENGTH = 3
USERNAME_MAX_LENGTH = 50
MASTER_PASSWORD_MIN_LENGTH = 12
MASTER_PASSWORD_MAX_LENGTH = 128
SERVICE_MAX_LENGTH = 100
ENTRY_USERNAME_MAX_LENGTH = 100
ENTRY_PASSWORD_MAX_LENGTH = 256
NOTES_MAX_LENGTH = 1000

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
logger = logging.getLogger("password_manager")


@app.before_request
def load_logged_in_user():
    cleanup_expired_sessions()

    token = request.cookies.get("session_id")

    g.session_token = token
    g.user = get_user_by_session(token)

    if (
        g.user is not None
        and get_session_key(token) is None
    ):
        delete_session(token)
        g.user = None


@app.before_request
def protect_from_csrf():
    csrf_token = request.cookies.get("csrf_token")

    if csrf_token is None:
        csrf_token = secrets.token_urlsafe(32)

    g.csrf_token = csrf_token

    if request.method == "POST":
        form_token = request.form.get("csrf_token", "")

        if not secrets.compare_digest(
            csrf_token,
            form_token
        ):
            abort(400)


@app.after_request
def log_request(response):
    logger.info(
        "event=request method=%s path=%s status=%s",
        request.method,
        request.path,
        response.status_code
    )
    return response


@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    if USE_HTTPS:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000"
        )

    if hasattr(g, "csrf_token"):
        response.set_cookie(
            "csrf_token",
            g.csrf_token,
            max_age=SESSION_LIFETIME,
            httponly=True,
            samesite="Strict",
            secure=USE_HTTPS,
        )

    return response


@app.errorhandler(400)
def bad_request(error):
    logger.warning(
        "event=http_error method=%s path=%s status=400",
        request.method,
        request.path
    )
    return render_template(
        "error.html",
        message="Invalid request."
    ), 400


@app.errorhandler(404)
def page_not_found(error):
    logger.warning(
        "event=http_error method=%s path=%s status=404",
        request.method,
        request.path
    )
    return render_template(
        "error.html",
        message="Page not found."
    ), 404


@app.errorhandler(500)
def internal_server_error(error):
    logger.error(
        "event=http_error method=%s path=%s status=500",
        request.method,
        request.path
    )
    return render_template(
        "error.html",
        message="Internal server error."
    ), 500


@app.errorhandler(Exception)
def unexpected_error(error):
    if isinstance(error, HTTPException):
        return error

    if app.config["DETAILED_ERROR_LOGS"]:
        logger.exception(
            "event=unexpected_error method=%s path=%s",
            request.method,
            request.path
        )

    else:
        logger.error(
            "event=unexpected_error "
            "type=%s method=%s path=%s",
            type(error).__name__,
            request.method,
            request.path
        )

    return render_template(
        "error.html",
        message="Internal server error."
    ), 500


@app.route("/")
def index():
    return render_template("index.html")


def validate_vault_entry(
    service,
    username,
    password,
    notes,
    password_required
):
    if not service:
        return "Service name is required."

    if len(service) > SERVICE_MAX_LENGTH:
        return "Service name is too long."

    if len(username) > ENTRY_USERNAME_MAX_LENGTH:
        return "Username is too long."

    if password_required and not password:
        return "Password is required."

    if len(password) > ENTRY_PASSWORD_MAX_LENGTH:
        return "Password is too long."

    if len(notes) > NOTES_MAX_LENGTH:
        return "Notes are too long."

    return None


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        username = request.form.get(
            "username",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        if len(username) < USERNAME_MIN_LENGTH:
            error = (
                "Username must be at least 3 characters."
            )

        elif len(username) > USERNAME_MAX_LENGTH:
            error = "Username is too long."

        elif len(password) < MASTER_PASSWORD_MIN_LENGTH:
            error = (
                "Master password must be at least 12 characters."
            )

        elif len(password) > MASTER_PASSWORD_MAX_LENGTH:
            error = "Master password is too long."

        elif not create_user(username, password):
            error = "Username already exists."
            logger.warning(
                "event=registration_failed "
                "reason=username_exists"
            )

        else:
            logger.info("event=registration_success")
            return redirect(url_for("login"))

    return render_template(
        "register.html",
        error=error
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get(
            "username",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        if (
            not username
            or len(username) > USERNAME_MAX_LENGTH
            or not password
            or len(password) > MASTER_PASSWORD_MAX_LENGTH
        ):
            error = "Invalid username or password."
            logger.warning("event=login_failed")

        else:
            user = authenticate_user(
                username,
                password
            )

            if user is None:
                error = "Invalid username or password."
                logger.warning("event=login_failed")

            else:
                old_token = request.cookies.get(
                    "session_id"
                )

                delete_session(old_token)

                vault_key = derive_vault_key(
                    password,
                    user["vault_salt"]
                )

                token = create_session(user["id"])

                store_session_key(
                    token,
                    vault_key
                )

                logger.info(
                    "event=login_success user_id=%s",
                    user["id"]
                )

                response = redirect(
                    url_for("vault")
                )

                response.set_cookie(
                    "session_id",
                    token,
                    max_age=SESSION_LIFETIME,
                    httponly=True,
                    samesite="Strict",
                    secure=USE_HTTPS,
                )

                return response

    return render_template(
        "login.html",
        error=error
    )


@app.route("/logout", methods=["POST"])
def logout():
    token = request.cookies.get("session_id")

    delete_session(token)

    if g.user is not None:
        logger.info(
            "event=logout user_id=%s",
            g.user["id"]
        )

    response = redirect(
        url_for("login")
    )

    response.delete_cookie(
        "session_id"
    )

    return response


def read_vault_entry(key, entry):
    try:
        return decrypt_entry(key, entry["encrypted_data"], entry["nonce"])
    except (InvalidTag, ValueError):
        logger.warning(
            "event=vault_entry_unreadable user_id=%s entry_id=%s",
            g.user["id"],
            entry["id"]
        )
        return None


@app.route("/vault")
@login_required
def vault():
    database_entries = get_vault_entries(
        g.user["id"]
    )

    key = get_session_key(
        g.session_token
    )

    entries = []

    for entry in database_entries:
        decrypted = read_vault_entry(key, entry)
        if decrypted is None:
            entries.append({"id": entry["id"], "unreadable": True})
            continue

        entries.append({
            "id": entry["id"],
            "service": decrypted["service"],
            "username": decrypted["username"],
            "notes": decrypted["notes"],
        })

    return render_template(
        "vault.html",
        entries=entries
    )


@app.route(
    "/vault/add",
    methods=["GET", "POST"]
)
@login_required
def add_entry():
    error = None

    if request.method == "POST":
        service = request.form.get(
            "service",
            ""
        ).strip()

        username = request.form.get(
            "username",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        notes = request.form.get(
            "notes",
            ""
        ).strip()

        error = validate_vault_entry(
            service,
            username,
            password,
            notes,
            password_required=True
        )

        if error is None:
            key = get_session_key(
                g.session_token
            )

            encrypted_data, nonce = encrypt_entry(
                key,
                service,
                username,
                password,
                notes
            )

            add_vault_entry(
                g.user["id"],
                encrypted_data,
                nonce
            )

            logger.info(
                "event=vault_entry_added user_id=%s",
                g.user["id"]
            )

            return redirect(
                url_for("vault")
            )

    return render_template(
        "entry_form.html",
        form_title="Add entry",
        error=error,
        entry={},
        is_edit=False
    )


@app.route("/vault/<int:entry_id>/copy", methods=["POST"])
@login_required
def copy_password(entry_id):
    entry = get_vault_entry(entry_id, g.user["id"])
    if entry is None:
        abort(404)

    key = get_session_key(g.session_token)
    if key is None:
        return redirect(url_for("login"))

    decrypted = read_vault_entry(key, entry)
    if decrypted is None:
        abort(404)

    response = jsonify(password=decrypted["password"])
    response.headers["Cache-Control"] = "no-store"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

    logger.info(
        "event=vault_password_retrieved user_id=%s entry_id=%s",
        g.user["id"],
        entry_id
    )
    return response


@app.route(
    "/vault/<int:entry_id>/edit",
    methods=["GET", "POST"]
)
@login_required
def edit_entry(entry_id):
    database_entry = get_vault_entry(
        entry_id,
        g.user["id"]
    )

    if database_entry is None:
        abort(404)

    key = get_session_key(
        g.session_token
    )

    decrypted = read_vault_entry(key, database_entry)
    if decrypted is None:
        abort(404)

    entry = {
        "service": decrypted["service"],
        "username": decrypted["username"],
        "notes": decrypted["notes"],
    }

    error = None

    if request.method == "POST":
        service = request.form.get(
            "service",
            ""
        ).strip()

        username = request.form.get(
            "username",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        notes = request.form.get(
            "notes",
            ""
        ).strip()

        error = validate_vault_entry(
            service,
            username,
            password,
            notes,
            password_required=False
        )

        if error is None:
            if not password:
                password = decrypted["password"]

            encrypted_data, nonce = encrypt_entry(
                key,
                service,
                username,
                password,
                notes
            )

            updated = update_vault_entry(
                entry_id,
                g.user["id"],
                encrypted_data,
                nonce
            )
            if not updated:
                abort(404)

            logger.info(
                "event=vault_entry_updated "
                "user_id=%s entry_id=%s",
                g.user["id"],
                entry_id
            )

            return redirect(
                url_for("vault")
            )

        entry = {
            "service": service,
            "username": username,
            "notes": notes,
        }

    return render_template(
        "entry_form.html",
        form_title="Edit entry",
        error=error,
        entry=entry,
        is_edit=True
    )


@app.route(
    "/vault/<int:entry_id>/delete",
    methods=["POST"]
)
@login_required
def remove_entry(entry_id):
    deleted = delete_vault_entry(
        entry_id,
        g.user["id"]
    )
    if not deleted:
        abort(404)

    logger.info(
        "event=vault_entry_deleted "
        "user_id=%s entry_id=%s",
        g.user["id"],
        entry_id
    )

    return redirect(
        url_for("vault")
    )


if __name__ == "__main__":
    init_db()

    ssl_context = "adhoc" if USE_HTTPS else None
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False,
        threaded=True,
        ssl_context=ssl_context
    )
