# Web-Based Secure Password Manager

Semester project for ICS0027 Web Application Security and ICS0022 Secure Programming.

The same Flask application is used for both courses. Web Application Security
focuses on sessions, access control and protection against common web attacks.
Secure Programming focuses on encryption, key handling, memory and input validation.
The Web Application Security notes and report are in [docs/websec](docs/websec).

## Run locally

Use Python 3.11. Open PowerShell in the project folder and run:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Open [https://127.0.0.1:5000/](https://127.0.0.1:5000/) in your browser.
The app creates `password_manager.db` in the project folder on first run.
Press **Ctrl+C** in PowerShell to stop the app.

The app accepts HTTPS only. The local development certificate is self-signed,
so the browser may show a warning. Use this address and test credentials for
the local demo. A public deployment would need a trusted certificate.

## User manual

1. Choose **Register** and enter a username (3–50 characters) and a master
   password (12–128 characters). Keep the master password somewhere safe.
   The app has no password reset.
   If you see **Too many login attempts**, wait a minute before trying again.
2. **Login** with the account you just created, then choose **Add new entry**.
   Enter a service name and a password. Username and notes are optional.
3. Use **Copy password** from the vault to paste the saved password where you
   need it. The password stays off the page. If copying fails, open the app
   at the local address above and check your browser's clipboard permissions.
   The password can remain in your system's clipboard history.
4. Use **Edit** to update an entry. Leave **New password** empty to keep the
   saved password. Use **Delete** to remove an entry permanently.
5. Select **Logout** when you are done. The session also expires 30 minutes
   after login. After restarting the app, log in again to open the same vault.

If you see **Unavailable entry**, the app could not decrypt that entry. You can
still use the other entries or delete the unavailable one.

## How the vault is protected

- The master password is hashed with Argon2id. A separate key derived from that
  password encrypts vault entries with AES-256-GCM.
- The server checks record ownership and validates submitted fields. POST forms
  use CSRF tokens. SQL queries use parameters, and Jinja escapes template output.
- Login attempts are limited to five per username and thirty per client address
  in each 60-second window. The counters reset when the server restarts.
- Vault responses have `Cache-Control: no-store` so HTTP caches do not store
  the private vault pages or copied passwords.
- The vault key stays in server memory during the session. The app overwrites
  the mutable key buffer when the session is removed. Python and its libraries
  can still create temporary copies that the app cannot reliably wipe.
- The app logs events such as sign-in attempts and vault changes. It does not
  log stored passwords, master passwords or vault keys.

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests use temporary SQLite databases. They cover encryption, input
validation, HTTPS enforcement, login limits, record ownership, HTML escaping,
password copying, session cleanup, logging and the full entry lifecycle.
