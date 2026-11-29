# Web-Based Secure Password Manager

**Final Project Report**  
Danila Karotam  
ICS0027 Web Application Security

## 1. Introduction

I started thinking about building a password manager before this course. I often forgot passwords, and some of the important ones ended up in a notebook. By my third year of studying cybersecurity, I had started thinking more about how much people trust the software they use with their data. I wanted to build something I would actually use and understand what I was asking its users to trust.

Ali, I still remember how enthusiastically you introduced the course and the project in the first lecture. I wanted to start working on it right away. As the course went on, I kept a list of things I wanted to try in the application. HTTPS was one of them. Another was opening DevTools and following a request to see what the browser sent and what the server checked.

I wanted to be able to save a password, copy it without showing it on screen, and use a second account to check that it could not see my entries. I also wanted the app to feel like something I would enjoy using. I used the same project for Secure Programming. This report focuses on how it protects credentials in transit and at rest and keeps users' vaults separate.

## 2. Implementation

### 2.1 Architecture and data flow

Figure 1 shows where HTTPS ends, where the application checks access and where the encrypted entries are stored.

```text
Browser  <--- HTTPS --->  Flask server  <--- SQL --->  SQLite
Forms and session cookie     Authentication              Password hashes
Jinja HTML and clipboard     Ownership and CSRF           Sessions and expiry
                             Vault encryption             Encrypted entries
```

*Figure 1. Browser, Flask and SQLite data flow.*

The main trust boundary is between the browser and Flask. Browser input is untrusted, including IDs in URLs, cookies and form values. The server decides who owns a record. SQLite stores the encrypted vault, while the key for an unlocked vault stays in Flask process memory.

The master password is verified with an Argon2id password hash. For the vault key, the application derives a separate 256-bit key with Argon2id using a random 16-byte salt per user, 64 MiB of memory, three iterations and parallelism of four . Each save uses AES-256-GCM with a fresh random 12-byte nonce. The service name, vault username, password and notes are encrypted together. SQLite stores the ciphertext with its authentication tag, the nonce, the record and owner IDs, and the creation time.

### 2.2 TLS and sessions

The application listens only over HTTPS on the loopback address. Flask also rejects insecure requests before session or form processing, so an accidental HTTP server configuration cannot serve the vault. The development server uses a self-signed certificate. A public deployment would need a trusted certificate.

After login, the server creates a random session token and stores the token, user ID and expiry in SQLite. A successful login replaces the existing session token. The session lasts 30 minutes from login. Logout deletes the session and wipes the mutable vault key buffer. After a server restart, the old session cannot unlock the vault because its key is gone.

The session and CSRF cookies use `Secure`, `HttpOnly` and `SameSite=Strict`. HTTPS responses include HSTS.

I remember hearing in the first lecture that C++ gives you more control over memory. I chose Python anyway because I wanted to find out what I could control and where the limits were. The review made that question concrete when it found that logout could wipe a key that a different request was still using.

A request gets a copy of the vault key under the same lock that protects session key deletion. The request uses that copy and wipes it when it finishes, including when a later check rejects the request. Logout and session expiry wipe the stored key. This prevents a concurrent logout from changing a key already in use. The buffer wipe applies to mutable buffers controlled by the application.

The app accepts up to five login attempts per username and thirty per client address in each 60-second window. It checks the limit before verifying the password and responds with `429` and `Retry-After` when a limit is reached. The counters are stored in the local process and reset on restart. The app logs a `login_rate_limited` event without recording the supplied credentials.

After a failed login, the form keeps the submitted username so it only asks for the password again. The server never includes the submitted password in the returned HTML. Login POST responses also use `Cache-Control: no-store`.

### 2.3 Request and record checks

Each POST form sends a CSRF token. Flask checks that both tokens are in the expected URL-safe format, then compares the form value and cookie in constant time. Missing, malformed and mismatched tokens return a generic 400 before the requested action. The cookie uses `SameSite=Strict` as another layer.

Queries use bound parameters, so special characters in a username are passed as data. Record reads, updates and deletes check both the entry ID and the logged-in user's ID. The list query also filters by user. **Copy password** uses the same owner check and decrypts only the selected record. Vault responses, including the list, edit form and copy response, use `Cache-Control: no-store`. The browser copies the password to the clipboard and does not insert it into the page.

The decision to copy passwords without showing them came partly from something I noticed at work. While using a site there, I found that it exposed a password where I did not expect it to appear. I reported it, and it made me check more carefully what my own application sends to the browser. For this vault, I wanted the normal page to leave saved passwords off the screen and make copying a separate action.

Flask validates field lengths and required fields on the server. Jinja escapes vault values when rendering HTML. The Content Security Policy limits scripts and styles to the application origin. The app also disables framing and sends `X-Content-Type-Options: nosniff` .

### 2.4 Errors and logging

The app returns generic 400, 404 and 500 pages. A request for another user's record gets the same 404 page as a missing record. The error pages have a short retro-terminal animation and preserve the original status codes. Normal logs use named events and include the method, path, status or internal IDs as appropriate. Paths are quoted and control characters are escaped so one path stays on one line. Request bodies, passwords, cookies, keys and tracebacks are excluded from normal logging.

I like the look of the Apple II, so I used it for the error pages. I kept the vault itself simple because I wanted it to feel like something I could actually use.

## 3. Security Analysis

### 3.1 Test cases and results

The Checkpoint 3 test evidence records manual checks on the earlier version. The final automated suite uses temporary SQLite databases and test credentials. The table distinguishes historical evidence, current regression tests and the browser check.

When I tested the app myself, I used two accounts, inspected what the browser sent in DevTools and checked what happened when a token was missing. I kept asking myself what I would look at first if I could only see the website. I often expected one result, saw something different, went back to the code and tried again. That back and forth was one of the parts of the project I enjoyed most.

The review found that concurrent requests shared a mutable session key, that request paths could break the format of a log line, and that some invalid CSRF values were not handled correctly. The fixes keep the key local to the request, quote log paths and validate tokens before comparing them. The form also keeps non-secret fields on validation errors and normalizes line endings in notes before checking their length.

| Check | Observed result |
|---|---|
| SQL injection on the login form | In the Checkpoint 3 manual check, the input did not bypass login. A final automated test confirms that an apostrophe in a valid username is handled as ordinary data. |
| Stored XSS and HTML injection in vault fields | The Checkpoint 3 checks showed that the inputs rendered as text. The final suite also checks that harmless test markup is escaped in both the vault list and edit form. |
| CSRF token validation | Tests confirm that missing, empty, mismatched and non-ASCII tokens return 400. An empty cookie and empty form field are rejected. |
| Access to a different user's entry | The edit page, submitted edit and delete request returned 404 for the second account. The encrypted record and nonce stayed unchanged. |
| Logout and expiry | The old session could not open the vault. The expired session and its key were removed when cleanup ran. |
| Generic errors and encrypted storage | Error pages stay generic. A regression test verifies that the four submitted vault fields do not appear as plaintext in the temporary SQLite file and that the stored entry decrypts correctly. |
| Key lifetime and log formatting | Tests verify that a request key is independent of the stored key and is wiped on both successful and rejected requests. Another test verifies that control characters in a path are escaped in the application log. |
| Final test suite | All 25 automated tests passed under Python 3.11. The suite also covers login limits, expired sessions, vault cache headers and form validation. |
| Final HTTPS and browser check | The TLS listener did not serve a plaintext HTTP request. Chrome negotiated TLS 1.3, received HSTS and verified the cookie flags. Registration, login, adding, editing, copying, logout, logging in again and deleting worked over TLS. |

For the HTTPS check, the isolated Chrome context accepted the self-signed development certificate. The test confirmed the local TLS connection and the application behaviour over it. A normal browser may still warn about the certificate, especially after a server restart generates a new one. A separate restart check showed that a fresh process rejected the old session while the saved record was available after a new login.

Run the automated suite from the project root:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### 3.2 Remaining risks

A weak master password is still vulnerable to offline guessing if the database is stolen. SQLite stores the session token itself. Someone who obtains a still-active token may be able to use its session while the server retains the matching key. A compromised browser or server can expose unlocked data, and password copying can leave it in clipboard history.

The login limit works within one process. Repeated failed attempts for a known username can temporarily block the legitimate user. Registration still reports duplicate usernames, and the login paths for existing and unknown users can take different amounts of time. A public deployment would need trusted TLS, shared rate limits across workers and more controls for these cases.

## 4. Conclusion

Testing the controls separately made it easier to see what each one did. I had seen the HTTPS checks pass, but when I opened the app in my usual browser, I still got the certificate warning and the page took longer than I expected to load. The certificate explains the warning. I did not establish why the page took longer that time. It was a reminder to check the whole workflow in the browser I plan to use for the demo, from opening the page to copying a test password.

If I started again, I would think earlier about how to run the app on my own server. I would like to be able to open it without starting it by hand. This version was built for local use. Making it public would change what I would need to handle, especially certificates, login abuse and monitoring. I would want to think about those things from the beginning if other people were going to trust it with their passwords.

## Use of AI tools

I wrote parts of the application myself and used Codex to help implement and review other parts. I had a clear idea of what I wanted the password manager to do, but I did not always know how to build it. I spent time going through the changes, following the requests through the code, and trying the features myself. I wanted to be able to explain why the code worked when someone asked me about it.

AI helped me most with preparing tests. I went through the cases to understand what each test checked and what a failure would tell me.

A final AI-assisted code review found a bug I had not expected. Logging out could wipe the key while another request was still using it. I spent more than an hour tracing what happened and working through how to rewrite the key handling. That was when the difference between the key stored for a session and the copy used by a single request really clicked for me.

### Final thoughts

I enjoy writing in Markdown. While working on this report, I kept opening the preview to see how each change looked. By the time you read this, it will be a PDF, but for me it came together one edit and one preview at a time.
## References

1. TalTech. *ICS0027 Web Application Security: Project Instructions*, Section 4.
2. Biryukov, A., Dinu, D., Khovratovich, D., and Josefsson, S. (2021). [RFC 9106: Argon2 Memory-Hard Function](https://www.rfc-editor.org/rfc/rfc9106.html).
3. Dworkin, M. (2007). [NIST SP 800-38D: Galois/Counter Mode](https://csrc.nist.gov/pubs/sp/800/38/d/final).
4. Pallets Projects. [Flask Security Considerations](https://flask.palletsprojects.com/en/stable/web-security/).
5. OWASP Foundation. [Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).
