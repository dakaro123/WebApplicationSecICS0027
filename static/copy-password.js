async function getPassword(form) {
    const response = await fetch(form.action, {
        method: "POST",
        body: new FormData(form),
        mode: "same-origin",
        redirect: "error",
        cache: "no-store"
    });

    if (!response.ok) {
        throw new Error("Password request failed");
    }

    const { password } = await response.json();
    return new Blob([password], { type: "text/plain" });
}

let copying = false;

for (const form of document.querySelectorAll(".copy-password")) {
    const button = form.querySelector("button");
    const status = form.querySelector("[role='status']");
    button.disabled = false;

    button.addEventListener("click", async () => {
        if (copying) {
            return;
        }

        if (!navigator.clipboard?.write || !window.ClipboardItem) {
            status.textContent = "Clipboard is unavailable. Use localhost or HTTPS in a supported browser.";
            return;
        }

        copying = true;
        button.disabled = true;
        status.textContent = "";

        try {
            // Start the clipboard write during the click, while the POST is pending.
            const password = getPassword(form);
            const item = new ClipboardItem({ "text/plain": password });
            await Promise.all([password, navigator.clipboard.write([item])]);
            status.textContent = "Password copied.";
        } catch {
            status.textContent = "Could not copy the password. Check clipboard access and refresh the vault.";
        } finally {
            copying = false;
            button.disabled = false;
        }
    });
}
