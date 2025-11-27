async function updateHoneypotStatus() {
    try {
        const res = await fetch("/api/honeypot/status");
        const data = await res.json();

        const el = document.getElementById("hp-state");
        if (!el) return;

        if (data.running) {
            el.textContent = "Active";
            el.style.color = "#0f0";  // green
        } else {
            el.textContent = "Inactive";
            el.style.color = "#f00";  // red
        }
    } catch (err) {
        console.error("Status check failed:", err);
    }
}

setInterval(updateHoneypotStatus, 1500); // check every 1.5s
updateHoneypotStatus(); // run on page load
