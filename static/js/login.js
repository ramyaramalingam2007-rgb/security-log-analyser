/* Login page form handler (kept external to honor strict CSP) */

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("login-form");
  if (!form) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("login-error");
    const btn = document.getElementById("login-submit");
    errBox.style.display = "none";
    btn.disabled = true;
    btn.textContent = "Authenticating...";
    try {
      await window.SentinelAPI.apiFetch("/api/auth/login", {
        method: "POST",
        body: {
          username: document.getElementById("username").value.trim(),
          password: document.getElementById("password").value,
        },
      });
      const nextUrl = form.getAttribute("data-next") || "/";
      window.location.href = nextUrl.startsWith("/") ? nextUrl : "/";
    } catch (err) {
      errBox.textContent = err.message || "Authentication failed.";
      errBox.style.display = "block";
      btn.disabled = false;
      btn.textContent = "Sign In to Console";
    }
  });
});
