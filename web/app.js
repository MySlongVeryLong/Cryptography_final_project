// Token lives here after login (lost if you refresh the page).
let token = null;

const output = document.getElementById("output");

function show(data) {
  output.textContent = JSON.stringify(data, null, 2);
}

async function call(url, options = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = { message: text.trim() };
  }
  show({ status: res.status, ...data });
}

function authed(url, button) {
  button.addEventListener("click", () => {
    if (!token) {
      show({ error: "login first" });
      return;
    }
    call(url, { headers: { Authorization: "Bearer " + token } });
  });
}

document.getElementById("loginBtn").addEventListener("click", async () => {
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;
  const res = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  const data = await res.json();
  if (res.ok) {
    token = data.token;
  }
  show({ status: res.status, ...data });
});

authed("/api/profile", document.getElementById("profileBtn"));
authed("/api/admin", document.getElementById("adminBtn"));
