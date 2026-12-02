// The token lives here after login (lost if you refresh the page)
let token = null;

const output = document.getElementById("output");

function show(data) {
  output.textContent = JSON.stringify(data, null, 2);
}

// 1. Login: send username + password, get a token back
document.getElementById("loginBtn").addEventListener("click", async () => {
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;

  const res = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }), // JS object -> JSON text
  });

  const data = await res.json(); // JSON text -> JS object

  if (res.ok) {
    token = data.token;
  }
  show({ status: res.status, ...data });
});

// 2. Protected route: send the token in the Authorization header
document.getElementById("profileBtn").addEventListener("click", async () => {
  const res = await fetch("/api/profile", {
    headers: { Authorization: "Bearer " + token },
  });

  const data = await res.json();
  show({ status: res.status, ...data });
});
