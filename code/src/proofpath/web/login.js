"use strict";

const form = document.querySelector("#signin-form");
const username = document.querySelector("#signin-user");
const password = document.querySelector("#signin-password");
const toggle = document.querySelector("#signin-toggle");
const submit = document.querySelector("#signin-submit");
const message = document.querySelector("#signin-message");

toggle.onclick = () => {
  const show = password.type === "password";
  password.type = show ? "text" : "password";
  toggle.textContent = show ? "Hide password" : "Show password";
};

form.onsubmit = async event => {
  event.preventDefault();
  message.textContent = "";
  message.hidden = true;
  submit.disabled = true;
  submit.textContent = "Signing in…";
  try {
    const response = await fetch("/api/login", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({username: username.value.trim(), password: password.value}),
    });
    if (response.ok) {
      window.location.replace("/");
      return;
    }
    if (response.status === 401) {
      message.textContent = "The username or password is incorrect. Check both and try again.";
      password.select();
    } else {
      message.textContent = "ProofPath could not sign you in. Refresh the page and try again.";
    }
  } catch {
    message.textContent = "The app could not be reached. Check that ProofPath is running, then try again.";
  } finally {
    message.hidden = !message.textContent;
    submit.disabled = false;
    submit.textContent = "Sign in";
  }
};
