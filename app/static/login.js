'use strict';

(function login() {
  const form = document.getElementById('login');
  const error = document.getElementById('login-error');
  const user = document.getElementById('username');
  const pass = document.getElementById('password');

  function fail(message, field) {
    error.textContent = message;
    [user, pass].forEach((f) => f.setAttribute('aria-invalid', String(f === field)));
    if (field) field.focus();
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!user.value.trim()) { fail('Enter your username.', user); return; }
    if (!pass.value) { fail('Enter your password.', pass); return; }
    const submit = form.querySelector('button[type="submit"]');
    submit.disabled = true;
    error.textContent = '';
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'decoyx' },
        body: JSON.stringify({ username: user.value.trim(), password: pass.value }),
      });
      if (res.ok) {
        window.location.assign('/');
        return;
      }
      const body = await res.json().catch(() => ({}));
      pass.value = '';
      fail(body.error || `Sign in failed (${res.status})`, pass);
    } catch (err) {
      fail('Cannot reach the server. Check your connection and try again.', null);
    } finally {
      submit.disabled = false;
    }
  });
}());
