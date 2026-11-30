'use strict';

(function () {
  const result = document.getElementById('result');
  document.getElementById('login-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.target));
    const res = await fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    if (!res.ok) {
      result.textContent = 'Invalid credentials.';
      return;
    }
    const body = await res.json();
    const stats = await fetch('/api/admin/stats', { headers: { Authorization: 'Bearer ' + body.token } });
    result.textContent = stats.ok ? 'Signed in. Dashboard is loading…' : 'Session expired.';
  });
})();
