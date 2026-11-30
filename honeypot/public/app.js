'use strict';

(function () {
  const make = document.getElementById('make');
  const model = document.getElementById('model');
  const result = document.getElementById('result');

  function fill(select, items) {
    select.replaceChildren();
    for (const item of items) {
      const option = document.createElement('option');
      option.value = String(item.id);
      option.textContent = item.name;
      select.appendChild(option);
    }
  }

  async function loadModels() {
    const res = await fetch('/api/cars/models/' + encodeURIComponent(make.value));
    fill(model, res.ok ? await res.json() : []);
  }

  fetch('/api/cars/makes')
    .then((r) => r.json())
    .then((makes) => {
      fill(make, makes);
      return loadModels();
    })
    .catch(() => { result.textContent = 'Service temporarily unavailable.'; });

  make.addEventListener('change', loadModels);

  document.getElementById('start-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.target));
    const res = await fetch('/api/sessions/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    const body = await res.json().catch(() => ({}));
    result.textContent = res.ok
      ? 'Session ' + body.sessionId + ' started. Estimated cost: ' + body.estimatedCost + ' €'
      : 'Could not start the session.';
  });
})();
