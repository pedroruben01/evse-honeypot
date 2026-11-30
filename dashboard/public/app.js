'use strict';

// Every value displayed here comes from attackers. It is only ever written
// with textContent, never as HTML.
(function () {
  const $ = (id) => document.getElementById(id);
  // Built from the origin so that a page opened as http://user:pass@host/
  // can still call the API (fetch refuses URLs that carry credentials).
  const api = (path) => new URL(path, window.location.origin).toString();
  let paused = false;

  function cell(row, text, className) {
    const td = document.createElement('td');
    td.textContent = text == null ? '' : String(text);
    if (className) td.className = className;
    row.appendChild(td);
    return td;
  }

  function renderStats(stats) {
    $('sensor').textContent = stats.sensor || '–';
    $('updated').textContent = stats.updated ? stats.updated.replace('T', ' ').slice(0, 19) : '–';
    $('total').textContent = stats.total || 0;
    $('high').textContent = (stats.by_severity && stats.by_severity.high) || 0;
    $('medium').textContent = (stats.by_severity && stats.by_severity.medium) || 0;
    $('ips').textContent = stats.unique_src_ips || 0;

    const categories = Object.entries(stats.by_category || {}).sort((a, b) => b[1] - a[1]);
    const max = categories.length ? categories[0][1] : 1;
    const list = $('categories');
    list.replaceChildren();
    for (const [name, count] of categories) {
      const li = document.createElement('li');
      const label = document.createElement('span');
      label.textContent = name + ' · ' + count;
      const bar = document.createElement('span');
      bar.className = 'bar';
      bar.style.width = Math.max(2, Math.round((count / max) * 100)) + '%';
      li.append(label, bar);
      list.appendChild(li);
    }

    const select = $('f-category');
    const current = select.value;
    const known = new Set(Array.from(select.options).map((o) => o.value));
    for (const [name] of categories) {
      if (!known.has(name)) {
        const option = document.createElement('option');
        option.value = name;
        option.textContent = name;
        select.appendChild(option);
      }
    }
    select.value = current;

    const sources = $('sources');
    sources.replaceChildren();
    for (const [ip, count] of stats.top_src_ips || []) {
      const row = document.createElement('tr');
      cell(row, ip, 'mono');
      cell(row, count);
      sources.appendChild(row);
    }
  }

  function renderEvents(events) {
    const body = $('events');
    body.replaceChildren();
    for (const e of events) {
      const row = document.createElement('tr');
      cell(row, (e.ts || '').replace('T', ' ').slice(0, 19), 'mono');
      cell(row, e.source);
      cell(row, e.severity, 'sev ' + (['high', 'medium', 'low', 'info'].includes(e.severity) ? e.severity : ''));
      cell(row, e.category);
      cell(row, e.src_ip, 'mono');
      cell(row, e.summary, 'mono summary').title = JSON.stringify(e.http || e.ocpp || e.rule || {});
      body.appendChild(row);
    }
  }

  async function refresh() {
    if (paused) return;
    const params = new URLSearchParams({ limit: '200' });
    for (const [key, id] of [['severity', 'f-severity'], ['source', 'f-source'], ['category', 'f-category']]) {
      if ($(id).value) params.set(key, $(id).value);
    }
    try {
      const [stats, events] = await Promise.all([
        fetch(api('/api/stats')).then((r) => r.json()),
        fetch(api('/api/events?' + params)).then((r) => r.json()),
      ]);
      renderStats(stats);
      renderEvents(events);
    } catch {
      $('updated').textContent = 'connection lost';
    }
  }

  $('pause').addEventListener('click', () => {
    paused = !paused;
    $('pause').textContent = paused ? 'Resume' : 'Pause';
    if (!paused) refresh();
  });
  for (const id of ['f-severity', 'f-source', 'f-category']) $(id).addEventListener('change', refresh);

  refresh();
  setInterval(refresh, 5000);
})();
