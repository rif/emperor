document.addEventListener('submit', e => {
  const question = e.target.dataset.confirm;
  if (question && !confirm(question)) { e.preventDefault(); return; }
  // A double click must not run a command twice.
  if (e.target.dataset.once && e.submitter) {
    const button = e.submitter;
    button.disabled = true;
    button.dataset.label = button.textContent;
    button.textContent = e.target.dataset.once;
  }
});

// Coming back with the browser's Back button shows the page as it was left, so enable the buttons again.
addEventListener('pageshow', () => {
  for (const button of document.querySelectorAll('button[data-label]')) {
    button.disabled = false;
    button.textContent = button.dataset.label;
  }
});

// A server group's button ticks its hosts, or unticks them if they were all ticked.
document.addEventListener('click', e => {
  const button = e.target.closest('[data-hosts]');
  if (!button) return;
  const ids = button.dataset.hosts.split(' ');
  const boxes = [...button.form.querySelectorAll('[name=host]')].filter(box => ids.includes(box.value));
  const tick = !boxes.every(box => box.checked);
  for (const box of boxes) box.checked = tick;
});

const results = document.getElementById('results');
if (results) {
  let shown;
  const follow = async () => {
    if (!results.querySelector('[data-live]')) return;
    try {
      const response = await fetch(results.dataset.url);
      if (response.redirected) { location.reload(); return; } // signed out meanwhile
      if (response.ok) {
        const html = await response.text();
        // Only touch the page when something changed, and keep the place people scrolled to.
        if (html !== shown) {
          const places = [...results.querySelectorAll('pre')].map(pre => [pre.closest('section').id, pre.scrollTop]);
          results.innerHTML = shown = html;
          for (const [id, top] of places) document.getElementById(id).querySelector('pre').scrollTop = top;
        }
      }
    } catch { /* offline: try again */ }
    setTimeout(follow, 1000);
  };
  setTimeout(follow, 500);
}

document.addEventListener('click', async e => {
  const button = e.target.closest('[data-copy]');
  if (!button) return;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    button.textContent = 'Copied';
  } catch {
    button.textContent = 'Please select and copy';
  }
});

const form = document.getElementById('command-form');
if (form) {
  const params = document.getElementById('params');
  const preview = document.getElementById('preview');
  let timer, latest = 0;

  // Rows only show the fields for their type; all fields are still sent, so the server can line them up.
  const showType = row => {
    const type = row.querySelector('[name=p_type]').value;
    for (const el of row.querySelectorAll('[data-for]')) el.hidden = el.dataset.for !== type;
  };
  const refresh = async () => {
    const turn = ++latest;
    if (!form.elements.template.value.trim()) {
      preview.textContent = 'Fill in the command to see it here.';
      preview.classList.remove('bad');
      return;
    }
    const data = new URLSearchParams(new FormData(form));
    if (!data.get('name').trim()) data.set('name', 'preview');
    try {
      const response = await fetch(form.action + '/preview', { method: 'POST', body: data, redirect: 'error' });
      const text = await response.text();
      if (turn !== latest) return;
      preview.textContent = text;
      preview.classList.toggle('bad', !response.ok);
    } catch {
      if (turn !== latest) return;
      preview.textContent = 'The preview is not available right now.';
    }
  };
  const schedule = () => { clearTimeout(timer); timer = setTimeout(refresh, 300); };

  params.querySelectorAll('.param').forEach(showType);
  document.getElementById('add-param').addEventListener('click', () => {
    params.append(document.getElementById('param-row').content.cloneNode(true));
    showType(params.lastElementChild);
    params.lastElementChild.querySelector('input').focus();
  });
  params.addEventListener('click', e => {
    if (e.target.closest('[data-remove]')) { e.target.closest('.param').remove(); schedule(); }
  });
  params.addEventListener('change', e => {
    if (e.target.name === 'p_type') showType(e.target.closest('.param'));
  });
  form.addEventListener('input', schedule);
  refresh();
}
