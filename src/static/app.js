document.addEventListener('submit', e => {
  const question = e.target.dataset.confirm;
  if (question && !confirm(question)) e.preventDefault();
});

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
