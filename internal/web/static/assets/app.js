// Interfaz web de Hefest0. Vanilla JS, sin dependencias ni build step.
//
// Regla de seguridad: cualquier texto que no haya escrito este archivo
// (nombre del cliente, evidencia, notas, cabeceras de un sitio escaneado,
// etc.) se vuelca SIEMPRE con textContent, nunca con innerHTML. Un
// escaneo pasivo trae texto de un sitio de terceros (p. ej. una cabecera
// Server manipulada): no es confiable y no debe interpretarse como HTML.

const TOKEN = window.HEFESTO_TOKEN;

const STATUS_LABEL = { ok: 'Sin hallazgo', finding: 'Hallazgo', not_applicable: 'No aplica', pending: 'Pendiente' };
const SEVERITY_LABEL = { info: 'Info', low: 'Baja', medium: 'Media', high: 'Alta', critical: 'Crítica' };
const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical'];

let engagement = null;
let selectedPhase = null;
let expandedItem = null;

async function apiGet(path) {
  const res = await fetch(path, { headers: { 'X-Hefesto-Token': TOKEN } });
  return handleResponse(res);
}

async function apiPost(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Hefesto-Token': TOKEN },
    body: JSON.stringify(body || {}),
  });
  return handleResponse(res);
}

async function handleResponse(res) {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || ('error HTTP ' + res.status));
  }
  return data;
}

function toast(msg, isErr) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = isErr ? 'err' : 'ok';
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.className = 'hidden'; }, 4000);
}

function el(tag, opts) {
  const node = document.createElement(tag);
  opts = opts || {};
  if (opts.cls) node.className = opts.cls;
  if (opts.text !== undefined) node.textContent = opts.text;
  if (opts.attrs) for (const k in opts.attrs) node.setAttribute(k, opts.attrs[k]);
  if (opts.children) for (const c of opts.children) node.appendChild(c);
  return node;
}

// --- carga inicial y refresco ---

async function loadEngagement() {
  engagement = await apiGet('/api/engagement');
  if (!selectedPhase && engagement.phases.length) selectedPhase = engagement.phases[0].id;
  renderAll();
}

function renderAll() {
  document.getElementById('client-title').textContent = 'Hefest0 — ' + engagement.client;
  document.getElementById('systems-line').textContent = 'Sistemas: ' + engagement.systems.join(', ');

  const tok = encodeURIComponent(TOKEN);
  document.getElementById('link-report-md').href = '/api/report?format=md&token=' + tok;
  document.getElementById('link-report-html').href = '/api/report?format=html&token=' + tok;
  document.getElementById('link-report-pdf').href = '/api/report?format=pdf&token=' + tok;

  renderPhaseList();
  renderItemList();
}

// --- fases ---

function renderPhaseList() {
  const nav = document.getElementById('phase-list');
  nav.innerHTML = '';
  for (const prog of engagement.progress) {
    const p = prog.phase;
    const btn = el('button', { cls: 'phase-btn' + (p.id === selectedPhase ? ' active' : '') });
    btn.appendChild(el('span', { cls: 'name', text: p.id + ' ' + p.name }));
    let counts = `pend:${prog.pending} ok:${prog.ok} !:${prog.findings} n/a:${prog.not_applicable}`;
    if (prog.blocked) counts += ` 🔒${prog.blocked}`;
    btn.appendChild(el('span', { cls: 'counts', text: counts }));
    btn.addEventListener('click', () => { selectedPhase = p.id; expandedItem = null; renderAll(); });
    nav.appendChild(btn);
  }
}

// --- ítems ---

function itemsForPhase(phaseId) {
  return engagement.items.filter((it) => it.phase_id === phaseId);
}

function renderItemList() {
  const list = document.getElementById('item-list');
  list.innerHTML = '';
  for (const it of itemsForPhase(selectedPhase)) {
    list.appendChild(itemCard(it));
  }
}

function statusBadge(it) {
  if (it.locked) return el('span', { cls: 'badge badge-locked', text: '🔒 Bloqueado' });
  if (it.status === 'finding') return el('span', { cls: 'badge badge-' + (it.severity || 'medium'), text: 'Hallazgo (' + (SEVERITY_LABEL[it.severity] || it.severity) + ')' });
  if (it.status === 'ok') return el('span', { cls: 'badge badge-ok', text: 'Sin hallazgo' });
  if (it.status === 'not_applicable') return el('span', { cls: 'badge', text: 'No aplica' });
  return el('span', { cls: 'badge', text: 'Pendiente' });
}

function itemCard(it) {
  const card = el('div', { cls: 'item-card st-' + it.status + (it.locked ? ' locked' : '') });

  const head = el('div', { cls: 'item-head' });
  const left = el('div');
  left.appendChild(el('span', { cls: 'id', text: it.id }));
  left.appendChild(el('span', { cls: 'title', text: it.title }));
  head.appendChild(left);
  head.appendChild(statusBadge(it));
  card.appendChild(head);

  let meta = it.reference ? ('Referencia: ' + it.reference) : '';
  if (meta) card.appendChild(el('div', { cls: 'item-meta', text: meta }));

  head.addEventListener('click', () => {
    if (it.locked) {
      const reason = it.kind === 'active'
        ? 'Requiere pruebas activas, no autorizadas en este alcance.'
        : 'Requiere revisión de código fuente, no autorizada en este alcance.';
      toast(reason, true);
      return;
    }
    expandedItem = expandedItem === it.id ? null : it.id;
    renderItemList();
  });

  if (expandedItem === it.id) {
    if (it.guidance) card.appendChild(el('div', { cls: 'item-guidance', text: '💡 ' + it.guidance }));
    card.appendChild(buildResolveForm(it));
  }

  return card;
}

function buildResolveForm(it) {
  const form = el('form', { cls: 'resolve-form' });

  const choices = el('div', { cls: 'status-choices' });
  const statusVal = it.status === 'pending' ? 'ok' : it.status;
  for (const [val, label] of Object.entries({ ok: 'Sin hallazgo', finding: 'Hallazgo', not_applicable: 'No aplica' })) {
    const id = 'status-' + it.id + '-' + val;
    const input = el('input', { attrs: { type: 'radio', name: 'status', value: val, id } });
    if (val === statusVal) input.checked = true;
    const lbl = el('label', { attrs: { for: id } });
    lbl.appendChild(input);
    lbl.appendChild(document.createTextNode(label));
    choices.appendChild(lbl);
  }
  form.appendChild(choices);

  const findingFields = el('div', { cls: 'finding-fields', children: [] });

  const evidence = el('textarea', { attrs: { placeholder: 'Evidencia' } });
  evidence.value = it.evidence || '';
  findingFields.appendChild(el('label', { cls: 'field-label', text: 'Evidencia' }));
  findingFields.appendChild(evidence);

  const sevRow = el('div', { cls: 'severity-row' });
  const sevInputs = {};
  for (const sev of SEVERITY_ORDER) {
    const id = 'sev-' + it.id + '-' + sev;
    const input = el('input', { attrs: { type: 'radio', name: 'severity', value: sev, id } });
    if ((it.severity || 'medium') === sev) input.checked = true;
    sevInputs[sev] = input;
    const lbl = el('label', { cls: 'sev-' + sev, attrs: { for: id } });
    lbl.appendChild(input);
    lbl.appendChild(el('span', { text: SEVERITY_LABEL[sev] }));
    sevRow.appendChild(lbl);
  }
  findingFields.appendChild(el('label', { cls: 'field-label', text: 'Severidad' }));
  findingFields.appendChild(sevRow);

  const recommendation = el('textarea', { attrs: { placeholder: 'Recomendación' } });
  recommendation.value = it.recommendation || '';
  findingFields.appendChild(el('label', { cls: 'field-label', text: 'Recomendación' }));
  findingFields.appendChild(recommendation);

  form.appendChild(findingFields);

  const notes = el('textarea', { attrs: { placeholder: 'Notas' } });
  notes.value = it.notes || '';
  form.appendChild(el('label', { cls: 'field-label', text: 'Notas' }));
  form.appendChild(notes);

  function syncFindingVisibility() {
    const show = form.querySelector('input[name=status]:checked').value === 'finding';
    findingFields.classList.toggle('hidden', !show);
  }
  choices.addEventListener('change', syncFindingVisibility);
  syncFindingVisibility();

  const actions = el('div', { cls: 'form-actions' });
  const saveBtn = el('button', { cls: 'btn btn-primary', text: 'Guardar', attrs: { type: 'submit' } });
  const cancelBtn = el('button', { cls: 'btn', text: 'Cancelar', attrs: { type: 'button' } });
  cancelBtn.addEventListener('click', () => { expandedItem = null; renderItemList(); });
  actions.appendChild(saveBtn);
  actions.appendChild(cancelBtn);
  form.appendChild(actions);

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const status = form.querySelector('input[name=status]:checked').value;
    const severity = form.querySelector('input[name=severity]:checked').value;
    try {
      engagement = await apiPost('/api/items/' + encodeURIComponent(it.id) + '/resolve', {
        status, evidence: evidence.value, severity, recommendation: recommendation.value, notes: notes.value,
      });
      expandedItem = null;
      toast('Guardado.');
      renderAll();
    } catch (e) {
      toast(e.message, true);
    }
  });

  return form;
}

// --- modal genérico ---

function openModal(title, bodyNode) {
  const content = document.getElementById('modal-content');
  content.innerHTML = '';
  content.appendChild(el('h2', { text: title }));
  content.appendChild(bodyNode);
  document.getElementById('modal-overlay').classList.remove('hidden');
}

function closeModal() {
  document.getElementById('modal-overlay').classList.add('hidden');
}

// --- escanear ---

function itemTitle(id) {
  const it = engagement.items.find((i) => i.id === id);
  return it ? it.title : id;
}

function renderSuggestions(container, suggestions) {
  container.innerHTML = '';
  if (!suggestions || !suggestions.length) return;

  container.appendChild(el('div', {
    cls: 'field-label',
    text: 'Sugerencias para el checklist (revisá antes de aplicar; no se guarda nada todavía)',
  }));

  for (const sug of suggestions) {
    const row = el('div', { cls: 'suggestion-item' });
    const head = el('div', { cls: 'suggestion-head' });
    head.appendChild(el('span', { cls: 'id', text: sug.item_id + ' ' }));
    head.appendChild(el('span', { text: itemTitle(sug.item_id) }));
    const badgeCls = sug.status === 'finding' ? 'badge-' + (sug.severity || 'medium') : 'badge-ok';
    const badgeTxt = sug.status === 'finding' ? 'Hallazgo (' + (SEVERITY_LABEL[sug.severity] || sug.severity) + ')' : 'Sin hallazgo';
    head.appendChild(el('span', { cls: 'badge ' + badgeCls, text: badgeTxt }));
    row.appendChild(head);
    row.appendChild(el('div', { cls: 'suggestion-evidence', text: sug.evidence }));
    if (sug.recommendation) {
      row.appendChild(el('div', { cls: 'suggestion-evidence muted', text: 'Recomendación: ' + sug.recommendation }));
    }
    container.appendChild(row);
  }

  const applyBtn = el('button', { cls: 'btn btn-primary', text: 'Aplicar al checklist' });
  applyBtn.style.marginTop = '.8rem';
  applyBtn.addEventListener('click', async () => {
    applyBtn.disabled = true;
    applyBtn.textContent = 'Aplicando...';
    try {
      const res = await apiPost('/api/items/apply-suggestions', { suggestions });
      engagement = res.engagement;
      toast(res.applied + ' ítems actualizados.');
      closeModal();
      selectedPhase = suggestions[0].item_id.split('-')[0];
      renderAll();
    } catch (e) {
      toast(e.message, true);
    } finally {
      applyBtn.disabled = false;
      applyBtn.textContent = 'Aplicar al checklist';
    }
  });
  container.appendChild(applyBtn);
}

function openScanModal() {
  const body = el('div');
  const select = el('select');
  for (const sys of engagement.systems) {
    select.appendChild(el('option', { text: sys, attrs: { value: sys } }));
  }
  body.appendChild(el('label', { cls: 'field-label', text: 'Sistema en alcance' }));
  body.appendChild(select);

  const runBtn = el('button', { cls: 'btn btn-primary', text: 'Escanear' });
  runBtn.style.marginTop = '.8rem';
  const output = el('pre', { cls: 'hidden' });
  const suggestionsBox = el('div');

  runBtn.addEventListener('click', async () => {
    runBtn.disabled = true;
    runBtn.textContent = 'Escaneando...';
    try {
      const res = await apiPost('/api/scan', { target: select.value });
      output.textContent = res.text; // texto de un sitio de terceros: nunca innerHTML
      output.classList.remove('hidden');
      renderSuggestions(suggestionsBox, res.suggestions);
    } catch (e) {
      toast(e.message, true);
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = 'Escanear';
    }
  });

  body.appendChild(runBtn);
  body.appendChild(output);
  body.appendChild(suggestionsBox);
  openModal('Reconocimiento pasivo', body);
}

// --- dependencias ---

function openDepsModal() {
  const body = el('div');
  body.appendChild(el('div', {
    cls: 'muted',
    text: 'Se envía el nombre y la versión de cada paquete (nunca código) a la API pública de osv.dev.',
  }));
  const input = el('input', { attrs: { type: 'text', placeholder: 'Ruta del proyecto' } });
  input.value = '.';
  body.appendChild(el('label', { cls: 'field-label', text: 'Ruta del proyecto' }));
  body.appendChild(input);

  const runBtn = el('button', { cls: 'btn btn-primary', text: 'Chequear' });
  runBtn.style.marginTop = '.8rem';
  const output = el('pre', { cls: 'hidden' });

  runBtn.addEventListener('click', async () => {
    runBtn.disabled = true;
    runBtn.textContent = 'Chequeando...';
    try {
      const res = await apiPost('/api/deps', { path: input.value });
      output.textContent = res.text;
      output.classList.remove('hidden');
    } catch (e) {
      toast(e.message, true);
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = 'Chequear';
    }
  });

  body.appendChild(runBtn);
  body.appendChild(output);
  openModal('Dependencias vs. CVEs (osv.dev)', body);
}

// --- editar alcance ---

function openEditModal() {
  const body = el('div');
  const select = el('select');
  for (const [val, label] of Object.entries({
    'add-system': 'Agregar sistema', 'remove-system': 'Sacar sistema',
    allow: 'Autorizar tipo de prueba', deny: 'Retirar tipo de prueba',
  })) {
    select.appendChild(el('option', { text: label, attrs: { value: val } }));
  }
  body.appendChild(el('label', { cls: 'field-label', text: 'Acción' }));
  body.appendChild(select);

  const input = el('input', { attrs: { type: 'text', placeholder: 'ej. example.com, o passive/source_review/active' } });
  body.appendChild(el('label', { cls: 'field-label', text: 'Valor' }));
  body.appendChild(input);

  const runBtn = el('button', { cls: 'btn btn-primary', text: 'Aplicar' });
  runBtn.style.marginTop = '.8rem';
  const output = el('div', { cls: 'muted hidden' });

  runBtn.addEventListener('click', async () => {
    try {
      const res = await apiPost('/api/edit', { action: select.value, value: input.value });
      output.textContent = res.message;
      output.classList.remove('hidden');
      engagement = res.engagement;
      renderAll();
      toast(res.message);
    } catch (e) {
      toast(e.message, true);
    }
  });

  body.appendChild(runBtn);
  body.appendChild(output);
  openModal('Editar alcance registrado', body);
}

// --- arranque ---

document.getElementById('btn-scan').addEventListener('click', openScanModal);
document.getElementById('btn-deps').addEventListener('click', openDepsModal);
document.getElementById('btn-edit').addEventListener('click', openEditModal);
document.getElementById('btn-reload').addEventListener('click', async () => {
  try {
    engagement = await apiPost('/api/reload', {});
    toast('Recargado desde el archivo.');
    renderAll();
  } catch (e) {
    toast(e.message, true);
  }
});
document.getElementById('modal-close').addEventListener('click', closeModal);
document.getElementById('modal-overlay').addEventListener('click', (ev) => {
  if (ev.target.id === 'modal-overlay') closeModal();
});

loadEngagement().catch((e) => toast('No se pudo cargar: ' + e.message, true));
