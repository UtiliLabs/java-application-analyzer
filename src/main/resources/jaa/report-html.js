'use strict';
const query = document.getElementById('query');
const filters = [...document.querySelectorAll('.controls select')];
const body = document.querySelector('tbody');
const count = document.getElementById('count');
const panel = document.getElementById('detail');
const detail = document.getElementById('detail-content');
const rows = [...body.rows].map(row => ({row, template: document.getElementById('record-' + row.dataset.record)}));
let active = null;
let order = null;

function closeDetail(focus) {
  if (active) {
    active.setAttribute('aria-expanded', 'false');
    if (focus) active.focus();
  }
  active = null;
  detail.replaceChildren();
  panel.hidden = true;
}

function filter() {
  const term = query.value.trim().toLocaleLowerCase();
  let visible = 0;
  for (const {row, template} of rows) {
    const match = filters.every(control => !control.value || row.querySelector('[data-key="' + control.dataset.key + '"]').textContent === control.value) &&
      (!term || row.textContent.toLocaleLowerCase().includes(term) || template.content.textContent.toLocaleLowerCase().includes(term));
    row.hidden = !match;
    if (match) visible++;
  }
  if (active && active.closest('tr').hidden) closeDetail(false);
  count.textContent = visible + ' / ' + rows.length;
}

query.addEventListener('input', filter);
filters.forEach(control => control.addEventListener('change', filter));
document.getElementById('close-detail').addEventListener('click', () => closeDetail(true));
body.addEventListener('click', event => {
  const button = event.target.closest('button.entry');
  if (!button) return;
  if (button === active) { closeDetail(true); return; }
  closeDetail(false);
  active = button;
  active.setAttribute('aria-expanded', 'true');
  const {template} = rows[Number(button.closest('tr').dataset.record)];
  detail.append(template.content.cloneNode(true));
  panel.hidden = false;
  detail.querySelector('h2').focus();
});

document.querySelectorAll('th button').forEach(button => button.addEventListener('click', () => {
  const key = button.dataset.sort;
  const ascending = !order || order.key !== key || !order.ascending;
  order = {key, ascending};
  document.querySelectorAll('th[aria-sort]').forEach(th => th.removeAttribute('aria-sort'));
  button.closest('th').setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
  const cell = row => row.querySelector('[data-key="' + key + '"]').textContent;
  [...body.rows].sort((left, right) => (ascending ? 1 : -1) * cell(left).localeCompare(cell(right), document.documentElement.lang, {numeric: true}))
    .forEach(row => body.append(row));
}));
filter();
