'use strict';
/* Asset security view: every advisory's action status on every imported system.
   Relies on $, api, toast, escapeHTML, setView (app.js) and adv, selectAdvisory, resultBadge (advisory.js). */

const pos = {data: null, host: null, cell: null, openOnly: false, busy: false};
const when = (t) => (t ? new Date(t).toLocaleString('ko-KR') : '');

async function postureOpen() {
  try {
    pos.data = await api('/api/assets/posture');
    const hosts = pos.data.systems.map((s) => s.host);
    if (pos.host && !hosts.includes(pos.host)) pos.host = null;
    if (pos.cell && !(pos.data.cells[pos.cell.id] || {})[pos.cell.host]) pos.cell = null;
    renderPosture();
  } catch (e) { toast(e.message, true); }
}

function cellOf(id, host) { return ((pos.data.cells[id] || {})[host]) || null; }

// One badge per advisory × system. Unassessed advisories have no cells at all.
function cellBadge(a, c) {
  if (!a.confirmed) return {cls: 'info', text: '추출 확인 필요', title: '권고문 추출 결과를 확인하고 판정해야 합니다.'};
  if (!a.assessed_at || !c) return {cls: 'info', text: '판정 전', title: '보안권고 대응에서 판정을 실행하세요.'};
  const parts = [`해당 ${c.affected}`, `확인 필요 ${c.review}`, `패치됨 ${c.patched}`, `해당 없음 ${c.not_affected}`].join(' · ');
  if (c.state === 'stale') return {cls: 'medium', text: c.open ? `재판정 필요 · 미조치 ${c.open}` : '재판정 필요', title: '이 시스템의 목록을 판정 뒤에 다시 가져왔습니다. 재판정하세요. ' + parts};
  if (c.state === 'open') return {cls: 'high', text: `미조치 ${c.open}` + (c.in_progress ? ` (조치 중 ${c.in_progress})` : ''), title: parts};
  if (c.state === 'done') return {cls: 'ready', text: `조치 완료 ${c.done}`, title: '조치 완료·예외 처리 ' + c.done + '건 · ' + parts};
  if (c.state === 'safe') return {cls: 'ready', text: c.patched ? '패치됨' : '해당 없음', title: parts};
  return {cls: 'none', text: '–', title: '이 시스템에 권고문 제품이 없습니다.'};
}

function commonOpen(a) { return (a.common || []).filter((i) => !['done', 'exception', 'verified'].includes(i.action)).length; }

function advisoryNeedsWork(a) {
  if (commonOpen(a)) return true;
  return pos.data.systems.some((s) => { const c = cellOf(a.id, s.host); return c && (c.state === 'open' || c.state === 'stale'); });
}

function systemTotals(host) {
  let open = 0, stale = 0, items = 0;
  for (const a of pos.data.advisories) {
    const c = cellOf(a.id, host);
    if (!c) continue;
    if (c.state === 'stale') stale += 1;
    if (c.open) open += 1;
    items += c.open;
  }
  return {open, stale, items};
}

function renderPosture() {
  const d = pos.data;
  const assessed = d.advisories.filter((a) => a.assessed_at).length;
  let openItems = 0, staleCells = 0;
  for (const cells of Object.values(d.cells)) for (const c of Object.values(cells)) { openItems += c.open; staleCells += c.state === 'stale'; }
  const clean = d.systems.filter((s) => { const t = systemTotals(s.host); return !t.open && !t.stale; }).length;
  $('posture-stats').innerHTML = [
    ['보유 시스템', `${d.systems.length}<span>대</span>`],
    ['보안권고문', `${d.advisories.length}<span>건 · 판정 ${assessed}</span>`],
    ['남은 조치', `${openItems}<span>건</span>`],
    ['조치 완료 시스템', `${clean}<span>/ ${d.systems.length}</span>`],
    ['재판정 필요', `${staleCells}<span>칸</span>`],
  ].map(([k, v]) => `<div><small>${k}</small><strong>${v}</strong></div>`).join('');
  $('posture-legend').innerHTML = ['high:미조치', 'medium:재판정 필요', 'ready:조치 완료·패치됨', 'info:판정 전', 'none:해당 제품 없음']
    .map((x) => { const [c, t] = x.split(':'); return `<span class="badge ${c}">${t}</span>`; }).join('');
  renderSystems(); renderMatrix(); renderPostureDetail();
}

function renderSystems() {
  const d = pos.data;
  if (!d.systems.length) {
    $('posture-systems').innerHTML = '<p class="folder-empty">가져온 시스템이 없습니다.<br>보안권고 대응 → 다른 서버 패키지 목록 가져오기로 추가하세요.</p>';
    return;
  }
  $('posture-systems').innerHTML = `<button class="posture-system${pos.host ? '' : ' selected'}" data-pos-host=""><div><strong>전체 시스템</strong><small>권고문 × 시스템 현황표</small></div></button>` + d.systems.map((s) => {
    const t = systemTotals(s.host);
    const badge = t.open ? `<span class="badge high">미조치 권고 ${t.open}</span>` : t.stale ? '' : '<span class="badge ready">조치 완료</span>';
    const kind = s.manager === 'windows' ? 'Windows' : s.manager ? `Linux · ${s.manager}` : '';
    return `<button class="posture-system${pos.host === s.host ? ' selected' : ''}" data-pos-host="${escapeHTML(s.host)}"><div><strong>${escapeHTML(s.host)}</strong><small>${escapeHTML([s.os || kind, `대상 제품 ${s.assets}개`].filter(Boolean).join(' · '))}</small><small>목록 가져온 시각 ${escapeHTML(when(s.imported_at))}</small></div><div class="posture-system-badges">${badge}${t.stale ? `<span class="badge medium">재판정 필요 ${t.stale}</span>` : ''}</div></button>`;
  }).join('');
}

function renderMatrix() {
  const d = pos.data;
  const rows = d.advisories.filter((a) => !pos.openOnly || advisoryNeedsWork(a));
  if (!d.advisories.length) { $('posture-matrix').innerHTML = '<p class="folder-empty">등록한 보안권고문이 없습니다.</p>'; return; }
  if (!rows.length) { $('posture-matrix').innerHTML = '<p class="folder-empty">조치가 남은 권고문이 없습니다.</p>'; return; }
  const head = d.systems.map((s) => `<th class="${pos.host === s.host ? 'posture-col' : ''}"><button class="posture-head" data-pos-host="${escapeHTML(s.host)}" title="${escapeHTML(s.os || '')}">${escapeHTML(s.host)}</button></th>`).join('');
  const body = rows.map((a) => {
    const common = (a.common || []).length ? `<small class="posture-common">시스템과 무관한 확인 항목 ${a.common.length}건${commonOpen(a) ? ` · 미조치 ${commonOpen(a)}` : ''}</small>` : '';
    const cells = d.systems.map((s) => {
      const c = cellOf(a.id, s.host);
      const b = cellBadge(a, c);
      const selected = pos.cell && pos.cell.id === a.id && pos.cell.host === s.host;
      const cls = `${pos.host === s.host ? 'posture-col' : ''}${selected ? ' posture-selected' : ''}`;
      return `<td class="${cls}">${c || a.assessed_at ? `<button class="posture-cell" data-pos-adv="${escapeHTML(a.id)}" data-pos-cell="${escapeHTML(s.host)}" title="${escapeHTML(b.title)}"><span class="badge ${b.cls}">${escapeHTML(b.text)}</span></button>` : `<span class="badge ${b.cls}" title="${escapeHTML(b.title)}">${escapeHTML(b.text)}</span>`}</td>`;
    }).join('');
    return `<tr><td class="posture-adv"><button class="finding-link" data-pos-open="${escapeHTML(a.id)}" title="보안권고 대응에서 열기">${escapeHTML(a.title)}</button><small>${escapeHTML([a.date || '날짜 없음', `CVE ${a.cves}개`, (a.products || []).join(', '), a.assessed_at ? `판정 ${when(a.assessed_at)}` : ''].filter(Boolean).join(' · '))}</small>${common}</td>${cells}</tr>`;
  }).join('');
  $('posture-matrix').innerHTML = d.systems.length
    ? `<table class="result-table posture-table"><thead><tr><th>보안권고문</th>${head}</tr></thead><tbody>${body}</tbody></table>`
    : '<p class="folder-empty">가져온 시스템이 없어 현황표를 만들 수 없습니다.</p>';
}

function itemRows(advId, items) {
  return items.map((it) => {
    const actionable = ['affected', 'review'].includes(it.status);
    const options = Object.entries(pos.data.action_labels).filter(([k]) => k !== 'verified')
      .map(([k, v]) => `<option value="${k}"${(it.action || 'todo') === k ? ' selected' : ''}>${escapeHTML(v)}</option>`).join('');
    const by = it.updated_at ? `<small>${escapeHTML([it.by, when(it.updated_at)].filter(Boolean).join(' · '))}</small>` : '';
    const action = it.action === 'verified' ? `<span class="badge ready">재판정 확인</span><small>${escapeHTML(it.note)}</small>`
      : actionable ? `<select data-pos-status="${escapeHTML(it.key)}">${options}</select><input data-pos-note="${escapeHTML(it.key)}" value="${escapeHTML(it.note)}" placeholder="메모·예외 사유"><button class="button secondary adv-small" data-min-role="operator" data-pos-save="${escapeHTML(it.key)}" data-pos-save-adv="${escapeHTML(advId)}">저장</button>${by}`
      : '<small>조치 불필요</small>';
    return `<tr><td><span class="badge ${resultBadge[it.status]}">${escapeHTML(pos.data.result_labels[it.status])}</span></td><td class="adv-wrap"><strong>${escapeHTML(it.product_label)}</strong><small>${escapeHTML(it.location)}</small><small class="adv-ver">${escapeHTML(it.version)} → ${escapeHTML(it.target || '-')}</small></td><td class="adv-wrap adv-reason">${escapeHTML(it.reason)}</td><td class="adv-action">${action}</td></tr>`;
  }).join('');
}

function itemTable(advId, items) {
  return `<div class="result-table-wrap"><table class="result-table adv-table"><thead><tr><th>판정</th><th>제품 · 위치 · 버전</th><th>근거</th><th>조치</th></tr></thead><tbody>${itemRows(advId, items)}</tbody></table></div>`;
}

function renderPostureDetail() {
  window.ctxSync?.('posture');
  const box = $('posture-detail');
  const d = pos.data;
  if (pos.cell) {
    const a = d.advisories.find((x) => x.id === pos.cell.id);
    const c = cellOf(pos.cell.id, pos.cell.host);
    if (a && c) {
      const b = cellBadge(a, c);
      const stale = c.state === 'stale' ? '<p class="result-warning">이 시스템의 패키지 목록을 판정 뒤에 다시 가져왔습니다. 아래는 이전 목록 기준 결과이니 [전체 재판정]이나 권고문 화면에서 다시 판정하세요.</p>' : '';
      const items = c.items.length ? itemTable(a.id, c.items) : '<p class="folder-empty">이 시스템에는 권고문의 제품이 없습니다.</p>';
      const common = (a.common || []).length ? `<div class="adv-section-head posture-sub"><h2>시스템과 무관한 확인 항목</h2><span class="subtle-label">모든 시스템 공통</span></div>${itemTable(a.id, a.common)}` : '';
      box.innerHTML = `<div class="job-banner"><div class="job-status-icon">▦</div><div><h3>${escapeHTML(pos.cell.host)} · ${escapeHTML(a.title)}</h3><p>${escapeHTML([a.date, `판정 ${when(a.assessed_at)}`].filter(Boolean).join(' · '))}</p></div><span class="badge ${b.cls}">${escapeHTML(b.text)}</span><div class="result-actions"><button class="button secondary" data-ctx-chat="posture">이 항목에 대해 질문</button><button class="button secondary" data-pos-open="${escapeHTML(a.id)}">권고문 화면에서 열기</button></div></div>${stale}${items}${common}`;
      return;
    }
    pos.cell = null;
  }
  if (pos.host) {
    const s = d.systems.find((x) => x.host === pos.host);
    const rows = d.advisories.map((a) => {
      const c = cellOf(a.id, pos.host);
      const b = cellBadge(a, c);
      const counts = c ? [c.affected && `해당 ${c.affected}`, c.review && `확인 필요 ${c.review}`, c.patched && `패치됨 ${c.patched}`, c.not_affected && `해당 없음 ${c.not_affected}`].filter(Boolean).join(' · ') || '해당 제품 없음' : '';
      return `<tr><td class="posture-adv"><strong>${escapeHTML(a.title)}</strong><small>${escapeHTML(a.date || '날짜 없음')}</small></td><td><span class="badge ${b.cls}">${escapeHTML(b.text)}</span></td><td>${escapeHTML(counts)}</td><td>${c && c.items.length ? `<button class="text-button" data-pos-adv="${escapeHTML(a.id)}" data-pos-cell="${escapeHTML(pos.host)}">상세·조치</button>` : ''}</td></tr>`;
    }).join('');
    const t = systemTotals(pos.host);
    box.innerHTML = `<div class="job-banner"><div class="job-status-icon">▦</div><div><h3>${escapeHTML(pos.host)}</h3><p>${escapeHTML([s && s.os, s && `대상 제품 ${s.assets}개`, s && `목록 가져온 시각 ${when(s.imported_at)}`].filter(Boolean).join(' · '))}</p></div><span class="badge ${t.open ? 'high' : 'ready'}">${t.open ? `미조치 권고 ${t.open} · 항목 ${t.items}` : '남은 조치 없음'}</span><div class="result-actions"><button class="button secondary" data-ctx-chat="posture">이 시스템에 대해 질문</button></div></div>
      <div class="result-table-wrap"><table class="result-table posture-system-table"><thead><tr><th>보안권고문</th><th>조치 상태</th><th>판정 결과</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="table-empty">등록한 권고문이 없습니다.</td></tr>'}</tbody></table></div>`;
    return;
  }
  box.innerHTML = '<div class="empty-results"><div class="empty-icon">▦</div><h3>시스템이나 현황표의 칸을 선택하세요</h3><p>시스템을 누르면 그 시스템의 권고문별 조치 현황을, 칸을 누르면 해당 항목과 조치 상태 변경 화면을 보여 줍니다.</p></div>';
}

async function postureRun(fn) {
  if (pos.busy) return;
  pos.busy = true;
  try { await fn(); } catch (e) { toast(e.message, true); } finally { pos.busy = false; }
}

async function reassessAll(button) {
  const targets = pos.data.advisories.filter((a) => a.confirmed && (a.products || []).length);
  if (!targets.length) return toast('확인 완료한 권고문이 없습니다.', true);
  const label = button.textContent;
  let failed = 0;
  button.disabled = true;
  try {
    for (const [i, a] of targets.entries()) {
      button.textContent = `재판정 중 ${i + 1}/${targets.length}`;
      try { await api(`/api/advisories/${encodeURIComponent(a.id)}/assess`, {collect: false}); } catch (_) { failed += 1; }
    }
  } finally { button.disabled = false; button.textContent = label; }
  await postureOpen();
  toast(failed ? `${targets.length - failed}건 재판정, ${failed}건 실패` : `권고문 ${targets.length}건을 등록 자산으로 다시 판정했습니다.`, failed > 0);
}

document.addEventListener('DOMContentLoaded', () => {
  const view = $('posture-view');
  if (!view) return;
  $('posture-refresh').addEventListener('click', () => postureRun(postureOpen));
  $('posture-reassess').addEventListener('click', (e) => postureRun(() => reassessAll(e.currentTarget)));
  $('posture-open-only').addEventListener('change', (e) => { pos.openOnly = e.target.checked; if (pos.data) renderMatrix(); });
  view.addEventListener('click', (e) => {
    const t = e.target;
    const open = t.closest('[data-pos-open]');
    if (open) { adv.current = {id: open.dataset.posOpen}; setView('advisory'); return; }
    const cell = t.closest('[data-pos-cell]');
    if (cell) { pos.cell = {id: cell.dataset.posAdv, host: cell.dataset.posCell}; renderMatrix(); renderPostureDetail(); $('posture-detail').scrollIntoView({behavior: 'smooth', block: 'start'}); return; }
    const host = t.closest('[data-pos-host]');
    if (host) { pos.host = host.dataset.posHost || null; pos.cell = null; renderSystems(); renderMatrix(); renderPostureDetail(); return; }
    const save = t.closest('[data-pos-save]');
    if (save) postureRun(async () => {
      const key = save.dataset.posSave;
      const status = view.querySelector(`[data-pos-status="${CSS.escape(key)}"]`).value;
      const note = view.querySelector(`[data-pos-note="${CSS.escape(key)}"]`).value;
      await api(`/api/advisories/${encodeURIComponent(save.dataset.posSaveAdv)}/status`, {key, status, note});
      await postureOpen(); toast('조치 상태를 저장했습니다.');
    });
  });
});
