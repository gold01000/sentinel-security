'use strict';
/* Security advisory response view. Relies on $, api, toast, escapeHTML and state from app.js. */

const adv = {list: [], products: {}, resultLabels: {}, actionLabels: {}, pdf: false, current: null, assets: null, busy: false, loaded: false};
const resultBadge = {affected: 'high', review: 'medium', patched: 'ready', not_affected: 'info'};
const safeUrl = (u) => /^https?:\/\//i.test(String(u || '')) ? String(u) : '#';

async function advisoryOpen() {
  try {
    const [data, assetData] = await Promise.all([api('/api/advisories'), api('/api/assets')]);
    Object.assign(adv, {list: data.advisories, products: data.products, resultLabels: data.result_labels,
      actionLabels: data.action_labels, pdf: data.pdf, assets: assetData, loaded: true});
    $('adv-pdf-hint').textContent = adv.pdf ? 'PDF(텍스트 PDF)·HWPX·TXT, 최대 20 MB' : 'PDF 추출 도구(pdftotext)가 없어 HWPX·TXT 또는 붙여 넣기만 지원합니다.';
    window.productsLoad?.(data);
    renderAdvList(); renderAssets(); fillProductSelect($('asset-key'), '');
    if (adv.current) await selectAdvisory(adv.current.id); else renderAdvDetail();
  } catch (e) { toast(e.message, true); }
}

// Windows PowerShell 5.1 writes UTF-16 when output is redirected with '>'; decode by byte-order mark.
async function readInventory(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const encoding = bytes[0] === 0xFF && bytes[1] === 0xFE ? 'utf-16le' : bytes[0] === 0xFE && bytes[1] === 0xFF ? 'utf-16be' : 'utf-8';
  return new TextDecoder(encoding).decode(bytes);
}

function productOptions(selected) {
  const keys = Object.keys(adv.products);
  if (selected && !keys.includes(selected)) keys.unshift(selected);
  return `<option value="">목록에 없는 제품 · 이름으로 검색</option>` + keys.map((k) => `<option value="${escapeHTML(k)}"${k === selected ? ' selected' : ''}>${escapeHTML(adv.products[k] || k)}</option>`).join('');
}
function fillProductSelect(el, selected) { el.innerHTML = productOptions(selected); }

function renderAdvList() {
  const box = $('adv-list');
  if (!adv.list.length) { box.innerHTML = '<p class="folder-empty">등록한 권고문이 없습니다.</p>'; return; }
  box.innerHTML = adv.list.map((a) => {
    const s = a.summary;
    const status = !a.confirmed ? '<span class="badge medium">확인 필요</span>' : !s ? '<span class="badge info">판정 전</span>'
      : s.open ? `<span class="badge high">미조치 ${s.open}</span>` : '<span class="badge ready">조치 완료</span>';
    const dup = a.duplicates ? `<span class="badge medium" title="같은 원문이 ${a.duplicates + 1}번 등록되었습니다">중복 ${a.duplicates + 1}</span>` : '';
    return `<button class="adv-item${adv.current && adv.current.id === a.id ? ' selected' : ''}" data-adv-id="${escapeHTML(a.id)}"><div><strong>${escapeHTML(a.title)}</strong><small>${escapeHTML(a.date || '날짜 없음')} · CVE ${a.cves}개${a.warnings ? ` · 경고 ${a.warnings}` : ''}</small></div><div class="adv-item-badges">${dup}${status}</div></button>`;
  }).join('');
  const groups = new Set(adv.list.filter((a) => a.duplicates).map((a) => a.title + '|' + a.date)).size;
  $('adv-dup-bar').classList.toggle('hidden', !groups);
  $('adv-dup-bar').innerHTML = groups ? `<span>같은 권고문이 여러 번 등록되어 있습니다.</span><button class="button secondary adv-small" data-dup-open="1">중복 정리</button>` : '';
}

function renderAssets() {
  const data = adv.assets || {assets: []};
  const list = data.assets || [];
  const auto = list.filter((a) => a.source === 'local' || a.source === 'docker').length;
  const imported = list.filter((a) => a.source === 'import').length;
  $('asset-summary').textContent = `이 서버 ${auto}개 · 가져온 서버 ${(data.imports || []).length}대 ${imported}개 · 수동 등록 ${list.length - auto - imported}개` + (data.collected_at ? ` · 마지막 수집 ${new Date(data.collected_at).toLocaleString('ko-KR')}` : ' · 아직 수집하지 않음');
  $('asset-notes').innerHTML = (data.collect_notes || []).map((n) => `<p>${escapeHTML(n)}</p>`).join('');
  const perHost = {};  // counted from assets: imports record built-in matches only, products added later count too
  for (const a of list) if (a.source === 'import' && a.detail && a.detail.host) perHost[a.detail.host] = (perHost[a.detail.host] || 0) + 1;
  $('asset-imports').innerHTML = (data.imports || []).length ? '<h3 class="adv-imports-title">가져온 서버</h3>' + data.imports.map((x) =>
    `<div class="adv-import"><div><strong>${escapeHTML(x.host)}</strong><small>${escapeHTML([x.os, x.manager && (x.manager === 'windows' ? 'Windows 항목 ' : x.manager + ' 패키지 ') + x.packages + '개', '대상 제품 ' + (perHost[x.host] || 0) + '개', new Date(x.imported_at).toLocaleString('ko-KR')].filter(Boolean).join(' · '))}</small>${x.file_host && x.file_host !== x.host || x.machine_id ? `<small>${escapeHTML([x.file_host && x.file_host !== x.host ? `파일의 호스트 이름: ${x.file_host}` : '', x.machine_id ? `machine-id ${x.machine_id.slice(0, 8)}…` : ''].filter(Boolean).join(' · '))}</small>` : ''}</div><div class="product-buttons"><button class="text-button" data-min-role="operator" data-import-rename="${escapeHTML(x.host)}">이름 변경</button><button class="icon-button adv-x" data-min-role="operator" data-import-delete="${escapeHTML(x.host)}" aria-label="가져온 서버 삭제" title="이 서버의 가져온 자산 삭제">×</button></div></div>`).join('') : '';
  $('asset-table').innerHTML = list.length ? `<table class="result-table adv-table adv-assets"><thead><tr><th>제품 · 위치</th><th>버전</th><th></th></tr></thead><tbody>` + list.map((a) =>
    `<tr><td class="adv-wrap"><strong>${escapeHTML(adv.products[a.key] || a.key)}</strong>${a.name && a.name !== (adv.products[a.key] || a.key) ? ` · ${escapeHTML(a.name)}` : ''}<small>${escapeHTML(a.location)}</small></td><td class="adv-wrap">${escapeHTML(a.version)}${a.distro ? '<small>배포판 패키지</small>' : ''}</td><td>${a.source === 'manual' ? `<button class="icon-button adv-x" data-min-role="operator" data-asset-delete="${escapeHTML(a.id)}" aria-label="자산 삭제" title="삭제">×</button>` : ''}</td></tr>`).join('') + '</tbody></table>' : '<p class="folder-empty">자산이 없습니다. 수집하거나 직접 등록하세요.</p>';
}

// The server refuses to replace or duplicate another server silently (409): ask, then retry with the choice.
function describeImport(x) {
  return [x.os, x.manager, x.kernel && `커널 ${x.kernel}`, x.machine_id ? `machine-id ${x.machine_id}…` : 'machine-id 없음',
    x.imported_at && `가져온 시각 ${new Date(x.imported_at).toLocaleString('ko-KR')}`].filter(Boolean).join(' · ');
}
async function importInventory(body) {
  for (;;) {
    try { return await api('/api/assets/inventory', body); } catch (err) {
      const c = err.status === 409 && err.data && err.data.conflict;
      if (!c) throw err;
      const lines = `기존: ${describeImport(c.existing)}\n이번 파일: ${describeImport(c.incoming)}`;
      if (c.kind === 'same_machine') {
        const merge = confirm(`${err.message}\n\n${lines}\n\n[확인] '${c.host}' 서버의 목록으로 교체\n[취소] '${c.target}'(으)로 따로 가져오기`);
        body = {...body, on_conflict: merge ? 'existing' : 'separate'};
        continue;
      }
      const note = c.different ? '서로 다른 서버입니다. 교체하면 기존 서버의 자산과 조치 상태가 이 서버로 넘어갑니다.' : '같은 서버를 업데이트한 것이면 교체하세요.';
      if (confirm(`${err.message}\n${note}\n\n${lines}\n\n[확인] 같은 서버로 보고 교체\n[취소] 다른 이름으로 가져오기`)) { body = {...body, on_conflict: 'replace'}; continue; }
      const name = prompt('이 파일을 가져올 서버 이름을 입력하세요.', `${c.host}-2`);
      if (name === null || !name.trim()) return null;
      body = {...body, host: name.trim(), on_conflict: ''};
    }
  }
}

async function selectAdvisory(id) {
  adv.current = await api(`/api/advisories/${encodeURIComponent(id)}`);
  renderAdvList(); renderAdvDetail();
}

function productEditor(p, pi) {
  const rows = (p.rows || []).map((r, ri) => `<tr><td><input data-f="label" data-pi="${pi}" data-ri="${ri}" value="${escapeHTML(r.label)}" placeholder="계열·모델"></td><td><input data-f="affected" data-pi="${pi}" data-ri="${ri}" value="${escapeHTML(r.affected)}" placeholder="예: 16.16 미만"></td><td><input data-f="fixed" data-pi="${pi}" data-ri="${ri}" value="${escapeHTML(r.fixed)}" placeholder="예: 16.16"></td><td><button class="icon-button adv-x" data-min-role="operator" data-row-remove="${pi}:${ri}" aria-label="행 삭제" title="행 삭제">×</button></td></tr>`).join('');
  return `<div class="adv-product"><div class="adv-product-head${p.key ? '' : ' has-search'}"><select data-f="key" data-pi="${pi}">${productOptions(p.key)}</select><input data-f="plabel" data-pi="${pi}" value="${escapeHTML(p.label)}" placeholder="표시 이름" title="표시 이름" aria-label="표시 이름">${p.key ? '' : `<input data-f="search" data-pi="${pi}" value="${escapeHTML(p.search || '')}" placeholder="검색 이름 (예: log4j, zabbix-agent)" title="검색 이름: 설치된 패키지·프로그램 이름에서 찾을 이름입니다. 쉼표로 여러 개를 넣을 수 있습니다." aria-label="검색 이름">`}<input data-f="cves" data-pi="${pi}" value="${escapeHTML((p.cves || []).join(', '))}" placeholder="CVE (쉼표 구분)"><button class="text-button" data-min-role="operator" data-product-remove="${pi}">제품 삭제</button></div>
  <div class="result-table-wrap"><table class="result-table adv-table adv-edit"><thead><tr><th>계열</th><th>영향받는 버전</th><th>패치 버전</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="table-empty">버전 행이 없습니다.</td></tr>'}</tbody></table></div><button class="text-button" data-min-role="operator" data-row-add="${pi}">+ 버전 행 추가</button></div>`;
}

function resultRows(a) {
  const results = (a.assessment && a.assessment.results) || [];
  if (!results.length) return '<p class="folder-empty">이 권고문의 제품과 일치하는 자산이 없습니다. 다른 서버·장비는 자산에 직접 등록하세요.</p>';
  return `<div class="result-table-wrap"><table class="result-table adv-table"><thead><tr><th>판정</th><th>제품 · 자산 · 버전</th><th>근거</th><th>조치</th></tr></thead><tbody>` + results.map((r, ri) => {
    const register = r.match ? `<button class="text-button adv-register" data-min-role="admin" data-register-result="${ri}">이 패키지로 판정 제품 등록</button>` : '';
    const key = `${r.asset_id}|${r.product}`;
    const st = (a.statuses || {})[key] || {};
    const actionable = ['affected', 'review'].includes(r.status);
    const options = Object.entries(adv.actionLabels).filter(([k]) => k !== 'verified').map(([k, v]) => `<option value="${k}"${(st.status || 'todo') === k ? ' selected' : ''}>${escapeHTML(v)}</option>`).join('');
    const plan = (r.plan || []).length ? `<details class="adv-plan"><summary>조치 계획 ${r.plan.length}단계</summary><ol>${r.plan.map((s) => `<li>${escapeHTML(s)}</li>`).join('')}</ol><p class="field-hint">Sentinel은 명령을 실행하지 않습니다. 검토 후 직접 적용하세요.</p></details>` : '';
    const action = st.status === 'verified' ? `<span class="badge ready">재판정 확인</span><small>${escapeHTML(st.note || '')}</small>`
      : actionable ? `<select data-status-key="${escapeHTML(key)}">${options}</select><input data-note-key="${escapeHTML(key)}" value="${escapeHTML(st.note || '')}" placeholder="메모·예외 사유"><button class="button secondary adv-small" data-min-role="operator" data-status-save="${escapeHTML(key)}">저장</button>` : '<small>조치 불필요</small>';
    return `<tr><td><span class="badge ${resultBadge[r.status]}">${escapeHTML(adv.resultLabels[r.status])}</span></td><td class="adv-wrap"><strong>${escapeHTML(r.product_label)}</strong><small>${escapeHTML(r.location)}</small><small class="adv-ver">${escapeHTML(r.version)} → ${escapeHTML(r.target || '-')}</small></td><td class="adv-wrap adv-reason">${escapeHTML(r.reason)}${plan}${register}</td><td class="adv-action">${action}</td></tr>`;
  }).join('') + '</tbody></table></div>';
}

function relatedHTML(a) {
  const link = (r) => `<button class="text-button" data-adv-id="${escapeHTML(r.id)}">${escapeHTML(r.title)} · ${escapeHTML(r.created_at ? new Date(r.created_at).toLocaleString('ko-KR') : '')} 등록</button>`;
  const dup = (a.duplicates || []).length ? `<div class="result-warning"><strong>같은 원문이 ${a.duplicates.length}번 더 등록되어 있습니다.</strong> 판정과 조치 기록이 나뉘지 않도록 <button class="text-button" data-min-role="admin" data-dup-open="1">중복 정리</button>에서 하나로 합치세요.<br>${a.duplicates.map(link).join('<br>')}</div>` : '';
  const similar = (a.similar || []).length ? `<div class="result-warning"><strong>날짜와 CVE가 같은 다른 권고문이 있습니다.</strong> 원문이 달라 자동으로 합치지 않습니다. 개정판인지 확인하세요.<br>${a.similar.map(link).join('<br>')}</div>` : '';
  return dup + similar;
}

async function openDuplicates() {
  const data = await api('/api/advisories/duplicates');
  adv.dupGroups = data.groups; adv.current = null; renderAdvList(); renderDuplicates();
}

function renderDuplicates() {
  const box = $('adv-detail');
  const groups = adv.dupGroups || [];
  const when = (t) => (t ? new Date(t).toLocaleString('ko-KR') : '-');
  const body = groups.map((g, gi) => {
    const rows = g.members.map((m) => `<tr><td><input type="radio" name="dup-keep-${gi}" value="${escapeHTML(m.id)}"${m.id === g.keep ? ' checked' : ''} aria-label="이 권고문 남기기"></td><td class="adv-wrap"><button class="text-button" data-adv-id="${escapeHTML(m.id)}">${escapeHTML(when(m.created_at))}</button><small>${escapeHTML(m.created_by || '')} · ${escapeHTML(m.id.slice(0, 8))}</small></td><td>${g.variants > 1 ? `<span class="badge ${m.variant === 'A' ? 'low' : 'medium'}">추출 ${m.variant}</span> ` : ''}제품 ${m.products} · 버전 행 ${m.rows}</td><td>${m.confirmed ? '<span class="badge ready">확인 완료</span>' : '<span class="badge medium">확인 전</span>'}</td><td>${escapeHTML(m.assessed_at ? when(m.assessed_at) : '판정 전')}</td><td>조치 기록 ${m.statuses}${m.actions_done ? ` · 조치사항 체크 ${m.actions_done}` : ''}</td></tr>`).join('');
    const diff = g.variants > 1 ? `<p class="result-warning">추출 결과가 ${g.variants}가지로 다릅니다(추출 A·B…). 남길 권고문의 추출 결과만 유지되니, 원문과 맞는 쪽을 열어 확인한 뒤 고르세요. 병합 후에는 재판정하세요.</p>` : '';
    return `<section class="adv-section"><div class="adv-section-head"><h2>${escapeHTML(g.title)}</h2><span class="subtle-label">${escapeHTML(g.date || '')} · ${g.members.length}건</span></div>${diff}
      <div class="result-table-wrap"><table class="result-table adv-table"><thead><tr><th>남길 것</th><th>등록 시각</th><th>추출 결과</th><th>확인</th><th>판정</th><th>조치 기록</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="adv-buttons"><button class="button primary" data-min-role="admin" data-dup-merge="${gi}">선택한 권고문으로 병합</button><span class="field-hint">나머지 ${g.members.length - 1}건의 조치 상태·메모와 조치사항 체크를 옮기고 삭제합니다. 삭제한 권고문은 서버의 advisories-merged 폴더에 보관합니다.</span></div></section>`;
  }).join('');
  box.innerHTML = `<div class="job-banner"><div class="job-status-icon">⧉</div><div><h3>중복 권고문 정리</h3><p>원문이 같은 권고문끼리 묶었습니다. 기본 선택은 조치 기록이 많고, 확인 완료되었고, 최근에 판정한 권고문입니다.</p></div></div>`
    + (body || '<div class="empty-results"><h3>중복 권고문이 없습니다.</h3></div>');
}

function renderAdvDetail() {
  const box = $('adv-detail');
  const a = adv.current;
  // Editing a confirmed advisory's products re-renders it: keep the folded editor open while editing.
  const editing = Boolean(a && box.dataset.renderedId === a.id && box.querySelector('.adv-collapsed')?.open);
  box.dataset.renderedId = a ? a.id : '';
  if (!a) { box.innerHTML = '<div class="empty-results"><div class="empty-icon">▤</div><h3>권고문을 등록하거나 선택하세요</h3><p>KISA·NCSC 보안권고문(PDF)·보안동향(HWPX)에서 CVE, 제품, 영향·패치 버전을 추출하고<br>이 서버와 등록한 자산에 해당하는지 판정합니다.</p></div>'; return; }
  const sev = Object.entries(a.severity || {}).slice(0, 6).map(([c, s]) => `<span class="check-chip">${escapeHTML(c)} · ${escapeHTML(s)}</span>`).join('');
  const warnings = (a.warnings || []).map((w) => `<li class="${w.level}">${escapeHTML(w.message)}</li>`).join('');
  const s = a.assessment && a.assessment.summary;
  const refs = (a.references || []).map((r) => `<li><a href="${escapeHTML(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${escapeHTML(r.url)}</a>${r.cves.length ? ` <small>${escapeHTML(r.cves.join(', '))}</small>` : ''}</li>`).join('');
  const actions = (a.actions || []).map((x, i) => `<label class="checkbox-line"><input type="checkbox" data-action-index="${i}"${x.done ? ' checked' : ''}><span>${escapeHTML(x.text)}</span></label>`).join('');
  const editorHTML = `<section class="adv-section"><div class="adv-section-head"><span class="section-number">03</span><h2>추출 결과 확인</h2><span class="subtle-label">${a.confirmed ? '확인 완료' : '사람 확인 필요'}</span></div>
  <p class="field-hint">자동 추출은 틀릴 수 있습니다. 원문과 대조해 제품·영향 버전·패치 버전을 고친 뒤 확인 완료를 저장하세요. 영향 버전 예: <code>19.2.0 이상, 19.2.8 미만</code> · <code>16.16 미만</code> · <code>9.18</code>(계열) · <code>9.16 이하</code></p>
  <div id="adv-products">${(a.products || []).map(productEditor).join('') || '<p class="folder-empty">추출된 제품이 없습니다. 제품을 추가하세요.</p>'}</div>
  <div class="adv-buttons"><button class="button secondary" data-min-role="operator" id="adv-add-product">+ 제품 추가</button><label class="checkbox-line"><input type="checkbox" id="adv-confirmed"${a.confirmed ? ' checked' : ''}><span>원문과 대조해 확인했습니다</span></label><button class="button primary" data-min-role="operator" id="adv-save">저장</button></div></section>`;
  const judgeHTML = `<section class="adv-section"><div class="adv-section-head"><span class="section-number">04</span><h2>판정과 조치</h2>${s ? `<span class="subtle-label">${escapeHTML(new Date(a.assessment.assessed_at).toLocaleString('ko-KR'))}</span>` : ''}</div>
  <div class="adv-buttons"><button class="button primary" data-min-role="operator" id="adv-assess"${a.confirmed ? '' : ' disabled'}>이 서버·Docker 다시 수집 후 판정</button><button class="button secondary" data-min-role="operator" id="adv-assess-only"${a.confirmed ? '' : ' disabled'}>등록 자산으로만 판정</button></div>
  ${!(a.products || []).some((p) => p.key || (p.search || p.label || '').trim()) ? '<p class="result-warning">판정할 제품이 없습니다. 위 추출 결과에 제품과 영향 버전을 추가하세요. 이 상태의 판정 결과(해당 0건)는 영향이 없다는 뜻이 아닙니다.</p>' : ''}
  ${s ? `<div class="adv-summary"><span class="badge high">해당 ${s.affected}</span><span class="badge medium">확인 필요 ${s.review}</span><span class="badge ready">패치됨 ${s.patched}</span><span class="badge info">해당 없음 ${s.not_affected}</span><span>미조치 <strong>${s.open}</strong> · 조치 완료·예외 ${s.done}</span></div>${resultRows(a)}` : `<p class="field-hint">${a.confirmed ? '판정을 실행하세요.' : '추출 결과를 확인한 뒤 판정할 수 있습니다.'}</p>`}
  ${a.assessment && (a.assessment.collect_notes || []).length ? `<div class="result-warning">${a.assessment.collect_notes.map(escapeHTML).join('<br>')}</div>` : ''}</section>`;
  box.innerHTML = `<div class="job-banner"><div class="job-status-icon">▤</div><div><h3>${escapeHTML(a.title)}</h3><p>${escapeHTML(a.date || '날짜 없음')} · CVE ${a.cves.length}개 · ${escapeHTML(a.source_name || '')}</p></div><div class="result-actions"><button class="button secondary" data-ctx-chat="advisory">결과에 대해 질문</button><a class="button secondary" href="/api/advisories/${encodeURIComponent(a.id)}/report.csv" download>이행 현황 CSV</a><button class="button danger" data-min-role="admin" id="adv-delete">삭제</button></div></div>
  ${sev ? `<div class="check-grid">${sev}</div>` : ''}
  ${warnings ? `<div class="result-warning"><strong>권고문 확인 필요</strong><ul class="adv-warnings">${warnings}</ul></div>` : ''}
  ${relatedHTML(a)}
  ${a.confirmed ? judgeHTML + `<details class="api-details adv-collapsed"${editing ? ' open' : ''}><summary>03 추출 결과 (확인 완료) <span>수정하려면 펼치기</span></summary>${editorHTML}</details>` : editorHTML + judgeHTML}
  ${actions ? `<section class="adv-section"><div class="adv-section-head"><span class="section-number">05</span><h2>권고문 조치사항</h2></div>${actions}</section>` : ''}
  ${refs ? `<section class="adv-section"><div class="adv-section-head"><span class="section-number">06</span><h2>참고 자료</h2></div><ul class="adv-refs">${refs}</ul></section>` : ''}
  <details class="api-details adv-text"><summary>추출한 원문 보기 <span>배포 추적 워터마크 제거</span></summary><pre>${escapeHTML(a.text || '')}</pre></details>`;
  window.ctxSync?.('advisory');
}

function readProducts() {
  const products = JSON.parse(JSON.stringify(adv.current.products || []));
  document.querySelectorAll('#adv-products [data-pi]').forEach((el) => {
    const p = products[+el.dataset.pi];
    if (!p) return;
    const f = el.dataset.f;
    if (f === 'key') p.key = el.value;
    else if (f === 'plabel') p.label = el.value;
    else if (f === 'search') p.search = el.value;
    else if (f === 'cves') p.cves = el.value.split(/[\s,]+/).map((x) => x.trim().toUpperCase()).filter(Boolean);
    else if (el.dataset.ri !== undefined) p.rows[+el.dataset.ri][f] = el.value;
  });
  return products;
}

async function advRun(fn) {
  if (adv.busy) return;
  adv.busy = true;
  try { await fn(); } catch (e) { toast(e.message, true); } finally { adv.busy = false; }
}

function copyText(el) {
  // navigator.clipboard needs HTTPS or localhost; Sentinel is often opened over plain HTTP on the LAN.
  const done = () => toast('명령을 복사했습니다.');
  const fallback = () => {
    const range = document.createRange(); range.selectNodeContents(el);
    const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
    if (ok) done(); else toast('명령을 선택했습니다. Ctrl+C로 복사하세요.');
  };
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(el.textContent).then(done, fallback);
  else fallback();
}

async function uploadAdvisory(file) {
  if (file.size > 20 * 1024 * 1024) return toast('권고문 파일은 최대 20 MB입니다.', true);
  $('adv-upload-status').textContent = `${file.name} 분석 중…`;
  const data = await new Promise((resolve, reject) => { const r = new FileReader(); r.onload = () => resolve(String(r.result).split(',')[1] || ''); r.onerror = () => reject(new Error('파일을 읽지 못했습니다.')); r.readAsDataURL(file); });
  const created = await api('/api/advisories', {name: file.name, data});
  $('adv-upload-status').textContent = created.duplicate ? `${file.name}: 이미 등록된 권고문이라 기존 권고문을 엽니다.` : `${file.name} 등록 완료 · 추출 결과를 확인하세요.`;
  if (created.duplicate) toast('이미 등록된 권고문입니다. 기존 권고문을 엽니다.');
  adv.current = created; await advisoryOpen();
}

document.addEventListener('DOMContentLoaded', () => {
  const view = $('advisory-view');
  if (!view) return;
  $('adv-file').addEventListener('change', (e) => advRun(async () => { const f = e.target.files[0]; e.target.value = ''; if (f) await uploadAdvisory(f); }));
  $('adv-paste-submit').addEventListener('click', () => advRun(async () => {
    const text = $('adv-paste').value.trim();
    if (!text) return toast('권고문 본문을 붙여 넣으세요.', true);
    adv.current = await api('/api/advisories', {name: '붙여 넣은 권고문', text});
    if (adv.current.duplicate) toast('이미 등록된 권고문입니다. 기존 권고문을 엽니다.');
    $('adv-paste').value = ''; await advisoryOpen();
  }));
  $('asset-collect').addEventListener('click', () => advRun(async () => { $('asset-summary').textContent = '수집 중…'; adv.assets = await api('/api/assets/collect', {}); renderAssets(); toast('이 서버와 Docker 자산을 수집했습니다.'); }));
  $('asset-add').addEventListener('click', () => advRun(async () => {
    adv.assets = await api('/api/assets', {assets: [{name: $('asset-name').value, key: $('asset-key').value, version: $('asset-version').value, location: $('asset-location').value, distro: $('asset-distro').checked}]});
    ['asset-name', 'asset-version', 'asset-location'].forEach((id) => { $(id).value = ''; }); renderAssets(); toast('자산을 등록했습니다.');
  }));
  $('inv-file').addEventListener('change', (e) => advRun(async () => {
    const f = e.target.files[0]; e.target.value = '';
    if (!f) return;
    if (f.size > 100 * 1024 * 1024) return toast('패키지 목록 파일은 최대 100 MB입니다.', true);
    $('inv-status').textContent = `${f.name} 읽는 중…`;
    try {
      adv.assets = await importInventory({name: f.name, host: $('inv-host').value.trim(), text: await readInventory(f)});
      if (!adv.assets) { $('inv-status').textContent = 'TXT, 최대 100 MB'; return toast('가져오기를 취소했습니다.'); }
      const last = (adv.assets.imports || []).reduce((a, b) => (!a || b.imported_at > a.imported_at ? b : a), null);
      $('inv-status').textContent = last ? `${last.host}: ${last.manager === 'windows' ? '항목' : '패키지'} ${last.packages}개 중 대상 제품 ${last.matched}개 등록` + (last.ignored ? ` · 인식하지 못한 줄 ${last.ignored}개` : '')
        + ((last.unverified || []).length ? ` · OpenSSL 버전을 확인할 수 없는 DLL ${last.unverified.length}개(제조사 버전만 기록됨, 판정 제외): ${last.unverified.join(', ')}` : '') : '';
      const done = adv.assets.last_import || {};
      $('inv-host').value = ''; renderAssets();
      toast((done.replaced ? `'${done.host}' 서버의 기존 목록을 교체했습니다` + (done.same_machine ? '(같은 machine-id).' : '.') : '패키지 목록을 가져왔습니다.')
        + (done.machine_id ? '' : ' 이 파일에는 machine-id가 없습니다. 화면의 새 수집 명령을 쓰면 같은 이름의 다른 서버를 구분합니다.')
        + ' 권고문에서 [등록 자산으로만 판정]을 누르세요.');
    } catch (err) { $('inv-status').textContent = 'TXT, 최대 100 MB'; throw err; }
  }));
  $('asset-import').addEventListener('click', () => advRun(async () => { adv.assets = await api('/api/assets/import', {csv: $('asset-csv').value}); $('asset-csv').value = ''; renderAssets(); toast('CSV 자산을 가져왔습니다.'); }));
  view.addEventListener('click', (e) => {
    const t = e.target;
    const item = t.closest('[data-adv-id]');
    if (item) return advRun(() => selectAdvisory(item.dataset.advId));
    const copy = t.closest('[data-copy]');
    if (copy) { copyText($(copy.dataset.copy)); return; }
    const imp = t.closest('[data-import-delete]');
    if (imp) return advRun(async () => {
      if (imp.dataset.confirm !== '1') { imp.dataset.confirm = '1'; imp.textContent = '삭제?'; return; }
      adv.assets = await api('/api/assets/inventory/delete', {host: imp.dataset.importDelete}); renderAssets(); toast('가져온 서버 자산을 삭제했습니다.');
    });
    const ren = t.closest('[data-import-rename]');
    if (ren) {
      const old = ren.dataset.importRename;
      const name = prompt(`'${old}' 서버의 새 이름을 입력하세요. 판정 결과와 조치 상태도 새 이름으로 옮깁니다.`, old);
      if (name === null || !name.trim() || name.trim() === old) return;
      return advRun(async () => {
        adv.assets = await api('/api/assets/inventory/rename', {host: old, new_host: name.trim()});
        await advisoryOpen(); toast(`서버 이름을 '${name.trim()}'(으)로 바꿨습니다.`);
      });
    }
    const del = t.closest('[data-asset-delete]');
    if (del) return advRun(async () => { adv.assets = await api('/api/assets/delete', {id: del.dataset.assetDelete}); renderAssets(); });
    if (t.closest('[data-dup-open]')) return advRun(openDuplicates);
    const merge = t.closest('[data-dup-merge]');
    if (merge) return advRun(async () => {
      const g = adv.dupGroups[+merge.dataset.dupMerge];
      const keep = (view.querySelector(`input[name="dup-keep-${merge.dataset.dupMerge}"]:checked`) || {}).value;
      if (!g || !keep) return;
      if (merge.dataset.confirm !== '1') { merge.dataset.confirm = '1'; merge.textContent = `한 번 더 누르면 ${g.members.length - 1}건 병합`; return; }
      const remove = g.members.map((m) => m.id).filter((id) => id !== keep);
      adv.current = await api('/api/advisories/merge', {keep, remove});
      adv.dupGroups = null; await advisoryOpen(); toast(`${remove.length}건을 병합했습니다.` + (g.variants > 1 ? ' 추출 결과를 확인하고 재판정하세요.' : ''));
    });
    if (!adv.current) return;
    if (t.closest('[data-row-add]')) { const p = readProducts(); p[+t.closest('[data-row-add]').dataset.rowAdd].rows.push({label: '', affected: '', fixed: ''}); adv.current.products = p; return renderAdvDetail(); }
    if (t.closest('[data-row-remove]')) { const [pi, ri] = t.closest('[data-row-remove]').dataset.rowRemove.split(':').map(Number); const p = readProducts(); p[pi].rows.splice(ri, 1); adv.current.products = p; return renderAdvDetail(); }
    if (t.closest('[data-product-remove]')) { const p = readProducts(); p.splice(+t.closest('[data-product-remove]').dataset.productRemove, 1); adv.current.products = p; return renderAdvDetail(); }
    if (t.id === 'adv-add-product') { const p = readProducts(); p.push({key: '', label: '', cves: adv.current.cves.slice(0, 1), rows: [{label: '', affected: '', fixed: ''}]}); adv.current.products = p; return renderAdvDetail(); }
    if (t.id === 'adv-save') return advRun(async () => { adv.current = await api(`/api/advisories/${encodeURIComponent(adv.current.id)}`, {products: readProducts(), confirmed: $('adv-confirmed').checked}); await advisoryOpen(); toast('저장했습니다.'); });
    if (t.id === 'adv-assess' || t.id === 'adv-assess-only') return advRun(async () => { t.disabled = true; t.textContent = '판정 중…'; adv.current = await api(`/api/advisories/${encodeURIComponent(adv.current.id)}/assess`, {collect: t.id === 'adv-assess'}); await advisoryOpen(); toast('판정을 완료했습니다.'); });
    if (t.id === 'adv-delete') return advRun(async () => {
      if (t.dataset.confirm !== '1') { t.dataset.confirm = '1'; t.textContent = '한 번 더 누르면 삭제'; return; }
      await api(`/api/advisories/${encodeURIComponent(adv.current.id)}/delete`, {}); adv.current = null; await advisoryOpen(); toast('권고문을 삭제했습니다.');
    });
    const save = t.closest('[data-status-save]');
    if (save) return advRun(async () => {
      const key = save.dataset.statusSave;
      const status = view.querySelector(`[data-status-key="${CSS.escape(key)}"]`).value;
      const note = view.querySelector(`[data-note-key="${CSS.escape(key)}"]`).value;
      adv.current = await api(`/api/advisories/${encodeURIComponent(adv.current.id)}/status`, {key, status, note});
      await advisoryOpen(); toast('조치 상태를 저장했습니다.');
    });
  });
  view.addEventListener('change', (e) => {
    const pick = e.target.closest('#adv-products select[data-f="key"]');
    if (pick && adv.current) {  // show or hide the search name that only products outside the list use
      const p = readProducts();
      const item = p[+pick.dataset.pi];
      if (!item.key && !item.search) item.search = item.label || '';
      adv.current.products = p;
      return renderAdvDetail();
    }
    const box = e.target.closest('[data-action-index]');
    if (box && adv.current) advRun(async () => {
      const acts = [...view.querySelectorAll('[data-action-index]')].map((x) => x.checked);
      adv.current = await api(`/api/advisories/${encodeURIComponent(adv.current.id)}`, {actions: acts});
      renderAdvList();
    });
  });
});
