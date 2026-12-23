'use strict';
/* Administrator-added advisory products. Relies on $, api, toast, escapeHTML (app.js) and adv, renderAssets,
   renderAdvDetail, fillProductSelect, advisoryOpen (advisory.js). */

const prod = {custom: [], link: null};
const PRODUCT_KINDS = [['dpkg', 'Ubuntu·Debian'], ['rpm', 'RHEL'], ['windows', 'Windows']];

function productsLoad(data) {
  prod.custom = data.custom_products || [];
  renderProducts();
}

function renderProducts() {
  $('product-count').textContent = `기본 ${Object.keys(adv.products).length - prod.custom.length}개 · 추가 ${prod.custom.length}개`;
  const counts = {};
  for (const a of (adv.assets && adv.assets.assets) || []) counts[a.key] = (counts[a.key] || 0) + 1;
  $('product-list').innerHTML = prod.custom.length ? prod.custom.map((p) => {
    const patterns = PRODUCT_KINDS.filter(([k]) => (p[k] || []).length).map(([k, label]) => `${label}: ${p[k].join(', ')}`).join(' · ') || '패키지 규칙 없음(수동 자산만)';
    return `<div class="adv-import"><div><strong>${escapeHTML(p.name)}</strong> <small>${escapeHTML(p.key)} · 자산 ${counts[p.key] || 0}개</small><small>권고문 표기: ${escapeHTML(p.aliases.join(', '))}</small><small>${escapeHTML(patterns)}</small></div><div class="product-buttons"><button class="text-button" data-product-edit="${escapeHTML(p.key)}">수정</button><button class="icon-button adv-x" data-product-delete="${escapeHTML(p.key)}" aria-label="제품 삭제" title="제품 삭제">×</button></div></div>`;
  }).join('') : '<p class="folder-empty">추가한 제품이 없습니다.</p>';
}

function productForm(p, link) {
  prod.link = link || null;
  $('product-key').value = p.key || '';
  $('product-name').value = p.name || '';
  $('product-aliases').value = (p.aliases || []).join(', ');
  for (const [k] of PRODUCT_KINDS) $(`product-${k}`).value = (p[k] || []).join(', ');
  $('product-form-title').textContent = p.key ? `제품 수정 · ${p.key}` : '제품 추가';
  $('product-cancel').classList.toggle('hidden', !p.key && !link);
  $('product-link').textContent = link ? `저장하면 이 권고문의 '${link.label}' 항목을 새 제품으로 바꾸고 등록 자산으로 다시 판정합니다.` : '';
}

// Prefill from a name-search result row: the package that was found becomes the product's package rule.
function productFromResult(r) {
  const label = r.product_label || r.asset;
  const p = {name: label, aliases: [label]};
  if (r.manager === 'windows') p.windows = [r.asset];
  else if (r.manager === 'rpm') p.rpm = [r.asset];
  else if (r.manager === 'dpkg') p.dpkg = [r.asset];
  else { p.dpkg = [r.asset]; p.rpm = [r.asset]; }
  productForm(p, {advisory: adv.current.id, index: r.product_index, label});
  $('product-admin').open = true;
  $('product-admin').scrollIntoView({behavior: 'smooth', block: 'start'});
  $('product-name').focus();
}

async function productSave() {
  const split = (id) => $(id).value.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
  const body = {key: $('product-key').value, name: $('product-name').value.trim(), aliases: split('product-aliases')};
  for (const [k] of PRODUCT_KINDS) body[k] = split(`product-${k}`);
  const res = await api('/api/products', body);
  adv.products = res.products;
  prod.custom = res.custom_products;
  const link = prod.link;
  productForm({});
  if (link && adv.current && adv.current.id === link.advisory) {
    const products = JSON.parse(JSON.stringify(adv.current.products || []));
    if (products[link.index]) {
      products[link.index].key = res.product.key;
      delete products[link.index].search;
      await api(`/api/advisories/${encodeURIComponent(link.advisory)}`, {products, confirmed: Boolean(adv.current.confirmed)});
      if (adv.current.confirmed) await api(`/api/advisories/${encodeURIComponent(link.advisory)}/assess`, {collect: false});
    }
  }
  await advisoryOpen();
  toast(`'${res.product.name}' 제품을 저장했습니다. 모든 서버의 저장된 패키지 목록에 적용했습니다.`);
}

async function productDelete(key) {
  const p = prod.custom.find((x) => x.key === key);
  if (!p || !confirm(`'${p.name}' 제품을 삭제할까요? 이 제품의 자산이 목록에서 빠지고, 이 제품을 쓰는 권고문은 다음 판정부터 이름 검색으로 판정합니다.`)) return;
  const res = await api('/api/products/delete', {key});
  adv.products = res.products;
  prod.custom = res.custom_products;
  await advisoryOpen();
  toast('제품을 삭제했습니다.');
}

document.addEventListener('DOMContentLoaded', () => {
  $('product-save').addEventListener('click', () => advRun(productSave));
  $('product-cancel').addEventListener('click', () => productForm({}));
  $('product-list').addEventListener('click', (e) => {
    const edit = e.target.closest('[data-product-edit]');
    if (edit) return productForm(prod.custom.find((x) => x.key === edit.dataset.productEdit) || {});
    const del = e.target.closest('[data-product-delete]');
    if (del) advRun(() => productDelete(del.dataset.productDelete));
  });
  $('adv-detail').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-register-result]');
    const results = adv.current && adv.current.assessment && adv.current.assessment.results;
    if (btn && results) productFromResult(results[+btn.dataset.registerResult]);
  });
});
window.productsLoad = productsLoad;
