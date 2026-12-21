'use strict';
/* Questions about an advisory or the asset posture view, in a side drawer.
   Relies on $, api, toast, escapeHTML, markdownToHTML, state (app.js), adv (advisory.js) and pos (posture.js).
   The server builds the context from stored data; conversations stay in this page and a reload clears them. */

const ctx = {open: false, scope: null, selection: null, convs: {}};
const CTX_SUGGESTIONS = {
  advisory: ['우리 시스템 중 바로 조치해야 할 곳은 어디인가요?', '확인 필요 항목은 무엇을 확인하면 되나요?', '보고용으로 조치 현황을 짧게 요약해 주세요.'],
  posture: ['조치가 가장 시급한 시스템은 어디인가요?', '남은 조치를 우선순위대로 정리해 주세요.', '보고용으로 전체 현황을 요약해 주세요.'],
};

// The scope follows what the view shows: the selected advisory, or the selected system / cell of the posture view.
function ctxScopeFor(kind, whole) {
  if (kind === 'advisory') {
    const a = adv.current;
    if (!a) return null;
    return {kind, key: 'adv:' + a.id, url: `/api/advisories/${encodeURIComponent(a.id)}/chat`, body: {},
      title: '권고문에 대해 질문', target: a.title, clearable: false};
  }
  const host = whole ? null : (pos.cell ? pos.cell.host : pos.host);
  const advisory = whole ? null : (pos.cell ? pos.cell.id : null);
  const title = advisory && (pos.data?.advisories.find((x) => x.id === advisory) || {}).title;
  return {kind, key: `pos:${host || ''}|${advisory || ''}`, url: '/api/assets/posture/chat', body: {host, advisory},
    title: '조치 현황에 대해 질문', target: [host, title].filter(Boolean).join(' · ') || '', clearable: Boolean(host || advisory)};
}

function ctxConv() { return ctx.convs[ctx.scope.key] ||= {messages: [], pending: false, error: ''}; }

function ctxRender() {
  const panel = $('ctx-chat');
  panel.classList.toggle('hidden', !ctx.open);
  document.body.classList.toggle('ctx-chatting', ctx.open);
  if (!ctx.open) return;
  const conv = ctxConv(), scope = ctx.scope;
  $('ctx-chat-title').textContent = scope.title;
  $('ctx-chat-target').classList.toggle('hidden', !scope.target);
  $('ctx-chat-target').firstElementChild.textContent = scope.target ? '질문 대상: ' + scope.target : '';
  $('ctx-chat-target-clear').classList.toggle('hidden', !scope.clearable);
  const note = scope.kind === 'advisory'
    ? '이 권고문의 추출 결과, 시스템별 판정과 조치 상태를 바탕으로 답합니다.'
    : '보유 시스템과 권고문별 판정·조치 상태를 바탕으로 답합니다.';
  $('ctx-chat-log').innerHTML = (conv.messages.length ? '' : `<p class="chat-note">${note} 답변은 참고용이며 조치 상태를 바꾸지 않습니다. 대화는 새로고침하면 지워집니다.</p><div class="chat-suggest">${CTX_SUGGESTIONS[scope.kind].map((q) => `<button type="button">${escapeHTML(q)}</button>`).join('')}</div>`) +
    conv.messages.map((m) => m.role === 'user' ? `<div class="chat-user">${escapeHTML(m.content)}</div>` : `<div class="llm-report-text">${markdownToHTML(m.content)}</div>`).join('') +
    (conv.pending ? '<p class="chat-note"><span class="spinner"></span> 답변을 작성하고 있습니다…</p>' : '') +
    (conv.error ? `<p class="chat-error">${escapeHTML(conv.error)}</p>` : '');
  $('ctx-chat-send').disabled = conv.pending;
  const log = $('ctx-chat-log'), question = [...log.querySelectorAll('.chat-user')].at(-1);
  log.scrollTop = conv.error ? log.scrollHeight : question ? question.offsetTop - log.offsetTop - 12 : 0;
}

function ctxOpen(kind) {
  if (!state.settings.llm_enabled || !state.settings.model) return toast('설정에서 LLM 연결과 모델을 설정해야 질문할 수 있습니다.', true);
  const scope = ctxScopeFor(kind);
  if (!scope) return toast('먼저 권고문을 선택하세요.', true);
  Object.assign(ctx, {open: true, scope, selection: scope.key});
  ctxRender();
  $('ctx-chat-input').focus();
}

function ctxClose() { ctx.open = false; ctxRender(); }

// Called when the view's selection changes, so an open drawer keeps answering about what is on screen.
function ctxSync(kind) {
  if (!ctx.open) return;
  if (state.view !== kind) return ctxClose();
  const scope = ctxScopeFor(kind);
  if (!scope) return ctxClose();
  // Follow a new selection; re-renders of the same selection keep a scope the user widened to the whole view.
  if (scope.key !== ctx.selection) { Object.assign(ctx, {scope, selection: scope.key}); ctxRender(); }
}

async function ctxSend(text) {
  const scope = ctx.scope, conv = ctxConv(), question = text.trim();
  if (!question || conv.pending) return;
  conv.messages.push({role: 'user', content: question});
  conv.pending = true; conv.error = '';
  ctxRender();
  try {
    const data = await api(scope.url, {...scope.body, messages: conv.messages.slice(-11)});
    conv.messages.push({role: 'assistant', content: data.answer});
  } catch (e) {
    conv.messages.pop();
    conv.error = e.message + ' 질문을 다시 보내 주세요.';
    if (ctx.scope.key === scope.key && !$('ctx-chat-input').value) $('ctx-chat-input').value = question;
  } finally {
    conv.pending = false;
    if (ctx.open && ctx.scope.key === scope.key) ctxRender();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  document.addEventListener('click', (event) => {
    const button = event.target.closest('[data-ctx-chat]');
    if (button) ctxOpen(button.dataset.ctxChat);
  });
  document.querySelectorAll('[data-view]').forEach((el) => el.addEventListener('click', () => setTimeout(() => ctx.open && ctxSync(ctx.scope.kind))));
  $('ctx-chat-close').addEventListener('click', ctxClose);
  $('ctx-chat-target-clear').addEventListener('click', () => { ctx.scope = ctxScopeFor('posture', true); ctxRender(); });
  $('ctx-chat-log').addEventListener('click', (event) => { const b = event.target.closest('.chat-suggest button'); if (b) ctxSend(b.textContent); });
  $('ctx-chat-form').addEventListener('submit', (event) => {
    event.preventDefault();
    if (ctxConv().pending) return;
    const text = $('ctx-chat-input').value;
    $('ctx-chat-input').value = '';
    ctxSend(text);
  });
  // Enter sends, Shift+Enter breaks the line. Enter that finishes a Korean syllable must not send.
  $('ctx-chat-input').addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) { event.preventDefault(); $('ctx-chat-form').requestSubmit(); }
  });
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape' && ctx.open && !document.querySelector('dialog[open]')) ctxClose(); });
});
