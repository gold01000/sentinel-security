'use strict';
/* Questions about a finished scan. Relies on $, api, toast, escapeHTML, markdownToHTML, ACTIVE and state from app.js.
   Conversations stay in this page: nothing is stored on the server, and a reload clears them. */

const CHAT_SUGGESTIONS = ['가장 먼저 고쳐야 할 것은 무엇인가요?', '오탐일 가능성이 큰 항목은 무엇인가요?', '보고용으로 짧게 요약해 주세요.'];
const chats = {};  // job id → {messages, pending, error, finding}
let chatJob = null;
let chatOpened = false;

function chatCurrent() { return chats[chatJob.id] ||= {messages:[], pending:false, error:'', finding:null}; }

// Called on every result render; redraws the log only when another report is shown.
function chatSync(job) {
  const ready = job && !ACTIVE.has(job.status) ? job : null;
  const changed = ready?.id !== chatJob?.id;
  chatJob = ready;
  const show = Boolean(ready) && chatOpened;
  $('chat-open').classList.toggle('hidden', !ready || show);
  $('chat-open').setAttribute('aria-expanded', String(show));
  $('chat-panel').classList.toggle('hidden', !show);
  $('result-body').classList.toggle('chatting', show);
  if (changed && ready) chatRender();
}

function chatRender() {
  const chat = chatCurrent();
  const finding = chatJob.findings.find((f) => f.id === chat.finding);
  $('chat-target').classList.toggle('hidden', !finding);
  $('chat-target').firstElementChild.textContent = finding ? '질문 대상: ' + finding.title : '';
  $('chat-log').innerHTML = (chat.messages.length ? '' : `<p class="chat-note">점검 결과를 바탕으로 답합니다. 개인정보와 인증정보는 가리고 전달하며, 대화는 새로고침하면 지워집니다.</p><div class="chat-suggest">${CHAT_SUGGESTIONS.map((q) => `<button type="button">${escapeHTML(q)}</button>`).join('')}</div>`) +
    chat.messages.map((m) => m.role === 'user' ? `<div class="chat-user">${escapeHTML(m.content)}</div>` : `<div class="llm-report-text">${markdownToHTML(m.content)}</div>`).join('') +
    (chat.pending ? '<p class="chat-note"><span class="spinner"></span> 답변을 작성하고 있습니다…</p>' : '') +
    (chat.error ? `<p class="chat-error">${escapeHTML(chat.error)}</p>` : '');
  $('chat-send').disabled = chat.pending;
  // Keep the latest question at the top so its answer is read from the first line.
  const log = $('chat-log'), question = [...log.querySelectorAll('.chat-user')].at(-1);
  log.scrollTop = chat.error ? log.scrollHeight : question ? question.offsetTop - log.offsetTop - 12 : 0;
}

function chatOpen(findingId) {
  if (!chatJob) return toast('점검이 끝난 뒤 질문할 수 있습니다.', true);
  if (!state.settings.llm_enabled || !state.settings.model) return toast('설정에서 Open WebUI와 모델을 연결해야 질문할 수 있습니다.', true);
  chatOpened = true;
  if (findingId) chatCurrent().finding = findingId;
  chatSync(chatJob);
  chatRender();
  $('chat-panel').scrollIntoView({block:'nearest'});
  $('chat-input').focus();
}

async function chatSend(text) {
  const job = chatJob, chat = chatCurrent(), question = text.trim();
  if (!question || chat.pending) return;
  chat.messages.push({role:'user', content:question});
  chat.pending = true; chat.error = '';
  chatRender();
  try {
    const data = await api(`/api/jobs/${encodeURIComponent(job.id)}/chat`, {messages:chat.messages.slice(-11), finding_id:chat.finding});
    chat.messages.push({role:'assistant', content:data.answer});
  } catch (e) {
    chat.messages.pop();
    chat.error = e.message + ' 질문을 다시 보내 주세요.';
    if (chatJob?.id === job.id && !$('chat-input').value) $('chat-input').value = question;
  } finally {
    chat.pending = false;
    if (chatJob?.id === job.id) chatRender();
  }
}

$('chat-open').addEventListener('click', () => chatOpen());
$('chat-close').addEventListener('click', () => { chatOpened = false; chatSync(chatJob); $('chat-open').focus(); });
$('ask-finding').addEventListener('click', (event) => { $('finding-dialog').close(); chatOpen(event.currentTarget.dataset.ask); });
$('chat-target-clear').addEventListener('click', () => { chatCurrent().finding = null; chatRender(); });
$('chat-log').addEventListener('click', (event) => { const button = event.target.closest('.chat-suggest button'); if (button) chatSend(button.textContent); });
$('chat-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const text = $('chat-input').value;
  if (chatCurrent().pending) return;
  $('chat-input').value = '';
  chatSend(text);
});
// Enter sends, Shift+Enter breaks the line. Enter that finishes a Korean syllable must not send.
$('chat-input').addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) { event.preventDefault(); $('chat-form').requestSubmit(); }
});
