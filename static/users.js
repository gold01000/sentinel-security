'use strict';
/* User management view (admin). Relies on $, api, toast, escapeHTML, formatTime and state from app.js. */

const usersState = {users: [], roles: {}};
const actionLabels = {
  'login.success': '로그인', 'login.failure': '로그인 실패', 'logout': '로그아웃', 'password.change': '비밀번호 변경',
  'user.create': '사용자 추가', 'user.update': '사용자 변경', 'user.delete': '사용자 삭제', 'settings.update': '설정 변경',
  'scan.start': '점검 시작', 'scan.cancel': '점검 중지', 'scan.chat': '점검 결과 질문', 'upload': '소스 업로드', 'advisory.create': '권고 등록',
  'advisory.update': '권고 수정', 'advisory.assess': '권고 판정', 'advisory.status': '조치 상태 변경',
  'advisory.delete': '권고 삭제', 'asset.collect': '자산 수집', 'asset.add': '자산 등록', 'asset.import': '자산 가져오기',
  'asset.delete': '자산 삭제',
};
const failureDetail = {unknown_user: '없는 아이디', bad_password: '비밀번호 불일치', locked: '잠긴 계정', disabled: '비활성 계정'};

async function usersOpen() {
  try {
    const data = await api('/api/users');
    usersState.users = data.users;
    usersState.roles = data.roles;
    renderUsers();
    await renderAudit();
  } catch (e) { toast(e.message, true); }
}

function userStatus(u) {
  if (u.disabled) return '<span class="badge missing">비활성</span>';
  if (u.locked) return '<span class="badge high">잠김</span>';
  if (u.must_change_password) return '<span class="badge medium">임시 비밀번호</span>';
  return '<span class="badge ready">정상</span>';
}

function renderUsers() {
  const me = state.user?.id;
  const rows = usersState.users.map((u) => {
    const self = u.id === me;
    const roleSelect = `<select data-user-role="${escapeHTML(u.id)}" ${self ? 'disabled title="자신의 역할은 바꿀 수 없습니다"' : ''}>` +
      Object.entries(usersState.roles).map(([k, v]) => `<option value="${escapeHTML(k)}"${k === u.role ? ' selected' : ''}>${escapeHTML(v)}</option>`).join('') + '</select>';
    const actions = self ? '<small>현재 로그인</small>' : [
      `<button class="button secondary" data-user-action="reset" data-user-id="${escapeHTML(u.id)}">비밀번호 재설정</button>`,
      u.locked ? `<button class="button secondary" data-user-action="unlock" data-user-id="${escapeHTML(u.id)}">잠금 해제</button>` : '',
      `<button class="button secondary" data-user-action="${u.disabled ? 'enable' : 'disable'}" data-user-id="${escapeHTML(u.id)}">${u.disabled ? '활성화' : '비활성화'}</button>`,
      `<button class="button danger" data-user-action="delete" data-user-id="${escapeHTML(u.id)}">삭제</button>`,
    ].join('');
    return `<tr><td><strong>${escapeHTML(u.display_name || u.username)}</strong><small>${escapeHTML(u.username)}</small></td><td>${roleSelect}</td><td>${userStatus(u)}</td>` +
      `<td>${u.last_login ? escapeHTML(formatTime(u.last_login)) : '-'}</td><td><div class="users-actions">${actions}</div></td></tr>`;
  }).join('');
  $('users-table').innerHTML = `<table class="result-table users-table"><thead><tr><th>사용자</th><th>역할</th><th>상태</th><th>마지막 로그인</th><th>관리</th></tr></thead><tbody>${rows || '<tr><td colspan="5">사용자가 없습니다.</td></tr>'}</tbody></table>`;
}

async function renderAudit() {
  const data = await api('/api/audit');
  const rows = data.entries.slice(0, 200).map((e) => {
    const failed = e.action === 'login.failure';
    const detail = failed ? (failureDetail[e.detail] || e.detail) : e.detail;
    return `<tr><td>${escapeHTML(formatTime(e.at))}</td><td>${escapeHTML(e.user || '-')}</td><td>${failed ? '<span class="badge high">' : ''}${escapeHTML(actionLabels[e.action] || e.action)}${failed ? '</span>' : ''}</td>` +
      `<td>${escapeHTML(e.target || '')}</td><td>${escapeHTML(detail || '')}</td><td>${escapeHTML(e.ip || '')}</td></tr>`;
  }).join('');
  $('audit-table').innerHTML = `<table class="result-table audit-table"><thead><tr><th>시각</th><th>사용자</th><th>작업</th><th>대상</th><th>내용</th><th>IP</th></tr></thead><tbody>${rows || '<tr><td colspan="6">기록이 없습니다.</td></tr>'}</tbody></table>` +
    (data.entries.length > 200 ? '<p class="table-empty">최근 200건만 표시합니다. 전체 기록은 서버의 .security-data/audit.jsonl에 있습니다.</p>' : '');
}

function showTempPassword(user, password) {
  $('temp-password-box').classList.remove('hidden');
  $('temp-password').textContent = `${user.username} · ${password}`;
}

async function updateUser(id, changes, message) {
  const data = await api('/api/users/update', {id, ...changes});
  if (data.temp_password) showTempPassword(data.user, data.temp_password);
  toast(message);
  await usersOpen();
}

$('create-user').addEventListener('click', async () => {
  try {
    const data = await api('/api/users', {username: $('new-username').value, display_name: $('new-display').value, role: $('new-role').value});
    showTempPassword(data.user, data.temp_password);
    $('new-username').value = ''; $('new-display').value = '';
    toast('사용자를 추가했습니다.');
    await usersOpen();
  } catch (e) { toast(e.message, true); }
});

document.addEventListener('change', async (event) => {
  const select = event.target.closest('[data-user-role]');
  if (!select) return;
  try { await updateUser(select.dataset.userRole, {role: select.value}, '역할을 변경했습니다. 해당 사용자는 다시 로그인해야 합니다.'); }
  catch (e) { toast(e.message, true); await usersOpen(); }
});

const pendingConfirm = {};
document.addEventListener('click', async (event) => {
  if (event.target.id === 'refresh-audit') { renderAudit().catch((e) => toast(e.message, true)); return; }
  const button = event.target.closest('[data-user-action]');
  if (!button) return;
  const {userAction: action, userId: id} = button.dataset;
  const user = usersState.users.find((u) => u.id === id);
  if (!user) return;
  // Destructive actions need a second click within 4 seconds (no browser dialogs in this app).
  if (['delete', 'reset', 'disable'].includes(action)) {
    const key = action + id;
    if (!pendingConfirm[key]) {
      pendingConfirm[key] = setTimeout(() => { delete pendingConfirm[key]; button.textContent = button.dataset.label; }, 4000);
      button.dataset.label = button.textContent;
      button.textContent = '한 번 더 눌러 확인';
      return;
    }
    clearTimeout(pendingConfirm[key]); delete pendingConfirm[key];
  }
  try {
    if (action === 'delete') { await api('/api/users/delete', {id}); toast(`${user.username} 계정을 삭제했습니다.`); await usersOpen(); }
    if (action === 'reset') await updateUser(id, {reset_password: true}, '임시 비밀번호를 발급했습니다. 기존 로그인은 종료됩니다.');
    if (action === 'unlock') await updateUser(id, {unlock: true}, '잠금을 해제했습니다.');
    if (action === 'disable') await updateUser(id, {disabled: true}, '계정을 비활성화했습니다.');
    if (action === 'enable') await updateUser(id, {disabled: false}, '계정을 활성화했습니다.');
  } catch (e) { toast(e.message, true); }
});
