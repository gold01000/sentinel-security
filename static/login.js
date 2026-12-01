'use strict';
const $ = (id) => document.getElementById(id);
let csrf = '';

async function post(path, body) {
  const headers = {'Content-Type': 'application/json'};
  if (csrf) headers['X-CSRF-Token'] = csrf;
  const response = await fetch(path, {method: 'POST', credentials: 'same-origin', headers, body: JSON.stringify(body)});
  let data = {};
  try { data = await response.json(); } catch { /* fall through */ }
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function showChange(user) {
  $('login-panel').classList.add('hidden');
  $('change-panel').classList.remove('hidden');
  $('change-username').value = user.username;
  $('change-current').focus();
}

async function init() {
  try {
    const state = await (await fetch('/api/login-state', {credentials: 'same-origin'})).json();
    $('password-rule').textContent = state.password_rule || '';
    if (!state.has_users) { $('login-setup').classList.remove('hidden'); $('login-submit').disabled = true; }
    if (state.user && state.user.must_change_password) { csrf = state.csrf; showChange(state.user); return; }
    $('login-username').focus();
  } catch { $('login-error').textContent = '서버에 연결하지 못했습니다.'; }
}

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('login-error').textContent = '';
  $('login-submit').disabled = true;
  try {
    const data = await post('/api/login', {username: $('login-username').value, password: $('login-password').value});
    csrf = data.csrf;
    $('login-password').value = '';
    if (data.user.must_change_password) showChange(data.user); else location.replace('/');
  } catch (e) { $('login-error').textContent = e.message; $('login-password').select(); }
  finally { $('login-submit').disabled = false; }
});

$('change-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('change-error').textContent = '';
  if ($('change-new').value !== $('change-confirm').value) { $('change-error').textContent = '새 비밀번호 확인이 일치하지 않습니다.'; return; }
  try {
    await post('/api/me/password', {current: $('change-current').value, new: $('change-new').value});
    location.replace('/');
  } catch (e) { $('change-error').textContent = e.message; }
});

init();
