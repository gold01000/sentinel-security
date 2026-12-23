'use strict';

const $ = (id) => document.getElementById(id);
const escapeHTML = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function inlineMarkdown(value) {
  return escapeHTML(value)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/__([^_]+)__/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>');
}

function markdownToHTML(value) {
  const lines = String(value ?? '').replace(/\r\n?/g, '\n').split('\n');
  const output = [];
  const fence = String.fromCharCode(96).repeat(3);
  let list = '', code = false, codeLines = [];
  const closeList = () => { if (list) { output.push('</' + list + '>'); list = ''; } };
  const cells = (line) => {
    let text = line.trim();
    if (text.startsWith('|')) text = text.slice(1);
    if (text.endsWith('|')) text = text.slice(0,-1);
    return text.split('|').map((cell) => cell.trim());
  };
  const tableDivider = (line) => {
    const parts = cells(line);
    return parts.length > 0 && parts.every((cell) => /^:?-{3,}:?$/.test(cell));
  };
  for (let index=0; index<lines.length; index++) {
    const raw = lines[index];
    if (raw.trim().startsWith(fence)) {
      closeList();
      if (code) { output.push('<pre><code>' + escapeHTML(codeLines.join('\n')) + '</code></pre>'); codeLines = []; }
      code = !code;
      continue;
    }
    if (code) { codeLines.push(raw); continue; }
    if (raw.includes('|') && index + 1 < lines.length && tableDivider(lines[index + 1])) {
      closeList();
      const headings = cells(raw);
      const dividers = cells(lines[index + 1]);
      const aligns = dividers.map((cell) => cell.startsWith(':') && cell.endsWith(':') ? 'center' : cell.endsWith(':') ? 'right' : 'left');
      index += 2;
      const rows = [];
      while (index < lines.length && lines[index].includes('|') && lines[index].trim()) {
        rows.push(cells(lines[index]));
        index++;
      }
      index--;
      const header = headings.map((cell,column) => '<th class="md-align-' + aligns[column] + '">' + inlineMarkdown(cell) + '</th>').join('');
      const body = rows.map((row) => '<tr>' + headings.map((_,column) =>
        '<td class="md-align-' + aligns[column] + '">' + inlineMarkdown(row[column] || '') + '</td>').join('') + '</tr>').join('');
      output.push('<div class="md-table-wrap"><table class="md-table"><thead><tr>' + header + '</tr></thead><tbody>' + body + '</tbody></table></div>');
      continue;
    }
    const heading = raw.match(/^(#{1,4})\s+(.+)$/);
    if (heading) { closeList(); const level = heading[1].length + 1; output.push('<h' + level + '>' + inlineMarkdown(heading[2]) + '</h' + level + '>'); continue; }
    const unordered = raw.match(/^\s*[-*]\s+(.+)$/);
    const ordered = raw.match(/^\s*\d+[.)]\s+(.+)$/);
    if (unordered || ordered) {
      const kind = unordered ? 'ul' : 'ol';
      if (list !== kind) { closeList(); list = kind; output.push('<' + kind + '>'); }
      output.push('<li>' + inlineMarkdown((unordered || ordered)[1]) + '</li>');
      continue;
    }
    closeList();
    if (!raw.trim()) { output.push('<div class="md-space"></div>'); continue; }
    output.push('<p>' + inlineMarkdown(raw) + '</p>');
  }
  closeList();
  if (codeLines.length) output.push('<pre><code>' + escapeHTML(codeLines.join('\n')) + '</code></pre>');
  return output.join('');
}

const ACTIVE = new Set(['queued', 'running', 'analyzing']);
// privacy와 ai는 예전 점검 기록의 이름으로만 쓴다
const labels = {source:'소스코드 점검', web:'웹 점검', privacy:'개인정보 노출 점검', ai:'AI·MCP 점검', advisory:'보안권고 대응', posture:'자산보안관리', users:'사용자 관리', settings:'설정'};
const checkCoverage = {
  'implementing-semgrep-for-custom-sast-rules': ['SQL 문자열 보간', 'shell=True 명령 실행', 'JWT 서명 검증 비활성화', 'TLS 인증서 검증 비활성화', 'eval 동적 코드 실행', 'HTML 직접 삽입', 'React raw HTML 삽입', 'Node TLS 검증 비활성화'],
  'implementing-secret-scanning-with-gitleaks': ['API 키·토큰·비밀번호 패턴', '개인키와 인증서 비밀정보', '현재 소스 파일', '선택 시 Git 커밋 이력'],
  'scanning-iac-and-images-with-trivy': ['패키지·라이브러리 취약점', 'IaC·배포 설정 오류', '소스 내 비밀정보', '수정 버전 제공 여부'],
  'detecting-dependency-confusion': ['npm scope별 사설 registry 고정', 'PyPI extra-index-url 혼합', 'Maven 복수 repository 선언', 'manifest 구문 오류'],
  'detecting-typosquatting-packages': ['npm·PyPI 의존성 이름', '내장 주요 패키지와 편집거리 비교', '한 글자 오타·유사 이름 후보', '수동 게시자·출처 확인 안내'],
  'detecting-malicious-npm-packages': ['preinstall·install·postinstall·prepare', '외부 통신·환경변수·프로세스 실행 패턴', 'lock 파일 hasInstallScript', '패키지 설치·실행 없는 정적 검사'],
  'integrating-dast-with-owasp-zap-in-pipeline': ['대상 페이지 Spider 탐색', '수집 응답 수동 분석', '보안 헤더·쿠키·콘텐츠 정책', '선택 시 능동 공격 검사'],
  'testing-api-authentication-weaknesses': ['익명 요청과 사용자 A 인증 요청 비교', '인증 필수 경로의 HTTP 상태', 'JWT alg=none 여부', 'JWT 만료 exp 클레임'],
  'testing-api-for-broken-object-level-authorization': ['사용자 B 소유 객체 정상 조회', '같은 객체에 대한 사용자 A 접근', 'A/B HTTP 상태 비교', 'A/B 응답 내용 비교'],
  'detecting-broken-object-property-level-authorization': ['API JSON 응답 파싱', '허용 필드 목록과 실제 필드 비교', '중첩 객체·배열 필드', '비밀번호·토큰·개인정보성 필드'],
  'exploiting-broken-function-level-authorization': ['관리자 전용 GET 경로', '일반 사용자 A의 접근 상태', '401·403 접근 거부 여부', '관리자 데이터 반환 가능성'],
  'performing-security-headers-audit': ['Content-Security-Policy', 'X-Content-Type-Options', 'HSTS(HTTPS)', 'frame-ancestors 또는 X-Frame-Options', 'CSP unsafe-eval', '쿠키 HttpOnly·SameSite·Secure'],
  'testing-cors-misconfiguration': ['지정 API에 외부 Origin GET 요청', 'Access-Control-Allow-Origin', 'Access-Control-Allow-Credentials', 'Origin 반사와 와일드카드 조합'],
  'testing-for-sensitive-data-exposure': ['이메일 주소 형식', '국내 전화번호 형식', '주민·외국인등록번호 형식', 'Luhn 검증 카드번호', 'API 키·토큰·개인키 패턴', '웹 응답·동일 출처 JavaScript·지정 API 또는 소스 파일'],
  'performing-web-application-penetration-test': ['기술 스택·제품 버전 응답 헤더', 'HTML 폼 방식과 제출 출처', 'HTTPS 페이지의 평문 리소스', 'POST 폼 CSRF 방어 후보', 'JavaScript 소스맵 노출', '민감한 개발 주석', '클라이언트 API 진입점'],
  'testing-api-security-with-owasp-top-10': ['지정 API 익명·인증 GET 비교', 'rate limit 응답 헤더', '1 MB 이상 대용량 응답', '서버 오류 응답', '변경 요청·부하 테스트 제외'],
  'auditing-mcp-servers-for-tool-poisoning': ['MCP 설정 JSON', '도구 설명 내 은폐 지시문', '원격 평문 연결', '고정 인증정보 후보', '패키지 버전 고정'],
  'securing-agentic-ai-tool-invocation': ['도구 허용 목록', '인자 스키마 검증', '고위험 호출 사용자 승인', '도구 호출 감사 로그'],
  'auditing-single-file-web-tools': ['HTML·JS 파일의 내장 라이브러리 버전(retire.js 시그니처)', '알려진 CVE와 수정 버전·임시 완화 설정', 'base64·gzip으로 숨겨진 내장 코드 해제', '외부 서버 통신·외부 리소스 로드', 'eval·HTML 삽입·sandbox 없는 iframe', '클라이언트 측 잠금·브라우저 저장소·암호화 구현'],
  'auditing-exposed-ai-endpoints': ['화면·JavaScript의 AI 서비스 비밀키', '브라우저의 외부 AI 직접 호출', '노출된 시스템 지시문', '인증 없는 AI 모델 목록', '인증 없는 MCP 접속점'],
  'checking-development-security-rules': ['출처·라이선스·모델 안전성', '중요정보 직접 저장', '승인 목록에 없는 외부 접속·전송', '키 입력·화면·클립보드 등 정보 수집', '파일 전체 탐색·시스템 설정 변경', '보안프로그램 해제·우회'],
  'performing-web-application-vulnerability-triage': ['동일 스킬·규칙·위치의 중복 발견 제거', '심각도 기준 결과 정렬', '검사 실패·건너뛰기·부분 완료 상태 보존', '발견 항목을 검토 후보로 구분']
};
const statusLabels = {not_applicable:'해당 없음', queued:'대기 중', running:'점검 중', analyzing:'LLM 분석 중', completed:'범위 내 완료', partial:'일부 미검사', failed:'실행 실패', skipped:'미검사', cancelled:'중지됨', interrupted:'서버 재시작으로 중단'};
const severityLabels = {critical:'치명적', high:'높음', medium:'중간', low:'낮음', info:'정보'};
const state = {view:'source', settings:{}, skills:[], tools:{}, jobs:[], currentJobs:{}, selected:{}, csrf:'', booted:false, uploading:false, severity:'all', search:'', policy:0, folder:'', folderDestination:'source-path', pollTimer:null, fetching:false, resultView:'execution'};
let toastTimer;

function toast(message, error=false) {
  $('toast').textContent = message;
  $('toast').classList.remove('hidden');
  $('toast').classList.toggle('error', error);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $('toast').classList.add('hidden'), error ? 7000 : 4000);
}

async function api(path, body) {
  const options = {credentials:'same-origin', headers:{}};
  if (body !== undefined) {
    options.method = 'POST';
    options.headers = {'Content-Type':'application/json', 'X-CSRF-Token':state.csrf};
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (response.status === 401) { location.replace('/login'); throw new Error('로그인이 필요합니다.'); }
  let data;
  try { data = await response.json(); } catch { throw new Error('서버 응답을 읽지 못했습니다. 연결 상태를 확인하세요.'); }
  if (!response.ok) { const err = new Error(data.error || `HTTP ${response.status}`); err.status = response.status; err.data = data; throw err; }
  return data;
}

const skillGroups = {source:'코드·의존성', web:'웹·API 취약점', policy:'개발 보안수칙', privacy:'개인정보 노출', ai:'AI·MCP'};
// 예전 개인정보·AI 점검 기록은 대상에 맞는 화면에서 연다
const viewOf = (job) => job.kind === 'ai' ? 'source' : job.kind !== 'privacy' ? job.kind : ['site','both'].includes(job.privacy_target) ? 'web' : 'source';

function eligibleSkills() { return state.skills.filter((s) => (s.kinds || [s.category]).includes(state.view)); }
function engineReady(engine) { return engine === 'builtin' || Boolean(state.tools[engine]); }

function renderSkills() {
  const skills = eligibleSkills();
  if (!state.selected[state.view]) state.selected[state.view] = new Set(skills.map((s) => s.id));
  const selected = state.selected[state.view];
  $('skill-options').innerHTML = Object.entries(skillGroups).map(([group,name]) => {
    const members = skills.filter((s) => s.category === group);
    if (!members.length) return '';
    const missing = members.filter((s) => !engineReady(s.engine)).length;
    return `<details class="skill-group" data-group="${group}"><summary><input type="checkbox" data-skill-group="${group}" aria-label="${name} 전체 선택"><span class="skill-text">${name}<small></small></span>${missing ? `<span class="badge missing">미설치 ${missing}</span>` : ''}</summary>` +
      members.map((s) => `<label class="skill-option"><input type="checkbox" data-skill="${escapeHTML(s.id)}" ${selected.has(s.id)?'checked':''}><span class="skill-text">${escapeHTML(s.name)}<small>${escapeHTML(s.description)}</small></span><span class="badge ${s.engine==='builtin'?'builtin':engineReady(s.engine)?'ready':'missing'}">${s.engine==='builtin'?'내장':engineReady(s.engine)?'연동 준비':'미설치'}</span></label>`).join('') + '</details>';
  }).join('');
  updateSkillGroups();
  $('summary-skills').innerHTML = `${skills.length} <span>개</span>`;
  $('summary-engines').innerHTML = `${skills.filter((s) => engineReady(s.engine)).length} <span>/ ${skills.length}</span>`;
  $('engine-summary-note').textContent = skills.every((s) => engineReady(s.engine)) ? '내장·외부 엔진' : '일부 엔진 미설치';
  $('active-scan-row').classList.toggle('hidden', state.view !== 'web');
  $('git-history-row').classList.toggle('hidden', state.view !== 'source');
  const canLLM = state.settings.llm_enabled && state.settings.model;
  $('use-llm').disabled = !canLLM;
  if (!canLLM) $('use-llm').checked = false;
  $('llm-option-hint').textContent = canLLM ? `모델: ${state.settings.model} · 탭별 보안점검 안내서 프롬프트 자동 적용` : '설정에서 LLM 연결과 모델을 설정하세요.';
  updateStartButton();
}

function updateSkillGroups() {
  document.querySelectorAll('.skill-group').forEach((group) => {
    const boxes = [...group.querySelectorAll('[data-skill]')];
    const on = boxes.filter((box) => box.checked).length;
    const all = group.querySelector('[data-skill-group]');
    all.checked = on === boxes.length;
    all.indeterminate = on > 0 && on < boxes.length;
    group.querySelector('summary small').textContent = `${boxes.length}개 중 ${on}개 선택`;
  });
}

function setView(view) {
  if (!labels[view]) return;
  if (['settings','users'].includes(view) && state.user?.role !== 'admin') return;
  state.view = view;
  state.severity = 'all'; state.search = ''; state.policy = 0;
  document.querySelectorAll('[data-view]').forEach((el) => {
    el.classList.toggle('active', el.dataset.view === view);
    if (el.matches('.tab,.nav-item')) el.setAttribute('aria-current', el.dataset.view === view ? 'page' : 'false');
  });
  $('breadcrumb-title').textContent = labels[view];
  $('scan-workspace').classList.toggle('hidden', ['settings','advisory','posture','users'].includes(view));
  $('posture-view').classList.toggle('hidden', view !== 'posture');
  $('settings-view').classList.toggle('hidden', view !== 'settings');
  $('advisory-view').classList.toggle('hidden', view !== 'advisory');
  $('users-view').classList.toggle('hidden', view !== 'users');
  if (view === 'users') {
    $('page-title').textContent = '누가 무엇을 할 수 있는지 관리하세요.';
    $('page-description').textContent = '계정과 역할을 관리하고, 로그인과 변경 작업의 감사 기록을 확인합니다.';
    usersOpen();
    return;
  }
  if (view === 'posture') {
    $('page-title').textContent = '보유 시스템의 보안권고 조치를 한눈에.';
    $('page-description').textContent = '가져온 서버마다 보안권고문별 판정과 조치 상태를 모아 보고, 남은 조치를 바로 처리합니다.';
    postureOpen();
    return;
  }
  if (view === 'advisory') {
    $('page-title').textContent = '보안권고, 받은 날 바로 대응하세요.';
    $('page-description').textContent = '권고문에서 영향 버전을 추출해 이 서버와 등록 자산에 해당하는지 판정하고, 조치 계획과 이행 현황을 관리합니다.';
    advisoryOpen();
    return;
  }
  $('page-title').textContent = view === 'settings' ? '내 환경에 맞게 연결하세요.' : '앱의 보안을 한 단계 먼저.';
  $('page-description').textContent = view === 'settings' ? 'LLM 연결(Open WebUI·OpenAI 호환), 모델과 기본 점검 대상을 한곳에서 관리합니다.' : '코드부터 실행 중인 서비스까지, 근거를 바탕으로 보안 위험을 확인하세요.';
  if (view === 'settings') { fillSettings(); renderEngines(); return; }
  const source = view === 'source';
  $('source-target').classList.toggle('hidden', !source);
  $('site-target').classList.toggle('hidden', source);
  $('target-type-label').textContent = source ? 'SOURCE CODE' : 'WEBSITE & API';
  $('target-footer-text').textContent = source ? '원본 소스를 수정하거나 실행하지 않습니다.' : '기본 내장 검사는 GET 조회만 수행합니다.';
  renderSkills();
  renderResults();
}

function updateConnection() {
  const enabled = state.settings.llm_enabled && state.settings.model;
  $('llm-status').classList.toggle('connected', Boolean(enabled));
  $('llm-status').innerHTML = `<span class="status-dot"></span>${enabled ? escapeHTML(state.settings.model) : 'LLM 미설정'}`;
  $('llm-status').title = enabled ? '모델이 설정되었습니다. 연결 확인은 설정 화면에서 실행하세요.' : 'LLM 연결 설정이 필요합니다.';
  $('workspace-name').textContent = state.settings.target_name || '내 프로젝트';
}

const API_FORMAT_HINTS = {
  openwebui: ['http://localhost:3000', 'Open WebUI 주소를 입력하세요. /api/models와 /api/chat/completions를 사용합니다.', 'LOCAL LLM'],
  openai: ['https://api.clovastudio.go.kr/api/v1', '버전 경로까지 넣은 base URL을 입력하세요(OpenAI SDK의 base_url과 같음). 뒤에 /chat/completions와 /models를 붙여 호출합니다. 모델 목록을 못 불러오면 모델 ID를 직접 입력하세요. 외부 서비스라면 마스킹한 점검 결과·권고 판정 결과가 그 서비스로 전송됩니다.', 'OPENAI COMPATIBLE'],
};

function updateApiFormat() {
  const [placeholder, hint, label] = API_FORMAT_HINTS[$('setting-api-format').value] || API_FORMAT_HINTS.openwebui;
  $('setting-base-url').placeholder = placeholder;
  $('base-url-hint').textContent = hint;
  $('llm-kind-label').textContent = label;
}

function fillSettings() {
  const mapping = {'setting-base-url':'base_url','setting-model':'model','setting-source-path':'source_path','setting-site-url':'site_url','setting-target-name':'target_name','setting-approved-hosts':'approved_hosts','setting-timeout':'timeout','setting-max-tokens':'max_tokens','setting-upload-retention':'upload_retention_days'};
  for (const [id,key] of Object.entries(mapping)) $(id).value = state.settings[key] ?? '';
  $('setting-api-key').value = '';
  $('clear-api-key').checked = false;
  $('setting-tls-insecure').checked = state.settings.tls_verify === false;
  $('setting-llm-enabled').checked = Boolean(state.settings.llm_enabled);
  $('setting-api-format').value = state.settings.api_format || 'openwebui';
  updateApiFormat();
  $('key-status').textContent = state.settings.has_api_key ? '등록됨 · 빈칸이면 유지' : '미등록';
  $('setting-api-key').placeholder = state.settings.has_api_key ? '변경할 때만 새 API 키를 입력하세요' : 'API 키 입력';
}

function settingsPayload() {
  return {api_format:$('setting-api-format').value, base_url:$('setting-base-url').value.trim(), api_key:$('setting-api-key').value.trim(), clear_api_key:$('clear-api-key').checked,
    tls_verify:!$('setting-tls-insecure').checked,
    model:$('setting-model').value.trim(), llm_enabled:$('setting-llm-enabled').checked, timeout:Number($('setting-timeout').value),
    max_tokens:Number($('setting-max-tokens').value), target_name:$('setting-target-name').value.trim(),
    source_path:$('setting-source-path').value.trim(), site_url:$('setting-site-url').value.trim(), approved_hosts:$('setting-approved-hosts').value.trim(),
    upload_retention_days:Number($('setting-upload-retention').value)};
}

function renderEngines() {
  $('engine-list').innerHTML = [['semgrep','Semgrep','소스코드 SAST'],['gitleaks','Gitleaks','비밀정보·Git 이력'],['trivy','Trivy','의존성·설정'],['zap','OWASP ZAP','Docker 실행 환경'],['builtin','내장 검사','API 권한·헤더·CORS·개인정보']].map(([id,name,desc]) => `<div class="engine-row"><span>${name}<small>${desc}</small></span><span class="badge ${engineReady(id)?'ready':'missing'}">${engineReady(id)?'사용 가능':'미설치'}</span></div>`).join('');
}

async function saveSettings() {
  $('save-settings').disabled = true;
  try {
    state.settings = await api('/api/settings', settingsPayload());
    $('source-path').value = '';
    $('site-url').value = state.settings.site_url;
    updateConnection(); fillSettings(); toast('설정을 저장했습니다. 다음 점검부터 적용됩니다.');
  } catch (e) { toast(e.message, true); }
  finally { $('save-settings').disabled = false; }
}

async function fetchModels() {
  $('fetch-models').disabled = true;
  $('model-status').textContent = 'LLM 서버 연결을 확인하고 모델을 불러오는 중입니다…';
  $('model-status').title = '';
  try {
    const result = await api('/api/models', {api_format:$('setting-api-format').value, base_url:$('setting-base-url').value.trim(), api_key:$('setting-api-key').value.trim(), clear_api_key:$('clear-api-key').checked,
      tls_verify:!$('setting-tls-insecure').checked, model:$('setting-model').value.trim()});
    if (result.manual) {
      $('model-list').innerHTML = '';
      $('model-status').textContent = '연결 성공 · 대화 API가 응답했습니다. 모델 목록은 불러올 수 없으니 입력한 모델 ID로 설정을 저장하세요.';
      $('model-status').title = '모델 목록 조회 실패: ' + result.list_error;
      return;
    }
    $('model-list').innerHTML = result.models.map((m) => `<option value="${escapeHTML(m.id)}">${escapeHTML(m.name)}</option>`).join('');
    if (!$('setting-model').value && result.models.length) $('setting-model').value = result.models[0].id;
    $('model-status').textContent = result.models.length ? `연결 성공 · ${result.models.length}개 모델. 원하는 모델을 선택한 뒤 설정을 저장하세요.` : '연결됐지만 사용 가능한 모델이 없습니다. 모델 설정을 확인하거나 모델 ID를 직접 입력하세요.';
  } catch (e) { $('model-status').textContent = e.message; toast(e.message, true); }
  finally { $('fetch-models').disabled = false; }
}

async function openFolder(destination) {
  state.folderDestination = destination;
  $('folder-dialog').showModal();
  $('folder-list').innerHTML = '<p class="folder-empty">폴더 목록을 불러오는 중입니다…</p>';
  $('select-folder').disabled = true;
  try { await loadFolder($(destination).value.trim()); }
  catch (e) { toast(e.message, true); await loadFolder(''); }
}

async function loadFolder(path) {
  const data = await api('/api/sources?path=' + encodeURIComponent(path));
  state.folder = data.path;
  $('folder-roots').innerHTML = data.roots.map((r) => `<button data-folder="${escapeHTML(r)}">${escapeHTML(r)}</button>`).join('');
  $('folder-current').textContent = data.path || '위에서 허용된 소스 루트를 선택하세요.';
  $('folder-list').innerHTML = (data.parent ? `<button class="folder-item" data-folder="${escapeHTML(data.parent)}">↑ 상위 폴더<span>↗</span></button>` : '') + data.directories.map((d) => `<button class="folder-item" data-folder="${escapeHTML(d.path)}">▱ ${escapeHTML(d.name)}<span>›</span></button>`).join('') + (!data.directories.length ? `<p class="folder-empty">${data.path?'하위 폴더가 없습니다. 현재 폴더를 선택할 수 있습니다.':'허용 루트를 선택하면 폴더 목록이 나타납니다.'}</p>` : '');
  $('select-folder').disabled = !data.path;
}

// Folders the scanners never read; same list as EXCLUDED_DIRS in security_app/storage.py.
const EXCLUDED_DIRS = new Set(['.git', 'node_modules', 'vendor', '.venv', 'venv', '__pycache__', '.security-data', 'dist', 'build']);
const skippedNote = (n) => n ? ` (제외 폴더 파일 ${n.toLocaleString()}개 건너뜀)` : '';

async function uploadFolder(fileList) {
  const all = [...fileList];
  if (!all.length) return;
  // The first part is the chosen folder itself; only folders inside it are dropped.
  const files = all.filter((file) => !(file.webkitRelativePath || file.name).split('/').slice(1, -1).some((part) => EXCLUDED_DIRS.has(part)));
  const skipped = all.length - files.length;
  if (!files.length) return toast('점검할 파일이 없습니다. 제외 폴더(' + [...EXCLUDED_DIRS].join(', ') + ')만 있습니다.', true);
  if (files.length > 5000) return toast(`폴더는 최대 5,000개 파일까지 업로드할 수 있습니다. 제외 폴더를 빼고도 ${files.length.toLocaleString()}개입니다.`, true);
  const total = files.reduce((sum,file) => sum + file.size, 0);
  if (total > 25*1024*1024 || files.some((file) => file.size > 20*1024*1024))
    return toast('폴더는 전체 25 MB, 개별 파일 20 MB 이하여야 합니다(제외 폴더 빼고).', true);
  state.uploading = true; updateStartButton();
  const rootName = (files[0].webkitRelativePath || files[0].name).split('/')[0];
  $('upload-status').textContent = rootName + ' · ' + files.length + '개 파일을 읽는 중…';
  try {
    const payload = [];
    for (const file of files) {
      const data = await new Promise((resolve,reject) => { const reader=new FileReader(); reader.onload=()=>resolve(String(reader.result).split(',')[1]); reader.onerror=()=>reject(new Error('파일을 읽지 못했습니다.')); reader.readAsDataURL(file); });
      payload.push({path:file.webkitRelativePath || file.name,data});
    }
    const result = await api('/api/uploads',{type:'folder',files:payload});
    $('source-path').value = result.path;
    $('selected-source').textContent = rootName + ' · 로컬 폴더 · ' + result.files + '개 파일';
    $('git-history').checked = false;
    $('upload-status').textContent = rootName + ' · ' + result.files + '개 파일 준비 완료' + skippedNote(skipped + (result.skipped || 0));
    toast('로컬 폴더를 업로드했습니다. 점검을 시작할 수 있습니다.');
  } catch(e) { $('upload-status').textContent=e.message; toast(e.message,true); }
  finally { state.uploading=false; $('folder-upload').value=''; updateStartButton(); }
}

async function upload(file) {
  if (!file) return;
  const html = /\.html?$/i.test(file.name);
  if (!html && !/\.zip$/i.test(file.name)) return toast('ZIP 또는 HTML 파일을 선택하세요.', true);
  if (file.size > (html ? 20 : 25)*1024*1024) return toast(html ? 'HTML 파일은 최대 20 MB입니다.' : 'ZIP 파일은 최대 25 MB입니다.', true);
  state.uploading = true; updateStartButton();
  $('upload-status').textContent = `${file.name} 업로드 중…`;
  try {
    const encoded = await new Promise((resolve,reject) => {const reader = new FileReader(); reader.onload = () => resolve(String(reader.result).split(',')[1]); reader.onerror = () => reject(new Error('파일을 읽지 못했습니다.')); reader.readAsDataURL(file);});
    const result = await api('/api/uploads', html ? {type:'folder', files:[{path:file.name, data:encoded}]} : {data:encoded});
    $('source-path').value = result.path;
    $('selected-source').textContent = file.name + (html ? ' · HTML · ' : ' · ZIP · ') + result.files + '개 파일';
    $('git-history').checked = false;
    $('upload-status').textContent = `${file.name} · ${result.files}개 파일 준비 완료` + skippedNote(result.skipped);
    toast('소스코드를 업로드했습니다. 점검을 시작할 수 있습니다.');
  } catch (e) { $('upload-status').textContent = e.message; toast(e.message,true); }
  finally { state.uploading = false; $('zip-upload').value = ''; updateStartButton(); }
}

function updateAuthMode() {
  const mode = $('auth-mode').value;
  $('bearer-auth-fields').classList.toggle('hidden', mode !== 'bearer');
  $('login-auth-fields').classList.toggle('hidden', !['form','json'].includes(mode));
}

function clearCredentials() {
  for (const id of ['token-a','token-b','username-a','password-a','username-b','password-b']) $(id).value = '';
}

const lines = (id) => $(id).value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
async function startScan() {
  const skills = [...(state.selected[state.view] || [])];
  if (!skills.length) return toast('점검 항목을 한 개 이상 선택하세요.',true);
  const kind = state.view;
  const site = kind === 'web';
  const source = kind === 'source';
  if (site && !$('authorized').checked) return toast('점검 권한이 있는 사이트인지 확인해 주세요.',true);
  if (site && !$('site-url').value.trim()) return toast('점검 대상 사이트 URL을 입력하세요.',true);
  if (source && !$('source-path').value.trim()) return toast('소스코드 폴더를 선택하거나 ZIP·HTML 파일을 업로드하세요.',true);
  const options = {kind,skills,target_name:state.settings.target_name || '내 프로젝트',
    source_path:$('source-path').value.trim(),site_url:$('site-url').value.trim(),authorized:$('authorized').checked,
    exclude:$('scan-exclude').value.split('\n').map((x) => x.trim()).filter(Boolean),
    git_history:$('git-history').checked,active_scan:kind==='web' && $('active-scan').checked,use_llm:$('use-llm').checked,
    auth_mode:$('auth-mode').value,token_a:$('token-a').value.trim(),token_b:$('token-b').value.trim(),
    username_a:$('username-a').value.trim(),password_a:$('password-a').value,
    username_b:$('username-b').value.trim(),password_b:$('password-b').value,
    login_path:$('login-path').value.trim(),verify_path:$('verify-path').value.trim(),
    username_field:$('username-field').value.trim(),password_field:$('password-field').value.trim(),
    csrf_field:$('csrf-field').value.trim(),token_field:$('token-field').value.trim(),success_text:$('success-text').value,
    endpoints:lines('api-endpoints'),object_paths:lines('object-paths'),admin_paths:lines('admin-paths'),page_paths:lines('page-paths'),
    expected_fields:$('expected-fields').value.split(/[,\r\n]+/).map((value) => value.trim()).filter(Boolean)};
  $('start-scan').disabled = true;
  try {
    const job = await api('/api/jobs',options);
    clearCredentials();
    state.resultView = 'execution';
    state.currentJobs[kind] = job;
    state.severity = 'all'; state.search = ''; state.policy = 0;
    if (state.view === kind) renderResults();
    await refreshHistory(); toast('점검을 시작했습니다.');
    $('result-content').scrollIntoView({behavior:'smooth',block:'nearest'});
  } catch (e) { toast(e.message,true); }
  finally { updateStartButton(); }
}

function updateStartButton() {
  const job = state.currentJobs[state.view];
  const active = job && ACTIVE.has(job.status);
  $('start-scan').disabled = !state.booted || state.uploading || Boolean(active);
  $('start-scan').innerHTML = `<span>${state.uploading?'업로드 중…':active?'점검 진행 중…':'점검 시작'}</span><span>${active?'◌':'↗'}</span>`;
}

function renderHistory() {
  $('history-list').innerHTML = state.jobs.length ? state.jobs.slice(0,7).map((j) => `<button class="history-item" data-job="${escapeHTML(j.id)}"><span class="history-indicator ${escapeHTML(j.status)}"></span><span><strong>${escapeHTML(j.target_name)} · ${escapeHTML(labels[j.kind])}</strong><small>${escapeHTML(formatTime(j.created_at))} · ${escapeHTML(statusLabels[j.status]||j.status)}${j.created_by ? ' · ' + escapeHTML(j.created_by) : ''}</small></span></button>`).join('') : '<p class="history-empty">첫 점검을 시작하면<br>이곳에 기록이 쌓입니다.</p>';
}

function formatTime(value) { return new Date(value).toLocaleString('ko-KR',{month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit'}); }
async function refreshHistory() { state.jobs = await api('/api/jobs'); renderHistory(); }

const reviewClasses = {confirmed:'review-confirmed', likely:'review-likely', needs_validation:'review-needs', rejected:'review-rejected', note:'review-note', error:'review-error'};
function reviewBadge(f) {
  if (!f.review) return '<span class="subtle-label" title="LLM 건별 판정을 받지 않은 검토 후보입니다.">판정 없음</span>';
  const r = f.review;
  const tip = [r.reason, r.missing_fact ? '확인할 사실: ' + r.missing_fact : ''].filter(Boolean).join(' / ');
  return `<span class="review-badge ${reviewClasses[r.verdict]||'review-error'}" title="${escapeHTML(tip)}">LLM ${escapeHTML(r.label)}${r.severity ? ' · ' + escapeHTML(severityLabels[r.severity]||r.severity) : ''}</span>`;
}
function reviewSummary(job) {
  const r = job.review;
  if (!r || r.status === 'running') return r ? '<span>LLM 판정 진행 중</span>' : '';
  if (r.status === 'failed' && r.error) return `<span>LLM 판정 실패: ${escapeHTML(r.error)}</span>`;
  const c = r.counts || {};
  const names = {confirmed:'확정', likely:'유력', needs_validation:'정보 부족', rejected:'취약점 아님', note:'참고'};
  const verdicts = Object.entries(names).filter(([k]) => k in c).map(([k,n]) => `${n} ${c[k]||0}`).join(' · ');
  const cov = r.coverage;
  let gap = '';
  if (cov && cov.unreviewed) {
    const why = cov.reasons || {};
    const parts = [...Object.entries(why.not_reviewable||{}).map(([n,v]) => `${n} ${v}`),
      why.no_line ? `행 번호 없음 ${why.no_line}` : '', why.info ? `정보 등급 ${why.info}` : '', why.over_limit ? `한도 초과 ${why.over_limit}` : '',
      why.no_context ? `코드 없음 ${why.no_context}` : '', why.failed ? `응답 오류 ${why.failed}` : ''].filter(Boolean).join(' · ');
    gap = `<span class="review-gap" title="${escapeHTML('판정하지 못한 사유: ' + parts)}">판정 없음 ${cov.unreviewed}건 (${escapeHTML(parts)})</span>`;
  }
  const head = cov ? `LLM 판정 ${cov.reviewed}/${cov.total}건` : `LLM 판정 ${r.reviewed||0}/${r.eligible||0}건`;
  return `<span title="LLM 판정은 참고 의견이며 스캐너 심각도를 바꾸지 않습니다.">${head}${verdicts ? ': ' + escapeHTML(verdicts) : ''}</span>${gap}`;
}
function standardsLine(f) {
  const tags = [...(f.cwe||[]), ...(f.owasp||[]).map((o) => o.split(' ')[0])];
  return tags.length ? tags.join(' · ') : '매핑 불확실';
}

// 개발 보안수칙 6개 항목. 항목을 누르면 해당 발견만 보인다
function policySummary(job) {
  if (!job.policy) return '';
  return `<section class="policy" aria-label="개발 보안수칙 결과"><h3>개발 보안수칙</h3><div class="policy-items">${job.policy.map((p) =>
    `<button data-policy="${p.item}" aria-pressed="${state.policy === p.item}"><span>${p.item}. ${escapeHTML(p.name)}</span>${p.count ? `<span class="badge medium">확인 필요 ${p.count}건</span>` : ''}${p.incomplete ? '<span class="badge missing">일부 미검사</span>' : p.count ? '' : '<span class="badge ready">발견 없음</span>'}</button>`).join('')}</div></section>`;
}

function renderResults() {
  if (state.view === 'settings') return;
  const job = state.currentJobs[state.view];
  document.querySelectorAll('[data-result-view]').forEach((button) => {
    const selected = button.dataset.resultView === state.resultView;
    button.classList.toggle('selected', selected);
    button.setAttribute('aria-selected', String(selected));
  });
  window.chatSync?.(job);  // results still render if chat.js is unavailable
  $('cancel-scan').classList.toggle('hidden', !job || !ACTIVE.has(job.status));
  $('download-report').classList.toggle('hidden', !job);
  $('download-llm-log').classList.toggle('hidden', !job || !job.llm || ['disabled','pending'].includes(job.llm.status));
  $('result-count').classList.toggle('hidden', !job);
  $('summary-findings').textContent = job ? String(job.findings.length) : '—';
  updateStartButton();
  if (!job) {
    $('result-content').innerHTML = '<div class="empty-results"><span class="empty-icon">⌕</span><h3>아직 점검 결과가 없습니다</h3><p>대상을 선택하고 첫 점검을 시작하세요.<br>발견 항목과 미검사 범위를 함께 확인할 수 있습니다.</p><span class="empty-tag">EVIDENCE OVER ASSUMPTIONS</span></div>';
    return;
  }
  const searchFocused = document.activeElement?.id === 'result-search';
  const searchSelection = searchFocused ? document.activeElement.selectionStart : null;
  $('download-report').href = `/api/jobs/${encodeURIComponent(job.id)}/report`;
  $('download-llm-log').href = `/api/jobs/${encodeURIComponent(job.id)}/llm-log`;
  $('result-count').textContent = String(job.findings.length);
  const counts = {all:job.findings.length};
  Object.keys(severityLabels).forEach((s) => counts[s] = job.findings.filter((f) => f.severity === s).length);
  const findings = job.findings.filter((f) => (!state.policy || f.policy?.includes(state.policy)) && (state.severity==='all' || f.severity===state.severity) && (!state.search || [f.title,f.location,f.rule].join(' ').toLowerCase().includes(state.search.toLowerCase())));
  const symbols = {completed:'✓',skipped:'—',not_applicable:'—',failed:'!',partial:'!',running:'◌',cancelled:'×'};
  const chips = job.checks.map((c) => `<span class="check-chip ${escapeHTML(c.status)}" tabindex="0" title="${escapeHTML(c.message || '실행 중')}"><span class="check-symbol">${symbols[c.status]||'·'}</span>${escapeHTML(c.name)} · ${escapeHTML(statusLabels[c.status]||c.status)}</span>`).join('');
  const incomplete = job.checks.filter((c) => ['skipped','failed','partial','cancelled'].includes(c.status));
  const rows = findings.slice(0,200).map((f) => `<tr><td><span class="badge ${escapeHTML(f.severity)}">${escapeHTML(severityLabels[f.severity]||f.severity)}</span></td><td><button class="finding-link" data-finding="${escapeHTML(f.id)}">${escapeHTML(f.title)}</button><small>${escapeHTML(state.skills.find((s)=>s.id===f.skill)?.name||f.skill)} · ${escapeHTML(standardsLine(f))}</small></td><td class="result-location" title="${escapeHTML(f.location)}">${escapeHTML(f.location)}${f.line?':'+f.line:''}</td><td>${reviewBadge(f)} <button class="text-button" data-finding="${escapeHTML(f.id)}" aria-label="${escapeHTML(f.title)} 상세 보기">↗</button></td></tr>`).join('');
  let llmBlock = '';
  if (job.llm.status === 'completed') llmBlock = `<div class="llm-report"><div class="llm-report-header">✧ LLM 검토 의견 <span class="badge builtin">${escapeHTML(job.llm.profile_name||'안내서 점검')}</span><span class="badge builtin">${escapeHTML(job.llm.model)}</span></div><div class="llm-report-text">${markdownToHTML(job.llm.text)}</div><p class="llm-report-note">보안점검 안내서 프로필로 마스킹한 발견 ${job.llm.findings_sent}건을 검토했습니다. 실제 검증 결과와 함께 확인하세요.</p></div>`;
  else if (job.llm.status==='failed') llmBlock = `<div class="llm-report"><div class="llm-report-header">LLM 분석 실패</div><p class="llm-report-text">${markdownToHTML(job.llm.text)}</p><p class="llm-report-note">스캐너 결과는 보존되었습니다. Open WebUI 설정을 확인하세요.</p></div>`;
  if (state.resultView === 'all') {
    const logRows = job.checks.map((check,index) => {
      const checkFindings = job.findings.filter((finding) => finding.skill === check.skill);
      const outcome = check.status === 'completed' && checkFindings.length === 0 ? '문제 없음' :
        check.status === 'completed' ? '발견 ' + checkFindings.length + '건' : (statusLabels[check.status] || check.status);
      const detail = checkFindings.length ? checkFindings.map((finding) =>
        '<article class="log-finding"><div><span class="badge ' + escapeHTML(finding.severity) + '">' +
        escapeHTML(severityLabels[finding.severity] || finding.severity) + '</span><button class="finding-link" data-finding="' +
        escapeHTML(finding.id) + '">' + escapeHTML(finding.title) + '</button></div><dl><dt>위치</dt><dd>' +
        escapeHTML(finding.location) + (finding.line ? ':' + finding.line : '') + '</dd><dt>근거</dt><dd>' +
        escapeHTML(finding.evidence || '추가 근거 확인 필요') + '</dd><dt>필요 조치</dt><dd>' +
        escapeHTML(finding.recommendation || '수정 및 재검증이 필요합니다.') + '</dd>' +
        (finding.review ? '<dt>LLM 판정</dt><dd>' + escapeHTML(finding.review.label + (finding.review.reason ? ' — ' + finding.review.reason : '')) + '</dd>' : '') +
        '</dl></article>'
      ).join('') : check.status === 'completed' ?
        '<div class="log-clean-detail"><span>✓</span><div><strong>탐지된 문제 후보 없음</strong><p>' +
        escapeHTML(check.message || '설정된 범위의 점검을 완료했습니다.') +
        '</p><div class="coverage-heading">확인한 세부 항목</div><ul class="coverage-list">' +
        (checkCoverage[check.skill] || [state.skills.find((skill) => skill.id === check.skill)?.description || '선택한 점검 범위'])
          .map((item) => '<li><span>✓</span>' + escapeHTML(item) + '</li>').join('') +
        '</ul><small>이 결과는 위 항목과 실행된 입력 범위에 한정됩니다.</small></div></div>' :
        '<div class="log-incomplete-detail"><span>!</span><div><strong>' +
        escapeHTML(statusLabels[check.status] || check.status) + '</strong><p>' +
        escapeHTML(check.message || '점검이 완료되지 않았습니다.') +
        '</p>' + (check.status === 'not_applicable' ? '' : '<small>설정과 실행 환경을 보완한 뒤 다시 점검하세요.</small>') + '</div></div>';
      return '<tr class="log-main-row"><td>' + (index + 1) + '</td><td><strong>' + escapeHTML(check.name) +
        '</strong><small>' + escapeHTML(check.skill) + '</small></td><td><span class="check-chip ' +
        escapeHTML(check.status) + '"><span class="check-symbol">' + (symbols[check.status] || '·') +
        '</span>' + escapeHTML(outcome) + '</span></td><td class="log-message">' +
        escapeHTML(check.message || '실행 중') + '</td></tr><tr class="log-detail-row"><td></td><td colspan="3"><details' +
        (checkFindings.length ? '' : ' open') + '><summary>' +
        (checkFindings.length ? '발견 세부내용 ' + checkFindings.length + '건' : check.status === 'completed' ? '문제없음 세부내용' : check.status === 'not_applicable' ? '해당 없음 세부내용' : '미완료 세부내용') +
        '</summary><div class="log-detail-content">' + detail + '</div></details></td></tr>';
    }).join('');
    const warnings = job.warnings.length ? '<div class="result-warning">' + job.warnings.map(escapeHTML).join('<br>') + '</div>' : '';
    $('result-content').innerHTML = '<div class="log-summary"><div><small>전체 점검 항목</small><strong>' +
      job.checks.length + '</strong></div><div><small>문제 없음</small><strong>' +
      job.checks.filter((check) => check.status === 'completed' && check.count === 0).length +
      '</strong></div><div><small>발견 있음</small><strong>' +
      job.checks.filter((check) => check.count > 0).length + '</strong></div><div><small>미완료</small><strong>' +
      incomplete.length + '</strong></div></div>' + warnings +
      '<div class="result-table-wrap"><table class="result-table log-table"><thead><tr><th>#</th><th>점검 항목</th><th>결과</th><th>전체 실행 로그</th></tr></thead><tbody>' +
      (logRows || '<tr><td colspan="4">점검을 준비하고 있습니다.</td></tr>') +
      '</tbody></table></div><div class="log-footnote">발견 0건은 설정된 범위에서 탐지 후보가 없었다는 의미이며, 안전을 보증하지 않습니다.</div>';
    return;
  }
  if (state.resultView === 'llm') {
    if (job.llm.status === 'completed') {
      $('result-content').innerHTML = '<div class="llm-action-heading"><span>✧</span><div><h3>필요조치사항</h3><p>스캐너 근거와 미검사 범위를 바탕으로 생성한 검토 의견입니다.</p></div><span class="badge builtin">' +
        escapeHTML(job.llm.model) + '</span></div>' + llmBlock;
    } else if (job.llm.status === 'failed') {
      $('result-content').innerHTML = llmBlock;
    } else {
      const message = job.llm.status === 'disabled' ? '이 점검에서는 LLM 분석을 사용하지 않았습니다. 점검 시작 전에 로컬 LLM 분석 추가를 선택하세요.' :
        job.llm.status === 'cancelled' ? 'LLM 분석이 중지되었습니다.' : '점검 결과 수집 후 LLM이 필요조치사항을 분석합니다.';
      $('result-content').innerHTML = '<div class="empty-results"><span class="empty-icon">✧</span><h3>필요조치사항</h3><p>' +
        escapeHTML(message) + '</p></div>';
    }
    return;
  }
  $('result-content').innerHTML = `<div class="job-banner"><span class="job-status-icon ${escapeHTML(job.status)}">${ACTIVE.has(job.status)?'<span class="spinner"></span>':['partial','failed'].includes(job.status)?'!':'✓'}</span><div><h3>${escapeHTML(job.message)}</h3><p>${escapeHTML(job.target)} · ${escapeHTML(formatTime(job.created_at))}</p></div><span class="badge ${ACTIVE.has(job.status)?'low':job.status==='completed'?'ready':'missing'}">${escapeHTML(statusLabels[job.status]||job.status)}</span></div><div class="check-grid">${chips||'<span class="check-chip">점검을 준비하고 있습니다.</span>'}</div><div class="result-stats"><span>검사 파일 ${job.stats.files_scanned||0}개</span><span>내장 HTTP 요청 ${job.stats.requests||0}회</span><span>발견 ${job.findings.length}건</span><span>미완료 항목 ${incomplete.length}개</span>${reviewSummary(job)}${job.source_deleted_at?'<span title="업로드 소스 보관 설정에 따라 점검 후 삭제했습니다.">업로드 소스 삭제됨</span>':''}</div>${incomplete.length?`<div class="result-warning">${incomplete.map((c)=>`${escapeHTML(c.name)}: ${escapeHTML(c.message)}`).join('<br>')}</div>`:''}${job.warnings.length?`<div class="result-warning">${job.warnings.map(escapeHTML).join('<br>')}</div>`:''}${policySummary(job)}<div class="result-toolbar"><div class="severity-filters">${Object.entries({all:'전체',...severityLabels}).map(([s,name])=>`<button class="severity-filter ${state.severity===s?'selected':''}" data-severity="${s}">${name} ${counts[s]||0}</button>`).join('')}</div><input id="result-search" aria-label="발견 항목 검색" placeholder="발견 항목 또는 경로 검색" value="${escapeHTML(state.search)}"></div><div class="result-table-wrap">${rows?`<table class="result-table"><thead><tr><th>심각도</th><th>발견 항목</th><th>위치</th><th>검증 상태</th></tr></thead><tbody>${rows}</tbody></table>`:`<div class="table-empty">${ACTIVE.has(job.status)?'점검 결과를 수집하고 있습니다.':state.search||state.policy||state.severity!=='all'?'검색 조건에 맞는 발견 항목이 없습니다.':'설정된 검사에서 발견 항목이 없습니다. 검사 범위와 미검사 항목을 확인하세요.'}</div>`}</div>${findings.length>200?'<div class="table-empty">화면에는 200건만 표시합니다. 전체 결과는 JSON으로 내보내세요.</div>':''}`;
  if (searchFocused) { $('result-search').focus(); if (searchSelection!==null) $('result-search').setSelectionRange(searchSelection,searchSelection); }
}

function showFinding(id) {
  const finding = state.currentJobs[state.view]?.findings.find((f)=>f.id===id);
  if (!finding) return;
  $('finding-title').textContent = finding.title;
  $('ask-finding').dataset.ask = finding.id;
  const skill = state.skills.find((s)=>s.id===finding.skill);
  $('finding-body').innerHTML = `<div class="finding-meta"><span class="badge ${escapeHTML(finding.severity)}">${escapeHTML(severityLabels[finding.severity])}</span><span class="subtle-label">검토 후보 · 실제 영향 확인 필요</span>${finding.review ? reviewBadge(finding) : ''}</div><div class="finding-section"><h3>발견 위치</h3><pre>${escapeHTML(finding.location)}${finding.line?':'+finding.line:''}</pre></div><div class="finding-section"><h3>근거 · 민감정보 마스킹</h3><pre>${escapeHTML(finding.evidence||'추가 근거를 확인하세요.')}</pre></div><div class="finding-section"><h3>수정·검증 방향</h3><p>${escapeHTML(finding.recommendation)}</p></div><div class="finding-section"><h3>표준 매핑 · 심각도 근거</h3><p>${escapeHTML([...(finding.cwe||[]), ...(finding.owasp||[])].join(' · ') || '매핑 불확실 (근거가 있는 CWE·OWASP 분류가 없습니다)')}</p><p class="subtle-label">${escapeHTML(finding.severity_basis||'심각도 근거 미기록')}</p></div>${finding.review ? `<div class="finding-section review-section"><h3>LLM 판정 (참고 의견 · ${escapeHTML(finding.review.model||'')})</h3><p><strong>${escapeHTML(finding.review.label)}</strong>${finding.review.severity ? ' · 모델 판단 심각도 ' + escapeHTML(severityLabels[finding.review.severity]||finding.review.severity) : ''}</p>${finding.review.reason ? `<p>${escapeHTML(finding.review.reason)}</p>` : ''}${finding.review.missing_fact ? `<p><strong>확인할 사실:</strong> ${escapeHTML(finding.review.missing_fact)}</p>` : ''}${finding.review.severity_basis ? `<p><strong>심각도 근거:</strong> ${escapeHTML(finding.review.severity_basis)}</p>` : ''}${finding.review.cwe?.length ? `<p><strong>모델 CWE:</strong> ${escapeHTML(finding.review.cwe.join(', '))}</p>` : ''}${finding.review.fix ? `<p><strong>최소 수정 방향:</strong> ${escapeHTML(finding.review.fix)}</p>` : ''}<p class="subtle-label">주변 코드 ±25줄(마스킹)만 보고 낸 판정입니다. 스캐너 심각도는 바꾸지 않으며, '취약점 아님'도 사람이 확인한 뒤 제외하세요.</p></div>` : ''}<div class="finding-section"><h3>적용 스킬</h3><a href="${escapeHTML(skill?.url||'#')}" target="_blank" rel="noopener noreferrer">${escapeHTML(finding.skill)} ↗</a></div>`;
  $('finding-dialog').showModal();
}

async function poll() {
  if (!state.booted || state.fetching) return;
  state.fetching = true;
  try {
    for (const [kind,job] of Object.entries(state.currentJobs)) {
      if (!ACTIVE.has(job.status)) continue;
      const latest = await api(`/api/jobs/${encodeURIComponent(job.id)}`);
      state.currentJobs[kind] = latest;
      if (state.view === kind) renderResults();
    }
    if (state.jobs.some((j)=>ACTIVE.has(j.status)) || Object.values(state.currentJobs).some((j)=>ACTIVE.has(j.status))) await refreshHistory();
  } catch (e) { /* Retain the report and retry after a transient network failure. */ }
  finally { state.fetching = false; }
}

function applyUser() {
  const u = state.user;
  document.body.classList.remove('role-viewer','role-operator','role-admin');
  document.body.classList.add('role-' + u.role);
  $('user-name').textContent = u.display_name || u.username;
  $('user-role').textContent = u.role_label;
  $('user-avatar').textContent = (u.display_name || u.username).slice(0,1).toUpperCase();
  $('pw-username').value = u.username;
}

async function boot() {
  $('start-scan').disabled = true;
  try {
    const data = await api('/api/bootstrap');
    Object.assign(state,{settings:data.settings,skills:data.skills,tools:data.tools,jobs:data.jobs,csrf:data.csrf,user:data.user,roles:data.roles,booted:true});
    applyUser();
    $('source-path').value = '';
    $('site-url').value = state.settings.site_url;
    $('use-llm').checked = Boolean(state.settings.llm_enabled);
    for (const kind of ['source','web']) {
      const recent = data.jobs.find((j)=>j.kind===kind);
      if (recent) state.currentJobs[kind] = await api(`/api/jobs/${encodeURIComponent(recent.id)}`);
    }
    updateConnection(); updateAuthMode(); renderHistory(); setView('source');
    state.pollTimer = setInterval(poll,1500);
  } catch (e) { $('boot-error').textContent = `${e.message} 화면을 새로고침해 다시 연결하세요.`; $('boot-error').classList.remove('hidden'); }
}

document.addEventListener('click', async (event) => {
  const view = event.target.closest('[data-view]');
  if (view) setView(view.dataset.view);
  if (event.target.closest('.dialog-close')) event.target.closest('dialog').close();
  const folder = event.target.closest('[data-folder]');
  if (folder) { try { await loadFolder(folder.dataset.folder); } catch (e) { toast(e.message,true); } }
  const history = event.target.closest('[data-job]');
  if (history) { try { const job = await api(`/api/jobs/${encodeURIComponent(history.dataset.job)}`); state.currentJobs[viewOf(job)] = job; setView(viewOf(job)); } catch (e) { toast(e.message,true); } }
  const resultView = event.target.closest('[data-result-view]');
  if (resultView) { state.resultView = resultView.dataset.resultView; renderResults(); }
  const policy = event.target.closest('[data-policy]');
  if (policy) { const item = Number(policy.dataset.policy); state.policy = state.policy === item ? 0 : item; renderResults(); document.querySelector(`[data-policy="${item}"]`)?.focus(); }
  const severity = event.target.closest('[data-severity]');
  if (severity) { state.severity=severity.dataset.severity; renderResults(); }
  const finding = event.target.closest('[data-finding]');
  if (finding) showFinding(finding.dataset.finding);
});
document.addEventListener('change',(event)=>{ if(event.target.id==='auth-mode') updateAuthMode(); const group = event.target.dataset.skillGroup; const boxes = group ? [...event.target.closest('.skill-group').querySelectorAll('[data-skill]')] : event.target.dataset.skill ? [event.target] : []; for (const box of boxes) { box.checked = event.target.checked; state.selected[state.view][box.checked ? 'add' : 'delete'](box.dataset.skill); } if (boxes.length) updateSkillGroups(); });
document.addEventListener('input',(event)=>{ if(event.target.id==='result-search'){ state.search=event.target.value; renderResults(); } });
$('start-scan').addEventListener('click',startScan);
$('save-settings').addEventListener('click',saveSettings);
$('fetch-models').addEventListener('click',fetchModels);
$('setting-api-format').addEventListener('change',updateApiFormat);
// Exclusions are the operator's choice for their project, kept in this browser (never read from the uploaded source).
function updateExcludeSummary() {
  const n = $('scan-exclude').value.split('\n').map((x) => x.trim()).filter((x) => x && !x.startsWith('#')).length;
  $('exclude-summary').textContent = n ? `${n}개` : '없음';
}
try { $('scan-exclude').value = localStorage.getItem('sentinel-scan-exclude') || ''; } catch { /* storage blocked */ }
updateExcludeSummary();
$('scan-exclude').addEventListener('input', () => {
  updateExcludeSummary();
  try { localStorage.setItem('sentinel-scan-exclude', $('scan-exclude').value); } catch { /* storage blocked */ }
});
$('workspace-button').addEventListener('click',()=>setView('settings'));
$('zip-upload').addEventListener('change',(e)=>upload(e.target.files[0]));
$('folder-upload').addEventListener('change',(e)=>uploadFolder(e.target.files));
for(const name of ['dragenter','dragover']) $('upload-zone').addEventListener(name,(e)=>{e.preventDefault();$('upload-zone').classList.add('dragover');});
for(const name of ['dragleave','drop']) $('upload-zone').addEventListener(name,(e)=>{e.preventDefault();$('upload-zone').classList.remove('dragover');if(name==='drop')upload(e.dataTransfer.files[0]);});
$('refresh-history').addEventListener('click',()=>refreshHistory().catch((e)=>toast(e.message,true)));
$('cancel-scan').addEventListener('click',async()=>{ const job=state.currentJobs[state.view]; if(!job)return;try{const data=await api(`/api/jobs/${encodeURIComponent(job.id)}/cancel`,{});toast(data.message);}catch(e){toast(e.message,true);} });
$('show-playbooks').addEventListener('click',()=>{ $('playbooks-list').innerHTML=state.skills.map((s)=>`<a class="playbook-item" href="${escapeHTML(s.url)}" target="_blank" rel="noopener noreferrer"><div>${escapeHTML(s.name)}<small>${escapeHTML(s.id)}</small></div><span>↗</span></a>`).join('');$('playbooks-dialog').showModal(); });
$('user-chip').addEventListener('click',(event)=>{ event.stopPropagation(); const open=$('user-dropdown').classList.toggle('hidden'); $('user-chip').setAttribute('aria-expanded',String(!open)); });
document.addEventListener('click',(event)=>{ if(!event.target.closest('.user-menu')) $('user-dropdown').classList.add('hidden'); });
$('logout').addEventListener('click',async()=>{ try{ await api('/api/logout',{}); }catch(e){ /* session may already be gone */ } location.replace('/login'); });
$('open-password').addEventListener('click',()=>{ $('user-dropdown').classList.add('hidden'); $('password-form').reset(); $('pw-username').value=state.user?.username||''; $('pw-error').textContent=''; $('password-dialog').showModal(); });
$('password-form').addEventListener('submit',async(event)=>{
  event.preventDefault();
  if($('pw-new').value!==$('pw-confirm').value){ $('pw-error').textContent='새 비밀번호 확인이 일치하지 않습니다.'; return; }
  try{ await api('/api/me/password',{current:$('pw-current').value,new:$('pw-new').value}); $('password-dialog').close(); toast('비밀번호를 변경했습니다. 다른 기기의 로그인은 종료됩니다.'); }
  catch(e){ $('pw-error').textContent=e.message; }
});
// Report, LLM log and CSV links fetch the file here instead of letting the browser follow the link.
// A plain link sent with an expired session (60 minutes idle) saved a broken "report.json"; this way the
// user sees why and is sent to the login page.
async function downloadFile(link) {
  if (link.dataset.busy) return;
  link.dataset.busy = '1';
  try {
    const response = await fetch(link.href, {credentials:'same-origin'});
    if (response.status === 401) {
      toast('로그인이 만료되었습니다(60분 동안 사용하지 않음). 다시 로그인한 뒤 내려받으세요.', true);
      setTimeout(() => location.replace('/login'), 1800);
      return;
    }
    if (!response.ok) {
      let message = `HTTP ${response.status}`;
      try { message = (await response.json()).error || message; } catch { /* not JSON */ }
      throw new Error(message);
    }
    const disposition = response.headers.get('Content-Disposition') || '';
    const name = (/filename="([^"]+)"/.exec(disposition) || [])[1] || link.href.split('/').pop();
    const url = URL.createObjectURL(await response.blob());
    const a = Object.assign(document.createElement('a'), {href:url, download:name});
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) { toast('내려받지 못했습니다: ' + e.message, true); }
  finally { delete link.dataset.busy; }
}

document.addEventListener('click', (event) => {
  const link = event.target.closest('a[download][href^="/api/"]');
  if (!link || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey) return;
  event.preventDefault();
  downloadFile(link);
});

document.addEventListener('DOMContentLoaded', boot);  // after chat.js, advisory.js and users.js have loaded

$('discover-api').addEventListener('click', async () => {
  if (!$('authorized').checked) return toast('점검 권한이 있는 사이트인지 확인해 주세요.', true);
  const button = $('discover-api'); button.disabled = true;
  $('discovery-results').textContent = '페이지와 JavaScript에서 API 경로를 찾는 중입니다…';
  const target = $('site-url').value.trim();
  try {
    const body = {site_url:target, authorized:true, page_paths:lines('page-paths'), auth_mode:$('auth-mode').value};
    for (const [key,id] of Object.entries({token_a:'token-a',username_a:'username-a',password_a:'password-a',login_path:'login-path',verify_path:'verify-path',username_field:'username-field',password_field:'password-field',csrf_field:'csrf-field',token_field:'token-field',success_text:'success-text'})) body[key] = $(id).value;
    const data = await api('/api/discovery',body);
    if ($('site-url').value.trim() !== target) { $('discovery-results').textContent = '대상 URL이 변경되었습니다. 다시 탐색하세요.'; return; }
    $('discovery-results').innerHTML = `<p>${data.candidates.length}개 후보 · ${data.resources_scanned}개 리소스 분석</p><p class="field-hint">${escapeHTML(data.message)}</p>` + data.warnings.map(x=>`<p>${escapeHTML(x)}</p>`).join('') + data.candidates.map(x=>`<label class="checkbox-line"><input type="checkbox" data-discovered-path="${escapeHTML(x.path)}"><span>${escapeHTML(x.path)}<small>출처: ${escapeHTML(x.sources.join(', '))}</small></span></label>`).join('') + (data.candidates.length ? '<button type="button" class="button secondary" id="apply-discovered">선택 경로를 인증 검사 목록에 추가</button>' : '정적 경로 후보를 발견하지 못했습니다.');
    if ($('apply-discovered')) $('apply-discovered').addEventListener('click',()=>{
      if ($('site-url').value.trim() !== target) return toast('대상 URL이 변경되었습니다. 다시 탐색하세요.',true);
      const paths = [...new Set([...lines('api-endpoints'), ...[...document.querySelectorAll('[data-discovered-path]:checked')].map(x=>x.dataset.discoveredPath)])];
      if (paths.length > 30) return toast('인증 검사 경로는 최대 30개입니다.',true);
      $('api-endpoints').value = paths.join('\n'); toast('선택 경로를 추가했습니다. 인증 필수 API인지 확인한 뒤 점검하세요.');
    });
  } catch(e) { $('discovery-results').textContent = e.message; }
  finally { button.disabled = false; }
});
