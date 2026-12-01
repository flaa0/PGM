// ===== 1. 새 Apps Script(Gmail 인증 버전) 웹 앱 배포 URL을 여기에 붙여넣으세요 =====
const API_URL = 'https://script.google.com/macros/s/AKfycbzFSaRfJqydwQOWppwXpKiONEWlYK8A7zr3J26g3hIn3u75cfmU3y7GNAtnkjwAOzlJ1g/exec';

// 비회원 일일 체험 횟수 정책: 간결 5회 + 표준 1회 / 전문가 잠금
const GUEST_LIMITS = { '간결': 5, '표준': 1, '전문가': 0 };

// ===== 2. 다크/라이트 테마 =====
function initTheme() {
  const saved = localStorage.getItem('pgm_theme') ||
    (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  applyTheme(saved);
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('pgm_theme', theme);
  const btn = document.getElementById('themeToggleBtn');
  if (btn) btn.textContent = theme === 'dark' ? '☀️' : '🌙';
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme') || 'light';
  applyTheme(cur === 'dark' ? 'light' : 'dark');
}

// ===== 3. 로그인 세션 & 비회원 일일 횟수 관리 (간결 5회 · 표준 1회) =====
const Session = {
  get() {
    try {
      const raw = sessionStorage.getItem('pgm_session');
      return raw ? JSON.parse(raw) : null;
    } catch (e) {
      return null;
    }
  },
  save(user, token) {
    sessionStorage.setItem('pgm_session', JSON.stringify({ user: user, token: token }));
  },
  clear() {
    sessionStorage.removeItem('pgm_session');
  }
};

function getTodayKey() {
  const d = new Date();
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}

const GuestQuota = {
  _load() {
    const today = getTodayKey();
    try {
      const raw = localStorage.getItem('pgm_guest_quota_v3');
      if (!raw) return { date: today, '간결': 0, '표준': 0 };
      const obj = JSON.parse(raw);
      if (obj.date !== today) return { date: today, '간결': 0, '표준': 0 };
      return { date: today, '간결': Number(obj['간결'] || 0), '표준': Number(obj['표준'] || 0) };
    } catch (e) {
      return { date: today, '간결': 0, '표준': 0 };
    }
  },
  getRemaining(mode) {
    const limit = GUEST_LIMITS[mode] || 0;
    if (limit <= 0) return 0;
    const data = this._load();
    return Math.max(0, limit - (data[mode] || 0));
  },
  increment(mode) {
    if (!GUEST_LIMITS[mode]) return;
    const data = this._load();
    data[mode] = (data[mode] || 0) + 1;
    localStorage.setItem('pgm_guest_quota_v3', JSON.stringify(data));
  }
};

// ===== 4. 내장 SHA-256 =====
async function sha256(str) {
  if (window.crypto && window.crypto.subtle) {
    try {
      const buf = new TextEncoder().encode(str);
      const hashBuf = await crypto.subtle.digest('SHA-256', buf);
      return Array.from(new Uint8Array(hashBuf))
        .map(function (b) { return b.toString(16).padStart(2, '0'); })
        .join('');
    } catch (e) {}
  }
  return sha256Sync(str);
}

function sha256Sync(str) {
  const bytes = new TextEncoder().encode(str);
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  const H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ];
  const bitLen = bytes.length * 8;
  const padLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(padLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  const W = new Uint32Array(64);
  function rotr(n, x) { return (x >>> n) | (x << (32 - n)); }

  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(7, W[i - 15]) ^ rotr(18, W[i - 15]) ^ (W[i - 15] >>> 3);
      const s1 = rotr(17, W[i - 2]) ^ rotr(19, W[i - 2]) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ ((~e) & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  return H.map(function (x) { return x.toString(16).padStart(8, '0'); }).join('');
}

// ===== 5. API 통신 =====
async function apiCall(action, payload, requireAuth) {
  if (!API_URL || API_URL.indexOf('여기에_') !== -1) {
    throw new Error('app.js 2번째 줄의 API_URL에 새 Gmail 인증 Apps Script 배포 URL을 입력해 주세요.');
  }
  const body = Object.assign({ action: action }, payload || {});
  if (requireAuth) {
    const sess = Session.get();
    if (!sess) throw new Error('로그인이 필요합니다.');
    body.user_id = sess.user.user_id;
    body.token = sess.token;
  }

  const res = await fetch(API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain;charset=utf-8' },
    body: JSON.stringify(body),
    redirect: 'follow'
  });

  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error('구글 서버 연결 오류: Apps Script 배포 설정이 "모든 사용자"인지 확인해 주세요.');
  }

  if (data.status === 'unauthorized') {
    Session.clear();
    showToast('세션이 만료되어 로그아웃되었습니다.');
    setTimeout(function () { location.reload(); }, 900);
  }
  return data;
}

// ===== 6. 삼성 스타일 PGM 공통 상단바 (admin 전용 메뉴 포함) + Gmail 6자리 인증 모달 =====
function initLayout(activePage) {
  initTheme();
  const sess = Session.get();
  const isAdmin = !!(sess && sess.user.role === 'admin');

  const menus = [
    { id: 'home', label: '홈', icon: '🏠', href: './', isAdmin: false },
    { id: 'generator', label: '프롬프트 생성', icon: '✨', href: 'generator.html', isAdmin: false },
    { id: 'history', label: '보관함', icon: '📂', href: 'history.html', isAdmin: false },
    { id: 'guide', label: '6대 규칙', icon: '📘', href: 'guide.html', isAdmin: false }
  ];

  // 관리자(admin)로 로그인했을 때만 상단바·모바일 하단바에 [관리자] 메뉴 자동 생성
  if (isAdmin) {
    menus.push({ id: 'admin', label: '관리자', icon: '🛡️', href: 'history.html?tab=admin', isAdmin: true });
  }

  const topNavLinks = menus.map(function (m) {
    let cls = 'nav-link';
    if (m.isAdmin) cls += ' nav-link-admin';
    if (activePage === m.id) cls += ' active';
    const prefix = m.isAdmin ? '🛡️ ' : '';
    return '<a href="' + m.href + '" data-nav-id="' + m.id + '" class="' + cls + '">' + prefix + m.label + '</a>';
  }).join('');

  const mobileNavLinks = menus.map(function (m) {
    let cls = '';
    if (m.isAdmin) cls += 'm-admin ';
    if (activePage === m.id) cls += 'active';
    return '<a href="' + m.href + '" data-nav-id="' + m.id + '" class="' + cls.trim() + '"><span class="m-icon">' + m.icon + '</span><span>' + m.label + '</span></a>';
  }).join('');

  let authBtnHtml = '<button class="btn btn-primary btn-sm" onclick="openAuthModal(\'login\')">로그인</button>';
  if (sess) {
    const adminTag = isAdmin ? ' (관리자)' : '';
    authBtnHtml =
      '<button class="btn btn-secondary btn-sm" onclick="openAccountModal()" title="로그인 상태 · 클릭하여 계정 관리">' +
      '<span class="online-dot"></span><span class="user-btn-label">' + escapeHtml(sess.user.nickname) + adminTag + '</span>' +
      '</button>';
  }

  const layoutHtml =
    '<header class="topbar">' +
      '<div class="topbar-inner">' +
        '<a href="./" class="brand" title="메인 페이지로 이동"><span class="brand-dot"></span>PGM</a>' +
        '<nav class="nav-links">' + topNavLinks + '</nav>' +
        '<div class="topbar-actions">' +
          '<button id="themeToggleBtn" class="btn btn-secondary btn-sm" onclick="toggleTheme()" title="다크/라이트 모드 전환"></button>' +
          authBtnHtml +
        '</div>' +
      '</div>' +
    '</header>' +
    '<nav class="mobile-nav">' + mobileNavLinks + '</nav>' +
    '<div id="toast" class="toast"></div>' +

    '<div id="globalAuthModal" class="modal-backdrop">' +
      '<div class="modal">' +
        '<div class="modal-header">' +
          '<h3>PGM 계정</h3>' +
          '<button class="btn btn-secondary btn-sm" onclick="closeGlobalModal(\'globalAuthModal\')">✕</button>' +
        '</div>' +
        '<div class="tabs">' +
          '<button class="tab-btn active" id="gTabLogin" onclick="switchGlobalAuthTab(\'login\')">로그인</button>' +
          '<button class="tab-btn" id="gTabSignup" onclick="switchGlobalAuthTab(\'signup\')">이메일 회원가입</button>' +
          '<button class="tab-btn" id="gTabRecover" onclick="switchGlobalAuthTab(\'recover\')">아이디·비번 찾기</button>' +
        '</div>' +
        '<div id="authStatusMsg" class="status-msg"></div>' +

        '<form id="gLoginForm">' +
          '<div class="form-group"><label for="gLoginId">아이디</label><input type="text" id="gLoginId" required placeholder="아이디 입력"></div>' +
          '<div class="form-group"><label for="gLoginPw">비밀번호</label><input type="password" id="gLoginPw" required placeholder="비밀번호 입력"></div>' +
          '<button type="submit" class="btn btn-primary btn-block" id="gLoginBtn">로그인</button>' +
          '<p class="subtitle" style="text-align:center; margin-top:12px; font-size:0.82rem;">' +
            '계정을 잊으셨나요? <a href="#" onclick="switchGlobalAuthTab(\'recover\'); return false;" style="color:var(--accent); text-decoration:underline; font-weight:700;">이메일로 아이디·비번 찾기</a>' +
          '</p>' +
        '</form>' +

        '<form id="gSignupForm" style="display:none;">' +
          '<div class="form-group">' +
            '<label for="gSignEmail">이메일 인증 (1이메일 1계정 · Gmail 권장) *</label>' +
            '<div class="input-inline">' +
              '<input type="text" id="gSignEmail" required placeholder="example@gmail.com">' +
              '<button type="button" class="btn btn-secondary btn-sm" id="btnSendSignupCode" onclick="sendSignupEmailCode()">인증번호 받기</button>' +
            '</div>' +
          '</div>' +
          '<div class="form-group">' +
            '<label for="gSignCode">이메일 6자리 인증번호 *</label>' +
            '<input type="text" id="gSignCode" required maxlength="6" placeholder="메일로 받은 숫자 6자리 입력">' +
          '</div>' +
          '<div class="form-row">' +
            '<div class="form-group"><label for="gSignId">아이디 (영문·숫자 3~20자)</label><input type="text" id="gSignId" required placeholder="예: myid2026"></div>' +
            '<div class="form-group"><label for="gSignNick">닉네임</label><input type="text" id="gSignNick" required placeholder="표시할 이름"></div>' +
          '</div>' +
          '<div class="form-group"><label for="gSignPw">비밀번호</label><input type="password" id="gSignPw" required placeholder="안전한 비밀번호 입력"></div>' +
          '<button type="submit" class="btn btn-primary btn-block" id="gSignupBtn">인증 완료 및 회원가입</button>' +
        '</form>' +

        '<div id="gRecoverWrap" style="display:none;">' +
          '<div class="segmented-2" style="margin-bottom:14px;">' +
            '<button type="button" class="turn-btn active" id="recModeId" onclick="switchRecoverMode(\'findId\')">아이디 찾기</button>' +
            '<button type="button" class="turn-btn" id="recModePw" onclick="switchRecoverMode(\'resetPw\')">비밀번호 재설정</button>' +
          '</div>' +
          '<form id="gRecoverForm">' +
            '<div class="form-group">' +
              '<label for="fRecEmail">가입 시 인증한 이메일</label>' +
              '<div class="input-inline">' +
                '<input type="text" id="fRecEmail" required placeholder="example@gmail.com">' +
                '<button type="button" class="btn btn-secondary btn-sm" id="btnSendRecCode" onclick="sendRecoverEmailCode()">인증번호 받기</button>' +
              '</div>' +
            '</div>' +
            '<div class="form-group">' +
              '<label for="fRecCode">이메일 6자리 인증번호</label>' +
              '<input type="text" id="fRecCode" required maxlength="6" placeholder="메일로 받은 숫자 6자리 입력">' +
            '</div>' +
            '<div class="form-group" id="fRecNewPwWrap" style="display:none;">' +
              '<label for="fRecNewPw">새 비밀번호</label>' +
              '<input type="password" id="fRecNewPw" placeholder="새로 사용할 비밀번호 입력">' +
            '</div>' +
            '<button type="submit" class="btn btn-primary btn-block" id="gRecSubmitBtn">이메일 인증으로 아이디 찾기</button>' +
          '</form>' +
        '</div>' +
      '</div>' +
    '</div>' +

    '<div id="globalAccountModal" class="modal-backdrop">' +
      '<div class="modal">' +
        '<div class="modal-header">' +
          '<h3>내 계정 관리</h3>' +
          '<button class="btn btn-secondary btn-sm" onclick="closeGlobalModal(\'globalAccountModal\')">✕</button>' +
        '</div>' +
        '<p class="subtitle" id="gAccountInfo" style="margin-bottom:14px;"></p>' +
        '<div id="profileStatusMsg" class="status-msg"></div>' +
        '<form id="gUpdateProfileForm">' +
          '<div class="form-row">' +
            '<div class="form-group"><label for="gEditId">새 아이디</label><input type="text" id="gEditId" required></div>' +
            '<div class="form-group"><label for="gEditNick">새 닉네임</label><input type="text" id="gEditNick" required></div>' +
          '</div>' +
          '<div class="form-group"><label for="gEditCurPw">현재 비밀번호 (본인 확인 필수)</label><input type="password" id="gEditCurPw" required placeholder="현재 비밀번호 입력"></div>' +
          '<div class="form-group"><label for="gEditNewPw">새 비밀번호 (변경할 때만 입력)</label><input type="password" id="gEditNewPw" placeholder="비워두면 기존 비밀번호 유지"></div>' +
          '<div class="btn-group" style="flex-direction:column;">' +
            '<button type="submit" class="btn btn-primary btn-block" id="gUpdateBtn">계정 정보 저장</button>' +
            '<button type="button" class="btn btn-danger btn-block" onclick="handleGlobalLogout()">로그아웃</button>' +
          '</div>' +
        '</form>' +
      '</div>' +
    '</div>';

  document.body.insertAdjacentHTML('afterbegin', layoutHtml);
  applyTheme(document.documentElement.getAttribute('data-theme') || 'light');
  bindGlobalAuthEvents();
}

let currentRecoverMode = 'findId';

function setActiveNav(navId) {
  document.querySelectorAll('[data-nav-id]').forEach(function (el) {
    el.classList.toggle('active', el.getAttribute('data-nav-id') === navId);
  });
}

function openAuthModal(tab) {
  switchGlobalAuthTab(tab || 'login');
  setStatusBox('authStatusMsg', '', '');
  document.getElementById('globalAuthModal').classList.add('open');
}

function openAccountModal() {
  const sess = Session.get();
  if (!sess) return openAuthModal('login');
  setStatusBox('profileStatusMsg', '', '');
  document.getElementById('gAccountInfo').innerHTML =
    '<span class="online-dot"></span> 현재 <strong>' + escapeHtml(sess.user.nickname) +
    '</strong> (@' + escapeHtml(sess.user.user_id) + ') 계정으로 로그인되어 있습니다.';
  document.getElementById('gEditId').value = sess.user.user_id;
  document.getElementById('gEditNick').value = sess.user.nickname;
  document.getElementById('gEditCurPw').value = '';
  document.getElementById('gEditNewPw').value = '';
  const btn = document.getElementById('gUpdateBtn');
  if (sess.user.user_id === 'test') {
    btn.disabled = true;
    btn.textContent = '평가 전용 계정은 정보 수정이 제한됩니다';
  } else {
    btn.disabled = false;
    btn.textContent = '계정 정보 저장';
  }
  document.getElementById('globalAccountModal').classList.add('open');
}

function closeGlobalModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.remove('open');
}

function switchGlobalAuthTab(tab) {
  document.getElementById('gLoginForm').style.display = tab === 'login' ? 'block' : 'none';
  document.getElementById('gSignupForm').style.display = tab === 'signup' ? 'block' : 'none';
  document.getElementById('gRecoverWrap').style.display = tab === 'recover' ? 'block' : 'none';
  document.getElementById('gTabLogin').classList.toggle('active', tab === 'login');
  document.getElementById('gTabSignup').classList.toggle('active', tab === 'signup');
  document.getElementById('gTabRecover').classList.toggle('active', tab === 'recover');
  setStatusBox('authStatusMsg', '', '');
}

function switchRecoverMode(mode) {
  currentRecoverMode = mode;
  document.getElementById('recModeId').classList.toggle('active', mode === 'findId');
  document.getElementById('recModePw').classList.toggle('active', mode === 'resetPw');
  document.getElementById('fRecNewPwWrap').style.display = mode === 'resetPw' ? 'block' : 'none';
  document.getElementById('fRecNewPw').required = (mode === 'resetPw');
  document.getElementById('gRecSubmitBtn').textContent = mode === 'resetPw'
    ? '이메일 인증 및 새 비밀번호 저장'
    : '이메일 인증으로 아이디 찾기';
  setStatusBox('authStatusMsg', '', '');
}

function setStatusBox(elId, type, msg) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.className = 'status-msg' + (msg ? ' show ' + type : '');
  el.textContent = msg;
}

async function sendSignupEmailCode() {
  const email = document.getElementById('gSignEmail').value.trim();
  if (!email) {
    setStatusBox('authStatusMsg', 'err', '❌ 먼저 이메일 주소를 입력해 주세요.');
    return;
  }
  const btn = document.getElementById('btnSendSignupCode');
  btn.disabled = true; btn.textContent = '발송 중...';
  setStatusBox('authStatusMsg', '', '');
  try {
    const res = await apiCall('sendSignupCode', { email: email }, false);
    if (res.status === 'ok') {
      setStatusBox('authStatusMsg', 'ok', '📩 ' + res.message);
    } else {
      setStatusBox('authStatusMsg', 'err', '❌ ' + (res.message || '발송에 실패했습니다.'));
    }
  } catch (err) {
    setStatusBox('authStatusMsg', 'err', '⚠️ ' + err.message);
  } finally {
    btn.disabled = false; btn.textContent = '인증번호 받기';
  }
}

async function sendRecoverEmailCode() {
  const email = document.getElementById('fRecEmail').value.trim();
  if (!email) {
    setStatusBox('authStatusMsg', 'err', '❌ 가입 시 인증한 이메일 주소를 입력해 주세요.');
    return;
  }
  const btn = document.getElementById('btnSendRecCode');
  btn.disabled = true; btn.textContent = '발송 중...';
  setStatusBox('authStatusMsg', '', '');
  try {
    const res = await apiCall('sendRecoverCode', { email: email }, false);
    if (res.status === 'ok') {
      setStatusBox('authStatusMsg', 'ok', '📩 ' + res.message);
    } else {
      setStatusBox('authStatusMsg', 'err', '❌ ' + (res.message || '발송에 실패했습니다.'));
    }
  } catch (err) {
    setStatusBox('authStatusMsg', 'err', '⚠️ ' + err.message);
  } finally {
    btn.disabled = false; btn.textContent = '인증번호 받기';
  }
}

function bindGlobalAuthEvents() {
  document.getElementById('gLoginForm').addEventListener('submit', async function (e) {
    e.preventDefault();
    const btn = document.getElementById('gLoginBtn');
    btn.disabled = true; btn.textContent = '계정 확인 중...';
    setStatusBox('authStatusMsg', '', '');
    try {
      const user_id = document.getElementById('gLoginId').value.trim();
      const password_hash = await sha256(document.getElementById('gLoginPw').value);
      const res = await apiCall('login', { user_id: user_id, password_hash: password_hash }, false);
      if (res.status === 'ok') {
        Session.save(res.user, res.token);
        setStatusBox('authStatusMsg', 'ok', '✅ 로그인 성공! ' + res.user.nickname + '님 환영합니다.');
        setTimeout(function () { location.reload(); }, 700);
      } else {
        setStatusBox('authStatusMsg', 'err', '❌ ' + (res.message || '로그인에 실패했습니다.'));
      }
    } catch (err) {
      setStatusBox('authStatusMsg', 'err', '⚠️ ' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = '로그인';
    }
  });

  document.getElementById('gSignupForm').addEventListener('submit', async function (e) {
    e.preventDefault();
    const btn = document.getElementById('gSignupBtn');
    btn.disabled = true; btn.textContent = '인증 및 가입 중...';
    setStatusBox('authStatusMsg', '', '');
    try {
      const email = document.getElementById('gSignEmail').value.trim();
      const verify_code = document.getElementById('gSignCode').value.trim();
      const user_id = document.getElementById('gSignId').value.trim();
      const nickname = document.getElementById('gSignNick').value.trim();
      const password_hash = await sha256(document.getElementById('gSignPw').value);

      const res = await apiCall('signup', {
        email: email,
        verify_code: verify_code,
        user_id: user_id,
        nickname: nickname,
        password_hash: password_hash
      }, false);

      if (res.status === 'ok') {
        Session.save(res.user, res.token);
        setStatusBox('authStatusMsg', 'ok', '✅ 이메일 인증 및 가입 완료! 자동 로그인됩니다.');
        setTimeout(function () { location.reload(); }, 700);
      } else {
        setStatusBox('authStatusMsg', 'err', '❌ ' + (res.message || '회원가입에 실패했습니다.'));
      }
    } catch (err) {
      setStatusBox('authStatusMsg', 'err', '⚠️ ' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = '인증 완료 및 회원가입';
    }
  });

  document.getElementById('gRecoverForm').addEventListener('submit', async function (e) {
    e.preventDefault();
    const btn = document.getElementById('gRecSubmitBtn');
    btn.disabled = true; btn.textContent = '인증 확인 중...';
    setStatusBox('authStatusMsg', '', '');
    try {
      const email = document.getElementById('fRecEmail').value.trim();
      const verify_code = document.getElementById('fRecCode').value.trim();
      const payload = { email: email, verify_code: verify_code, mode: currentRecoverMode };
      if (currentRecoverMode === 'resetPw') {
        const newPw = document.getElementById('fRecNewPw').value;
        if (!newPw) {
          setStatusBox('authStatusMsg', 'err', '❌ 새 비밀번호를 입력해 주세요.');
          return;
        }
        payload.new_password_hash = await sha256(newPw);
      }
      const res = await apiCall('verifyRecover', payload, false);
      if (res.status === 'ok') {
        if (currentRecoverMode === 'findId') {
          setStatusBox('authStatusMsg', 'ok', '✅ 찾은 아이디: ' + res.found_id);
        } else {
          setStatusBox('authStatusMsg', 'ok', '✅ @' + res.found_id + ' 비밀번호가 재설정되었습니다! 로그인 탭에서 로그인하세요.');
          document.getElementById('gRecoverForm').reset();
        }
      } else {
        setStatusBox('authStatusMsg', 'err', '❌ ' + (res.message || '인증에 실패했습니다.'));
      }
    } catch (err) {
      setStatusBox('authStatusMsg', 'err', '⚠️ ' + err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = currentRecoverMode === 'resetPw'
        ? '이메일 인증 및 새 비밀번호 저장'
        : '이메일 인증으로 아이디 찾기';
    }
  });

  document.getElementById('gUpdateProfileForm').addEventListener('submit', async function (e) {
    e.preventDefault();
    const btn = document.getElementById('gUpdateBtn');
    btn.disabled = true; btn.textContent = '저장 중...';
    setStatusBox('profileStatusMsg', '', '');
    try {
      const current_password_hash = await sha256(document.getElementById('gEditCurPw').value);
      const newPwRaw = document.getElementById('gEditNewPw').value;
      const new_password_hash = newPwRaw ? await sha256(newPwRaw) : '';
      const res = await apiCall('updateProfile', {
        current_password_hash: current_password_hash,
        new_user_id: document.getElementById('gEditId').value.trim(),
        new_nickname: document.getElementById('gEditNick').value.trim(),
        new_password_hash: new_password_hash
      }, true);
      if (res.status === 'ok') {
        Session.save(res.user, res.token);
        setStatusBox('profileStatusMsg', 'ok', '✅ 계정 정보가 수정되었습니다.');
        setTimeout(function () { location.reload(); }, 700);
      } else {
        setStatusBox('profileStatusMsg', 'err', '❌ ' + (res.message || '수정에 실패했습니다.'));
      }
    } catch (err) {
      setStatusBox('profileStatusMsg', 'err', '⚠️ ' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = '계정 정보 저장';
    }
  });
}

async function handleGlobalLogout() {
  try { await apiCall('logout', {}, true); } catch (e) {}
  Session.clear();
  showToast('로그아웃되었습니다.');
  setTimeout(function () { location.reload(); }, 400);
}

// ===== 7. 유틸리티 =====
function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function showToast(msg) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(function () { el.classList.remove('show'); }, 2600);
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
  } else {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
}

// ===== 8. 키워드 기반 AI 역할 자동 추천 =====
function detectAutoRole(text) {
  const t = String(text || '').toLowerCase();
  if (/영어|에세이|영작|번역|문법|english/.test(t)) return '고등학교 영어 원어민 교사 및 작문 첨삭가';
  if (/보안|해킹|암호|취약점|피싱|인젝션/.test(t)) return '10년 차 AI·정보보안 전문가';
  if (/코드|코딩|파이썬|자바|웹|html|css|js|프로그램|알고리즘/.test(t)) return '10년 차 풀스택 소프트웨어 개발자';
  if (/발표|ppt|대본|슬라이드|면접/.test(t)) return '프레젠테이션 및 발표 스토리텔링 코치';
  if (/수학|미적분|확률|통계|계산|방정식/.test(t)) return '고등 수학 전문 튜터';
  if (/과학|물리|화학|생물|실험|데이터/.test(t)) return '과학 탐구 및 데이터 분석 멘토';
  if (/글쓰기|요약|보고서|논술|자소서|소감/.test(t)) return '전문 에디터 및 글쓰기 코치';
  return '해당 분야의 숙련된 전문가';
}

// ===== 9. 6대 규칙 × 대화 단계 × 3버전 프롬프트 조립 엔진 =====
function buildPrompt(f, mode) {
  const isFollowup = f.turnType === 'followup';
  const role = (f.role || '').trim() || detectAutoRole((f.title || '') + ' ' + (f.action || '') + ' ' + (f.context || ''));
  const audience = (f.audience || '').trim() || '일반 사용자';
  const audienceLabel = isFollowup ? '기존 독자' : audience;
  const prevRef = (f.prevRef || '').trim();
  const action = (f.action || '').trim();
  const format = (f.format || '').trim() || '핵심 항목별 정리';
  const length = (f.length || '').trim() || '적절한 분량';
  const context = (f.context || '').trim();
  const constraints = (f.constraints || '').trim();
  const fewShot = (f.fewShot || '').trim();

  if (mode === '간결') {
    const lines = [];
    if (isFollowup) {
      lines.push('앞서 설정한 역할과 대화 맥락을 유지하면서 다음 작업을 이어서 수행하세요: ' + action + '.');
      if (prevRef) lines.push('이전 답변 반영·수정 포인트: ' + prevRef);
    } else {
      lines.push('당신은 ' + role + '입니다. ' + audience + '을(를) 위해 다음 작업을 수행하세요: ' + action + '.');
    }
    lines.push('출력 형식은 "' + format + '"(' + length + ')으로 작성하세요.');
    if (context) lines.push('참고 배경: ' + context);
    if (constraints) lines.push('필수 조건: ' + constraints);
    if (f.useCoT) lines.push('결론만 말하지 말고 핵심 풀이·추론 과정을 짧게 함께 설명하세요.');
    return lines.join('\n');
  }

  if (mode === '표준') {
    const blocks = [];
    if (isFollowup) {
      const head = [
        '[후속 요청 — 기존 대화 연장]',
        '앞서 부여한 역할과 대화 맥락은 그대로 유지하고(역할 재소개 생략), 다음 후속 작업을 수행하세요:',
        '- 추가 요청 작업: ' + action
      ];
      if (prevRef) head.push('- 이전 답변 유지/수정 포인트: ' + prevRef);
      blocks.push(head.join('\n'));
    } else {
      blocks.push(
        '[역할 및 목표]\n당신은 ' + role + '입니다.\n' + audience + '을(를) 대상으로 다음 작업을 명확하게 수행하세요:\n- 핵심 작업: ' + action
      );
    }

    blocks.push('[출력 형식 및 분량]\n- 형식: ' + format + '\n- 분량: ' + length);

    const ctxLines = [];
    if (context) ctxLines.push('- 배경 및 참고 자료: ' + context);
    if (constraints) ctxLines.push('- 구체적 제약 조건: ' + constraints);
    if (f.useSimpleTerms) {
      ctxLines.push('- 용어 기준: 어려운 전문 용어가 나오면 ' + audienceLabel + ' 수준에 맞게 쉽게 풀어 설명하세요.');
    }
    if (f.stepByStep) {
      ctxLines.push('- 작업 방식: 복잡한 내용은 여러 세부 단계로 나누어 순서대로 제시하세요.');
    }
    if (ctxLines.length) blocks.push('[맥락 및 세부 지침]\n' + ctxLines.join('\n'));

    if (f.useCoT) {
      blocks.push('[단계별 추론 방식]\n바로 결론만 답하지 말고, 중간 사고 과정과 근거를 단계별로 함께 설명하세요.');
    }
    if (fewShot) {
      blocks.push('[원하는 답변 예시]\n아래 샘플의 말투와 형식을 참고해 작성하세요:\n' + fewShot);
    }
    return blocks.join('\n\n');
  }

  const blocks = [];
  if (isFollowup) {
    let sec1 = '# 1. 대화 연속성 및 후속 목표\n기존 대화에서 설정된 전문가 역할, 어조, 대상 독자 기준을 그대로 유지하세요. (불필요한 인사말이나 역할 재선언 생략)\n- 이번 단계 수행 작업: ' + action;
    if (prevRef) sec1 += '\n- 이전 답변 반영 및 수정 방향: ' + prevRef;
    blocks.push(sec1);
  } else {
    blocks.push(
      '# 1. 역할 및 최종 목표\n당신은 최고 수준의 ' + role + '입니다.\n최종 독자인 "' + audience + '"이(가) 즉시 활용할 수 있도록 다음 목표를 완수하세요.\n- 수행 작업: ' + action
    );
  }

  const defaultCtx = isFollowup
    ? '기존 대화 맥락을 기준으로 하되, 확인되지 않은 내용은 추측하지 말 것'
    : '별도 제공 정보 없음 (불확실한 내용은 임의로 추측하지 말고 전제를 명시할 것)';
  const termRule = f.useSimpleTerms
    ? '모든 전문 용어는 ' + audienceLabel + '가 이해할 수 있게 쉬운 설명을 함께 적어주세요.'
    : '정확한 표준 전문 어휘를 일관되게 사용하세요.';
  blocks.push('# 2. 맥락 및 근거 자료\n- 배경 정보: ' + (context || defaultCtx) + '\n- 용어 기준: ' + termRule);

  const stepRule = f.stepByStep
    ? '전체 작업을 논리적인 세부 단계(Step 1, Step 2...)로 나누어 순차적으로 실행하세요.'
    : '핵심 구조에 맞춰 체계적으로 작성하세요.';
  blocks.push(
    '# 3. 출력 규격 및 제약 조건\n- 출력 형식: ' + format + '\n- 목표 분량: ' + length +
    '\n- 세부 제약: ' + (constraints || '모호한 표현을 피하고 구체적인 수치와 사실 중심으로 서술하세요.') +
    '\n- 단계 분할: ' + stepRule
  );

  const cotRule = f.useCoT
    ? '최종 답변을 내리기 전, [사고 과정]에서 핵심 요소 분석 → 대안 비교 → 논리적 근거 도출의 단계를 거쳐 결론을 설명하세요.'
    : '핵심 근거를 항목마다 명확히 연결하여 논리적 비약 없이 서술하세요.';
  blocks.push('# 4. 단계별 추론 지침\n' + cotRule);

  if (fewShot) {
    blocks.push('# 5. 원하는 답변 예시\n아래 샘플의 어조, 밀도, 구조를 기준 삼아 응답하세요:\n"""\n' + fewShot + '\n"""');
  }

  const checkNum = fewShot ? '6' : '5';
  const checkItem2 = isFollowup
    ? '이전 대화와 모순되거나 중복 설명하지 않았는지'
    : '근거 없는 추측이 없는지';
  blocks.push(
    '# ' + checkNum + '. 최종 자체 점검\n답변 출력 전 ① 요청한 형식과 분량을 지켰는지, ② ' + checkItem2 + ', ③ 독자 수준에 맞는지 점검 후 완성본을 제시하세요.'
  );

  return blocks.join('\n\n');
}
