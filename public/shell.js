// Cloudflare 관리자 툴킷 (cloudflare-admin-toolkit)
// MIT + Commons Clause 라이선스 (판매 금지)
// Copyright (c) 2026 Dongmin Kim
// 공통 화면 — 모든 메뉴 페이지가 불러 쓴다 (index.html · ip.html · …)
//
//   왼쪽 메뉴 · 위쪽 바의 2단계 인증 / 로그아웃 · 작은 입력 창(#mini) · OTP 관리 창(#otpDlg)
//
// 페이지 쪽 준비물: 위쪽 바에 #btnOtp · #btnLogout 버튼, 본문 앞에 <nav id="side" class="side">
// 메뉴를 추가할 때는 아래 MENU 에 한 줄 + 페이지 파일 하나.

export const $ = (s) => document.querySelector(s);
export const el = (t, c, txt) => { const e = document.createElement(t); if (c) e.className = c; if (txt != null) e.textContent = txt; return e; };

// ── 왼쪽 메뉴 ────────────────────────────────────────────────
const ICON = {
  globe: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/></svg>',
  list: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
  gear: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>',
  help: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.2a2.6 2.6 0 0 1 5 .9c0 1.7-2.5 2.3-2.5 3.9M12 17h.01"/></svg>',
  bucket: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg>',
  link: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.2 1.2M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.2-1.2"/></svg>',
  lock: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="11" width="14" height="10"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  redirect: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 6h10a5 5 0 0 1 0 10H6"/><path d="M9 12l-4 4 4 4"/></svg>',
  check: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6l8-3z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>',
};
const MENU = [
  { sec: '관리' },
  { key: 'domains', href: '/', label: 'DNS · SSL/TLS', icon: ICON.globe },
  // 2단 — Cloudflare 의 Security › Security rules 와 같은 묶음 (2026-11-28 IP Rules 도 여기로)
  //   IP Rules = IP access rules · 나머지 셋 = Custom rules
  { key: 'security', label: 'Security', icon: ICON.lock, children: [
    { key: 'ip', href: '/ip.html', label: 'IP Rules' },
    { key: 'scan', href: '/security.html?rule=scan', label: 'Scan check' },
    { key: 'crawler', href: '/security.html?rule=crawler', label: 'Crawler check' },
    { key: 'challenge', href: '/challenge.html', label: 'Challenge check' },
  ] },
  { key: 'hostnames', href: '/hostnames.html', label: 'Custom Hostnames', icon: ICON.link },
  { key: 'redirects', href: '/redirects.html', label: 'Bulk Redirects', icon: ICON.redirect },
  { key: 'r2', href: '/r2.html', label: 'R2 Clean up', icon: ICON.bucket },
  { sec: '기록' },
  { key: 'log', href: '/#log', label: '변경 이력', icon: ICON.list },
  { sec: '시스템' },
  { key: 'settings', href: '/settings.html', label: '설정', icon: ICON.gear },
  { key: 'help', href: '/help.html', label: '도움말', icon: ICON.help },
];
const isIndex = (p) => p === '/' || p === '/index.html';

export function currentMenu() {
  const p = location.pathname;
  if (p === '/ip.html' || p === '/ip') return 'ip'; // Workers 는 /ip.html 을 /ip 로 돌려보낸다
  if (p === '/security.html' || p === '/security') return new URLSearchParams(location.search).get('rule') === 'crawler' ? 'crawler' : 'scan';
  if (p === '/challenge.html' || p === '/challenge') return 'challenge';
  if (p === '/hostnames.html' || p === '/hostnames') return 'hostnames';
  if (p === '/redirects.html' || p === '/redirects') return 'redirects';
  if (p === '/r2.html' || p === '/r2') return 'r2';
  if (p === '/settings.html' || p === '/settings') return 'settings';
  if (p === '/help.html' || p === '/help') return 'help';
  if (isIndex(p)) return location.hash === '#log' ? 'log' : 'domains';
  return '';
}

// 메뉴 접힘 상태 — 기억해 둔다 (시크릿 창 등에서 localStorage 가 막혀 있으면 그냥 펴진 상태)
let sideCollapsed = false;
try { sideCollapsed = localStorage.getItem('side-collapsed') === '1'; } catch (e) { /* 무시 */ }

// 테마 — system(OS 따라감, 기본) / light / dark. 브라우저별로 기억한다
const THEMES = ['system', 'light', 'dark'];
let theme = 'system';
try { if (THEMES.includes(localStorage.getItem('theme'))) theme = localStorage.getItem('theme'); } catch (e) { /* 무시 */ }
function applyTheme() {
  if (theme === 'light' || theme === 'dark') document.documentElement.setAttribute('data-theme', theme);
  else document.documentElement.removeAttribute('data-theme');
}
applyTheme();
const THEME_ICON = {
  system: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="13" rx="1"/><path d="M8 21h8M12 17v4"/></svg>',
  light: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
  dark: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
};
const THEME_LABEL = { system: '시스템 (OS 따라감)', light: '라이트', dark: '다크' };

function renderSide() {
  const side = $('#side');
  if (!side) return;
  side.innerHTML = '';
  const nav = el('div', 'side-in');
  side.append(nav);
  document.body.classList.toggle('side-collapsed', sideCollapsed);
  const cur = currentMenu();
  const CHEV = '<svg class="chev" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 6l6 6-6 6"/></svg>';
  for (const m of MENU) {
    if (m.sec) { nav.append(el('div', 'sec', m.sec)); continue; }
    if (m.children) {
      const inside = m.children.some((c) => c.key === cur);
      let open = inside;
      try { if (!inside) open = localStorage.getItem('side-grp-' + m.key) === '1'; } catch (e) { /* 무시 */ }
      const g = el('div', 'grp' + (open ? ' open' : '') + (inside ? ' here' : '')); // 'cur' 는 화면 쪽 클래스와 겹쳐서 'here'
      const a = el('a', 'gp');
      a.href = m.children[0].href;
      a.title = m.label;
      a.innerHTML = m.icon;
      a.append(el('span', null, m.label));
      a.insertAdjacentHTML('beforeend', CHEV);
      a.onclick = (e) => {
        if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
        if (document.body.classList.contains('side-collapsed') && !document.body.classList.contains('nav-open') && window.matchMedia('(min-width: 801px)').matches) return; // 접힌 레일 — 첫 하위 메뉴로 이동
        e.preventDefault();
        g.classList.toggle('open');
        try { localStorage.setItem('side-grp-' + m.key, g.classList.contains('open') ? '1' : '0'); } catch (err) { /* 무시 */ }
      };
      const sub = el('div', 'sub');
      for (const c of m.children) {
        const ca = el('a', c.key === cur ? 'on' : '');
        ca.href = c.href; ca.title = c.label;
        ca.append(el('span', null, c.label));
        ca.onclick = () => document.body.classList.remove('nav-open');
        sub.append(ca);
      }
      g.append(a, sub);
      nav.append(g);
      continue;
    }
    const a = el('a', m.key === cur ? 'on' : '');
    a.href = m.href;
    a.title = m.label; // 접었을 때 툴팁
    a.innerHTML = m.icon; // 위 ICON 상수 (고정 SVG)
    a.append(el('span', null, m.label));
    a.onclick = (e) => {
      // Ctrl/Shift/Cmd 클릭·가운데 클릭은 브라우저에 맡긴다 (새 탭으로 열기)
      if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      document.body.classList.remove('nav-open'); // 모바일 드로어 닫기

      // 같은 페이지 안의 이동(DNS · SSL/TLS ↔ 변경 이력)은 새로 불러오지 않고 화면만 바꾼다
      const u = new URL(m.href, location.href);
      if (!(isIndex(u.pathname) && isIndex(location.pathname))) return;
      e.preventDefault();
      if (u.hash) { if (location.hash !== u.hash) location.hash = u.hash; }
      else if (location.hash) history.pushState(null, '', location.pathname);
      route();
    };
    nav.append(a);
  }
  // 하단 왼쪽 — 메뉴 접기/펴기 토글 (데스크톱 전용, 모바일 드로어에선 CSS 로 숨김)
  const foot = el('div', 'side-foot');
  const tg = el('button', 'side-tg side-cl');
  const paint = () => {
    tg.innerHTML = sideCollapsed
      ? '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 5l7 7-7 7M13 5l7 7-7 7"/></svg>'
      : '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 5l-7 7 7 7M11 5l-7 7 7 7"/></svg>';
    tg.title = sideCollapsed ? '메뉴 펴기' : '메뉴 접기';
  };
  tg.onclick = () => {
    sideCollapsed = !sideCollapsed;
    try { localStorage.setItem('side-collapsed', sideCollapsed ? '1' : '0'); } catch (e) { /* 무시 */ }
    document.body.classList.toggle('side-collapsed', sideCollapsed);
    paint();
  };
  paint();
  foot.append(tg);
  // 테마 전환 — 시스템 → 라이트 → 다크 순환
  const th = el('button', 'side-tg side-th');
  const paintTheme = () => {
    th.innerHTML = THEME_ICON[theme];
    th.title = '테마: ' + THEME_LABEL[theme] + ' — 누르면 전환';
  };
  th.onclick = () => {
    theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
    try { localStorage.setItem('theme', theme); } catch (e) { /* 무시 */ }
    applyTheme();
    paintTheme();
  };
  paintTheme();
  foot.append(th);
  nav.append(foot);
  // 맨 아래 — 리포 · 만든 사람 링크 (로그인 화면 아래와 같은 모양)
  const by = el('div', 'side-by');
  by.innerHTML = '<a href="https://github.com/real21c/cloudflare-admin-toolkit" target="_blank" rel="noopener" title="GitHub"><svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z"/></svg><span>cloudflare-admin-toolkit</span></a>' +
    '<span class="by-who">by <a class="me" href="https://real21c.github.io" target="_blank" rel="noopener">real21c</a></span>';
  nav.append(by);
}

function route() {
  renderSide();
  window.dispatchEvent(new CustomEvent('shell:route', { detail: currentMenu() }));
}
window.addEventListener('hashchange', route);
window.addEventListener('popstate', route);

// ── 작업 중 표시 ──────────────────────────────────────────────
// 페이지가 일괄 적용 중이면 로그아웃·창 닫기를 막는다
let busyCheck = () => false;
export function setBusyCheck(fn) { busyCheck = fn; }
let miniLock = false; // OTP 요청 처리 중엔 #mini 를 닫지 못하게 (닫아도 서버에서는 적용되므로)

// ── 창 (#mini · #otpDlg) ─────────────────────────────────────
document.body.insertAdjacentHTML('beforeend', `
<dialog id="otpDlg">
  <div class="dlg-h">2단계 인증 — 등록된 OTP</div>
  <div class="dlg-b" id="otpB"></div>
  <div class="dlg-f">
    <button class="danger" id="otpOff">전체 해제</button>
    <span class="grow"></span>
    <button class="ghost" id="otpClose">닫기</button>
    <button class="primary" id="otpAdd">+ OTP 추가</button>
  </div>
</dialog>
<dialog id="mini">
  <div class="dlg-h" id="miniH"></div>
  <div class="dlg-b" id="miniB"></div>
  <div class="dlg-f">
    <button class="ghost" id="miniCancel">취소</button>
    <button class="primary" id="miniOk">확인</button>
  </div>
</dialog>`);

$('#mini').addEventListener('cancel', (ev) => { if (miniLock) ev.preventDefault(); });
$('#mini').addEventListener('keydown', (ev) => { if (miniLock && ev.key === 'Escape') ev.preventDefault(); });
$('#mini').addEventListener('mousedown', (ev) => {
  if (miniLock || busyCheck()) return;
  if (ev.target === ev.currentTarget) ev.currentTarget.close();
});

// ── 작은 입력/선택 창 (native prompt 대체) ────────────────────
// 한 번만 settle 되도록 가드를 둔다. Escape(cancel 이벤트)로 닫아도 null 로 정리된다.
export function miniOpen(title, build, showOk) {
  return new Promise((resolve) => {
    const d = $('#mini');
    let settled = false;
    const finish = (v) => {
      if (settled) return;
      settled = true;
      d.removeEventListener('close', onClose);
      if (d.open) d.close();
      resolve(v);
    };
    // 브라우저는 close 이벤트를 한 박자 늦게(다음 화면 갱신 때) 보낸다.
    // 창을 닫자마자 다시 열면 앞 창의 close 가 새 창에 도착해 새 창이 바로 닫히므로,
    // 창이 열려 있는 동안 온 close 는 무시한다.
    const onClose = () => {
      if (d.open) return;
      if (miniLock) { d.showModal(); return; } // 요청 처리 중에 닫혔으면 다시 연다 (결과를 기다린다)
      finish(null);
    };

    $('#miniH').textContent = title;
    const b = $('#miniB'); b.innerHTML = '';
    $('#miniOk').classList.toggle('hide', !showOk);
    $('#miniOk').textContent = '확인';
    $('#miniOk').classList.remove('danger-fill');
    d.classList.remove('wide');
    $('#miniOk').disabled = false;
    $('#miniCancel').disabled = false;

    const focusTarget = build(b, finish);

    $('#miniCancel').onclick = () => { if (!miniLock) finish(null); };
    d.addEventListener('close', onClose);
    d.showModal();
    if (focusTarget) { focusTarget.focus(); if (focusTarget.select) focusTarget.select(); }
  });
}

export function askText(title, value, placeholder) {
  return miniOpen(title, (b, finish) => {
    const inp = el('input'); inp.type = 'text';
    inp.value = value || ''; inp.placeholder = placeholder || '';
    inp.style.width = '100%'; inp.style.height = '34px';
    inp.onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); finish(inp.value.trim() || null); } };
    b.append(inp);
    $('#miniOk').onclick = () => finish(inp.value.trim() || null);
    return inp;
  }, true);
}

// 확인 창 (브라우저 confirm 대체) — 확인을 누르면 true
//   { title, lead: 한 줄 설명, facts: [[이름, 값] …], code: 여러 줄 글(조건식 등), notes: [작은 안내 …], ok: 버튼 글자, danger: 빨간 버튼 }
export function askConfirm(o) {
  return miniOpen(o.title, (b, finish) => {
    if (o.lead) b.append(el('p', 'cf-lead', o.lead));
    if (o.facts && o.facts.length) {
      const box = el('div', 'cf-facts');
      for (const [k, v] of o.facts) { const r = el('div', 'cf-row'); r.append(el('span', 'cf-k', k), el('span', 'cf-v', v)); box.append(r); }
      b.append(box);
    }
    if (o.code) { b.append(el('pre', 'cf-code', o.code)); $('#mini').classList.add('wide'); } // 조건식처럼 여러 줄 그대로 — 창을 넓혀 줄이 꺾이지 않게
    for (const n of (o.notes || []).filter(Boolean)) b.append(el('p', 'cf-note', n));
    const ok = $('#miniOk');
    ok.textContent = o.ok || '확인';
    ok.classList.toggle('danger-fill', !!o.danger);
    ok.onclick = () => finish(true);
    return ok;
  }, true).then((v) => v === true);
}

export function askChoice(title, options, current) {
  return miniOpen(title, (b, finish) => {
    const list = el('div', 'choices');
    for (const o of options) {
      const btn = el('button', 'choice' + (o.value === current ? ' cur' : ''));
      btn.append(el('span', 'clabel', o.label));
      if (o.hint) btn.append(el('span', 'chint', o.hint));
      btn.onclick = () => finish(o.value);
      list.append(btn);
    }
    b.append(list);
    return null;
  }, false);
}

// 요청이 도는 동안 #mini 를 잠근다 (취소 · ESC · 바탕 클릭 무시, 확인 버튼 비활성)
async function locked(fn) {
  miniLock = true; $('#miniOk').disabled = true; $('#miniCancel').disabled = true;
  try { return await fn(); }
  finally { miniLock = false; $('#miniOk').disabled = false; $('#miniCancel').disabled = false; }
}

// ── 구글 OTP 2단계 인증 ──────────────────────────────────────
// Workers 에서만 동작한다. 로컬 서버(127.0.0.1)는 로그인이 없어서 버튼을 숨긴다.
// 사람마다 따로 등록한다. 처음 등록한 사람이 관리자 — 추가·사용중지·삭제는 관리자만.
const otp = { enabled: false, me: null, isOwner: false, devices: [] };
const STALE_MSG = '목록이 바뀌었습니다. 다시 열어서 하세요.';

async function otpApi(path, body) {
  const res = await fetch(path, body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  if (res.status === 401) { location.href = '/login'; throw new Error('세션이 만료되었습니다.'); }
  const j = await res.json().catch(() => null);
  if (!j) throw new Error('HTTP ' + res.status);
  if (!res.ok) throw new Error(j.message || j.error || ('HTTP ' + res.status));
  return j;
}

export async function otpStatus() {
  const b = $('#btnOtp'), lo = $('#btnLogout');
  if (!b) return;
  try {
    const j = await otpApi('/auth/otp/status');
    Object.assign(otp, { enabled: j.enabled, me: j.me, isOwner: j.isOwner, devices: j.devices || [] });
    b.textContent = '2단계 인증 ' + (otp.enabled ? 'ON' : 'OFF');
    b.title = otp.me ? '로그인: ' + otp.me.name + (otp.me.owner ? ' (관리자)' : '') : '로그인할 때 구글 OTP 6자리를 함께 받습니다';
    b.classList.toggle('on', otp.enabled);
    b.classList.remove('hide');
    if (lo) lo.classList.remove('hide');
  } catch (e) {
    b.classList.add('hide');
    if (lo) lo.classList.add('hide');
  }
}

// 6자리 입력 칸 + 확인 버튼. onOk(code) 가 오류 문자열을 돌려주면 창을 닫지 않고 보여준다.
function otpCodeInput(b, finish, okLabel, onOk, extraCheck) {
  const inp = el('input', 'otp-in'); inp.type = 'text';
  inp.inputMode = 'numeric'; inp.maxLength = 6; inp.placeholder = '000000';
  inp.autocomplete = 'one-time-code';
  const err = el('div', 'otp-err');
  b.append(inp, err);
  const go = async () => {
    if (miniLock) return;
    const pre = extraCheck ? extraCheck() : null;
    if (pre) { err.textContent = pre; return; }
    const code = inp.value.replace(/[^0-9]/g, '');
    if (code.length !== 6) { err.textContent = '6자리 숫자를 입력하세요.'; inp.focus(); return; }
    err.textContent = '';
    let msg = null;
    try { msg = await locked(() => onOk(code)); }
    catch (e) { msg = e.message; }
    if (msg) { err.textContent = msg; inp.select(); } else finish(true);
  };
  inp.onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); go(); } };
  $('#miniOk').textContent = okLabel;
  $('#miniOk').onclick = go;
  return inp;
}

function otpNameInput(value, placeholder) {
  const inp = el('input'); inp.type = 'text';
  inp.value = value || ''; inp.placeholder = placeholder || ''; inp.maxLength = 30;
  inp.className = 'otp-name';
  return inp;
}

// QR 스캔 → 앱에 뜬 코드 입력 → 맞으면 그때 적용
// expect — 요청한 작업. 서버 응답의 mode 가 다르면(그 사이 목록이 바뀜) 진행하지 않는다
async function otpRegister(data, expect) {
  if (!data) return false;
  if (data.mode !== expect) { alert(STALE_MSG); return false; }
  const who = data.account;
  let done = null;
  const ok = await miniOpen(data.mode === 'rekey' ? '휴대폰 변경 — ' + who : '구글 OTP 등록 — ' + who, (b, finish) => {
    const steps = el('ol', 'otp-steps');
    steps.append(el('li', null, (data.mode === 'add' ? who + ' 님의 ' : '') + '휴대폰 Google OTP 앱에서 + 를 누르고 QR 코드를 스캔합니다.'));
    steps.append(el('li', null, '스캔이 안 되면 "설정 키 입력"에 아래 키를 넣습니다.'));
    steps.append(el('li', null, '그 앱에 표시된 6자리를 입력하면 등록이 끝납니다.'));
    const qr = el('div', 'otp-qr'); qr.innerHTML = data.svg; // Worker 가 만든 SVG
    const key = el('div', 'otp-key', data.secret.replace(/(.{4})/g, '$1 ').trim());
    key.title = data.issuer + ' · ' + data.account;
    b.append(steps, qr, key);
    return otpCodeInput(b, finish, '등록', async (code) => {
      done = await otpApi('/auth/otp/enable', { code });
      return null;
    });
  }, true);
  if (!ok) return false;
  const note = data.mode === 'first'
    ? '구글 OTP 가 등록되었습니다. ' + who + ' 님이 관리자입니다. 다음 로그인부터 비밀번호와 OTP 6자리를 함께 입력합니다.'
    : data.mode === 'add'
      ? who + ' 님의 OTP 가 등록되었습니다.'
      : '휴대폰을 바꿨습니다. 예전 휴대폰의 OTP 와 예전 복구 코드는 더 이상 쓸 수 없습니다.';
  if (done && done.codes) await showBackupCodes(who, done.codes, note);
  else alert(note);
  return true;
}

// 복구 코드 표시 — 이때 한 번만 보여준다 (서버에는 해시만 남음)
async function showBackupCodes(who, codes, note) {
  await miniOpen('복구 코드 — ' + who, (b, finish) => {
    if (note) b.append(el('div', 'otp-msg', note));
    b.append(el('div', 'otp-msg', '휴대폰을 못 쓸 때 로그인의 OTP 칸에 대신 넣는 일회용 코드입니다 (각각 한 번씩). 지금 저장하세요 — 다시 보여주지 않습니다.'));
    const box = el('div', 'codes');
    for (const c of codes) box.append(el('span', 'code', c));
    b.append(box);
    const cp = el('button', 'tiny', '전체 복사');
    cp.onclick = async () => {
      try { await navigator.clipboard.writeText(codes.join('\n')); cp.textContent = '복사됨'; }
      catch (e) { cp.textContent = '복사 실패 — 드래그해서 복사하세요'; }
    };
    b.append(cp);
    $('#miniOk').textContent = '저장했습니다';
    $('#miniOk').onclick = () => finish(true);
    return null;
  }, true);
}

// 복구 코드 재발급 — 본인 OTP 확인. 기존 코드는 전부 무효
async function reissueCodes() {
  let data = null;
  const ok = await miniOpen('복구 코드 재발급', (b, finish) => {
    b.append(el('div', 'otp-msg', '새 코드 10개가 발급되고, 기존 복구 코드는 전부 무효가 됩니다.'));
    b.append(el('label', 'otp-lab', '확인 — 지금 내 앱에 표시된 6자리'));
    return otpCodeInput(b, finish, '재발급', async (c) => {
      data = await otpApi('/auth/otp/codes', { code: c });
      return null;
    });
  }, true);
  if (ok && data && data.codes) await showBackupCodes(data.name, data.codes);
  await refreshOtpPanel();
}

// 처음 등록 — 이 사람이 관리자가 된다
async function otpFirst() {
  let data = null;
  const ok = await miniOpen('구글 OTP 등록', (b, finish) => {
    b.append(el('div', 'otp-msg', '처음 등록하는 사람이 관리자가 됩니다. 관리자만 다른 사람을 추가하거나 사용중지할 수 있습니다.'));
    b.append(el('label', 'otp-lab', '이름'));
    const name = otpNameInput('관리자', '예: 홍길동 폰');
    b.append(name);
    name.onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); $('#miniOk').click(); } };
    const err = el('div', 'otp-err'); b.append(err);
    $('#miniOk').textContent = '다음';
    $('#miniOk').onclick = async () => {
      if (miniLock) return;
      const v = name.value.trim();
      if (!v) { err.textContent = '이름을 입력하세요.'; return; }
      try { data = await locked(() => otpApi('/auth/otp/setup', { mode: 'first', name: v })); finish(true); }
      catch (e) { err.textContent = e.message; }
    };
    return name;
  }, true);
  if (ok) await otpRegister(data, 'first');
  await otpStatus();
}

// 관리자 확인이 필요한 작업 — 관리자의 현재 OTP 를 받는다
//   add — 이름 + 코드 · rekey — 코드 · off — 코드
async function otpOwnerStep(kind) {
  const title = { add: 'OTP 추가', rekey: '휴대폰 변경', off: '2단계 인증 전체 해제' }[kind];
  let result = null;
  const ok = await miniOpen(title, (b, finish) => {
    let name = null;
    if (kind === 'add') {
      b.append(el('label', 'otp-lab', '추가할 사람 이름'));
      name = otpNameInput('', '예: 김대리');
      b.append(name);
    }
    if (kind === 'off') b.append(el('div', 'otp-msg', '모든 사람의 OTP 를 지우고 비밀번호만으로 로그인하게 됩니다. 로그인해 둔 다른 창은 모두 끊깁니다.'));
    b.append(el('label', 'otp-lab', '관리자 확인 — 지금 내 앱에 표시된 6자리'));
    const code = otpCodeInput(b, finish, kind === 'off' ? '전체 해제' : '다음', async (c) => {
      if (kind === 'add') result = await otpApi('/auth/otp/setup', { mode: 'add', name: name.value.trim(), code: c });
      else if (kind === 'rekey') result = await otpApi('/auth/otp/setup', { mode: 'rekey', code: c });
      else result = await otpApi('/auth/otp/off', { code: c });
      return null;
    }, () => (name && !name.value.trim() ? '이름을 입력하세요.' : null));
    return name || code;
  }, true);
  return ok ? result : null;
}

// ── 관리 화면 ──
// '2026-09-25 13:26:34' → '2026-09-25(금) 13:26:34' (변경 이력과 같은 표기)
const WHEN_DAYS = ['일', '월', '화', '수', '목', '금', '토'];
export const fmtWhen = (s) => {
  const m = /^(\d{4})-(\d{2})-(\d{2})(.*)$/.exec(s || '');
  if (!m) return s || '—';
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).getUTCDay();
  return m[1] + '-' + m[2] + '-' + m[3] + '(' + WHEN_DAYS[d] + ')' + m[4];
};

function renderOtpPanel() {
  const body = $('#otpB');
  body.innerHTML = '';
  if (otp.me) body.append(el('div', 'otp-me', '지금 로그인: ' + otp.me.name + (otp.me.owner ? ' (관리자)' : '')));
  const t = el('table', 'otptbl');
  const hr = el('tr');
  for (const h of ['이름', '등록', '마지막 로그인', '상태', '']) hr.append(el('th', null, h));
  const thead = el('thead'); thead.append(hr); t.append(thead);
  const tb = el('tbody');
  for (const d of otp.devices) {
    const tr = el('tr', d.enabled ? '' : 'off');
    const nm = el('td', 'nm');
    nm.append(el('span', null, d.name));
    if (d.owner) nm.append(el('span', 'otp-tag', '관리자'));
    if (otp.me && otp.me.id === d.id) nm.append(el('span', 'otp-tag me', '나'));
    tr.append(nm);
    tr.append(el('td', 'when', fmtWhen(d.since)));
    tr.append(el('td', 'when', fmtWhen(d.lastLogin)));
    const st = el('td');
    st.append(el('span', d.enabled ? 'chip ok' : 'chip', d.enabled ? '사용 중' : '중지됨'));
    const cl = el('span', 'chip' + (d.codesLeft ? '' : ' warn'), '복구 ' + (d.codesLeft || 0));
    cl.title = '남은 복구 코드 — 휴대폰을 못 쓸 때 OTP 대신 쓰는 일회용 코드';
    st.append(cl);
    tr.append(st);
    const act = el('td', 'act');
    const btn = (label, fn, cls) => { const x = el('button', 'tiny' + (cls ? ' ' + cls : ''), label); x.onclick = fn; act.append(x); };
    if (otp.me && otp.me.id === d.id) btn('복구 코드', reissueCodes);
    if (otp.isOwner) {
      btn('이름 변경', () => otpDeviceAction(d, 'rename'));
      if (d.owner) {
        btn('휴대폰 변경', otpRekey);
      } else {
        if (d.enabled) btn('사용중지', () => otpDeviceAction(d, 'disable'));
        else btn('다시 사용', () => otpDeviceAction(d, 'enable'));
        btn('삭제', () => otpDeviceAction(d, 'delete'), 'danger');
      }
    }
    tr.append(act);
    tb.append(tr);
  }
  t.append(tb);
  body.append(t);
  if (!otp.isOwner) body.append(el('div', 'otp-note', '추가·사용중지·삭제는 관리자만 할 수 있습니다.'));
  $('#otpAdd').classList.toggle('hide', !otp.isOwner);
  $('#otpOff').classList.toggle('hide', !otp.isOwner);
}

async function refreshOtpPanel() {
  await otpStatus();
  if (!otp.enabled) { if ($('#otpDlg').open) $('#otpDlg').close(); return; }
  renderOtpPanel();
}

async function openOtpPanel() {
  renderOtpPanel();
  $('#otpDlg').showModal();
  refreshOtpPanel();
}

async function otpDeviceAction(d, action) {
  let name;
  if (action === 'rename') {
    name = await askText('이름 변경', d.name, '예: 김대리');
    if (!name || name === d.name) return;
  } else if (action === 'disable') {
    if (!confirm(d.name + ' 님의 OTP 를 사용중지합니다.\n그 OTP 로는 로그인할 수 없고, 로그인해 둔 창도 바로 끊깁니다.\n\n진행할까요?')) return;
  } else if (action === 'delete') {
    if (!confirm(d.name + ' 님의 OTP 를 삭제합니다.\n다시 쓰려면 새로 등록해야 합니다.\n\n진행할까요?')) return;
  }
  try {
    await otpApi('/auth/otp/device', { id: d.id, action, name });
  } catch (e) {
    alert(e.message);
  }
  await refreshOtpPanel();
}

async function otpRekey() {
  const data = await otpOwnerStep('rekey');
  if (data) await otpRegister(data, 'rekey');
  await refreshOtpPanel();
}

$('#otpAdd').onclick = async () => {
  const data = await otpOwnerStep('add');
  if (data) await otpRegister(data, 'add');
  await refreshOtpPanel();
};
$('#otpOff').onclick = async () => {
  const r = await otpOwnerStep('off');
  await refreshOtpPanel();
  if (r) alert('2단계 인증을 전체 해제했습니다. 이제 비밀번호만으로 로그인합니다.');
};
$('#otpClose').onclick = () => $('#otpDlg').close();
$('#otpDlg').addEventListener('mousedown', (ev) => { if (ev.target === ev.currentTarget) ev.currentTarget.close(); });

// ── 시작 ──
function init() {
  renderSide();
  // 모바일 — 상단 바 맨 앞에 메뉴(☰) 버튼, 드로어 바탕 (데스크톱에선 CSS 로 숨김)
  const bar = document.querySelector('.topbar');
  if (bar) {
    // 고정 바 높이 → --tb (그 아래에 붙는 요소들이 씀). 폰에서 버튼이 다음 줄로 가면 높이가 바뀐다
    const setTb = () => document.documentElement.style.setProperty('--tb', bar.offsetHeight + 'px');
    window.addEventListener('resize', setTb);
    if (window.ResizeObserver) new ResizeObserver(setTb).observe(bar);
    requestAnimationFrame(setTb); setTb();
    const nb = el('button', 'nav-btn');
    nb.type = 'button';
    nb.title = '메뉴';
    nb.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M3 12h18M3 18h18"/></svg>';
    nb.onclick = () => document.body.classList.toggle('nav-open');
    bar.prepend(nb);
    const bd = el('div', 'nav-bd');
    bd.onclick = () => document.body.classList.remove('nav-open');
    document.body.append(bd);
  }
  const b = $('#btnOtp');
  if (b) b.onclick = async () => {
    await otpStatus(); // 다른 창에서 바뀌었을 수 있으니 누를 때마다 새로 읽는다
    if (otp.enabled) return openOtpPanel();
    otpFirst();
  };
  const lo = $('#btnLogout');
  if (lo) lo.onclick = () => { if (!busyCheck()) location.href = '/logout'; };
  otpStatus();
}
init();
