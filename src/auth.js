// Cloudflare 관리자 툴킷 (cloudflare-admin-toolkit)
// MIT + Commons Clause 라이선스 (판매 금지)
// Copyright (c) 2026 Dongmin Kim
// 비밀번호 인증 (Workers 용)
//
// 비밀번호 = <접두어> + '!' + 오늘 날짜(일, 2자리, KST)
//   예) 접두어가 root 이고 오늘이 22일이면  root!22
//
// 접두어는 소스에 두지 않고 시크릿(PASSWORD_PREFIX)으로 받는다.
// 통과하면 HMAC 서명 쿠키를 주고, 이후 요청은 쿠키만 확인한다.
// 구글 OTP 를 등록했으면 로그인 때 6자리 코드도 받는다 (totp.js).

const COOKIE = 'bdm_session';
const SESSION_HOURS = 12;

// KST 기준 오늘 날짜(일) 두 자리
export function todaySuffix(now) {
  const kst = new Date((now || Date.now()) + 9 * 60 * 60 * 1000);
  return String(kst.getUTCDate()).padStart(2, '0');
}

export function expectedPassword(prefix, now) {
  return prefix + '!' + todaySuffix(now);
}

// 길이/내용이 새어나가지 않도록 상수 시간 비교
function safeEqual(a, b) {
  const enc = new TextEncoder();
  const x = enc.encode(a);
  const y = enc.encode(b);
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0;
}

const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  return b64url(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(msg)));
}

// 세션 = 만료.epoch.OTP주인.gen.서명
//   epoch — OTP 를 처음 켜거나 전체 해제할 때 올라가는 숫자. 값이 다르면 무효
//   dev   — 어느 사람의 OTP 로 들어왔는지 (비밀번호만이면 '-')
//   gen   — 그 사람을 사용중지하거나 휴대폰을 바꾸면 올라가는 숫자. 값이 다르면 무효
export async function makeSession(secret, epoch, dev, gen) {
  const exp = Date.now() + SESSION_HOURS * 60 * 60 * 1000;
  const payload = [exp, epoch || 0, dev || '-', gen || 0].join('.');
  return payload + '.' + (await hmac(secret, payload));
}

// 서명과 만료만 확인해서 내용을 돌려준다. epoch·dev·gen 비교는 부르는 쪽(worker)이 한다.
// 예전 형식(만료.epoch)은 dev '-' 로 읽는다.
export async function parseSession(secret, token) {
  if (!token) return null;
  const i = token.lastIndexOf('.');
  if (i < 1) return null;
  const payload = token.slice(0, i);
  const sig = token.slice(i + 1);
  if (!safeEqual(sig, await hmac(secret, payload))) return null;
  const [exp, epoch, dev, gen] = payload.split('.');
  if (!Number.isFinite(Number(exp)) || Date.now() >= Number(exp)) return null;
  return { epoch: Number(epoch || 0), dev: dev || '-', gen: Number(gen || 0) };
}

export function readCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return null;
}

export function sessionCookie(value) {
  return COOKIE + '=' + value +
    '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + SESSION_HOURS * 3600;
}

export const clearCookie = () => COOKIE + '=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
export const COOKIE_NAME = COOKIE;
export { safeEqual };

// ── 로그인 화면 ────────────────────────────────────────────
export function loginPage(message, otpOn) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect x='2' y='9' width='17' height='13' fill='%236b6b6b'/%3E%3Crect x='6' y='2' width='16' height='13' fill='%23f6821f'/%3E%3C/svg%3E">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cloudflare Admin Toolkit</title>
<style>
  :root { --bg:#f5f5f5; --panel:#fff; --line:#d9d9d9; --text:#313131; --dim:#6b6b6b;
          --orange:#f6821f; --blue:#0051c3; --red:#bd2527; --redbg:#fbeaea; --yellow:#b8860b; }
  @media (prefers-color-scheme: dark) { :root {
    --bg:#1d1d1d; --panel:#262626; --line:#3a3a3a; --text:#e3e3e3; --dim:#a5a5a5;
    --blue:#6ba4ff; --red:#f06a6c; --redbg:#301718; --yellow:#f5c518; } }
  *{box-sizing:border-box} html,body{height:100%}
  body{margin:0;background:var(--bg);color:var(--text);display:flex;flex-direction:column;align-items:center;
       justify-content:center;font:400 15px/1.6 -apple-system,"Segoe UI","Malgun Gothic",sans-serif}
  form{background:var(--panel);border:1px solid var(--line);padding:28px;width:340px;max-width:92vw}
  .logo{display:flex;align-items:center;gap:9px;font-weight:600;font-size:16px;margin-bottom:20px}
  label{display:block;font-size:12.5px;font-weight:600;color:var(--dim);
        letter-spacing:.03em;margin-bottom:6px}
  input{width:100%;height:38px;padding:0 11px;font:inherit;color:var(--text);
        background:var(--bg);border:1px solid var(--line);border-radius:0}
  input:focus{outline:2px solid var(--blue);outline-offset:1px}
  button{width:100%;height:38px;margin-top:14px;font:inherit;font-weight:600;
         background:var(--blue);color:#fff;border:none;border-radius:0;cursor:pointer}
  .err{background:var(--redbg);color:var(--red);padding:9px 11px;margin-bottom:14px;font-size:14px}
  .by{display:flex;align-items:center;gap:5px;margin-top:14px;font-size:13px;color:var(--dim)}
  .by a{display:inline-flex;align-items:center;gap:6px;color:var(--text);text-decoration:none}
  .by a:hover{color:var(--yellow)} .by a.me{color:var(--yellow)} .by a.me:hover{color:var(--text)} .by svg{fill:currentColor}
</style></head><body>
<form method="POST" action="/login">
  <div class="logo">
    <svg width="24" height="24" viewBox="0 0 24 24"><rect x="2" y="9" width="17" height="13" fill="#6b6b6b"/><rect x="6" y="2" width="16" height="13" fill="#f6821f"/></svg>
    Cloudflare Admin Toolkit
  </div>
  ${message ? '<div class="err">' + message + '</div>' : ''}
  <label for="p">PASSWORD</label>
  <input id="p" name="password" type="password" autocomplete="current-password" autofocus>
  ${otpOn ? `<label for="o" style="margin-top:14px">2FA CODE</label>
  <input id="o" name="otp" autocomplete="one-time-code" maxlength="10" placeholder="6 digits, or a recovery code">` : ''}
  <button type="submit">Sign in</button>
</form>
<div class="by"><a href="https://github.com/real21c/cloudflare-admin-toolkit" target="_blank" rel="noopener"><svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z"/></svg>cloudflare-admin-toolkit</a> by <a class="me" href="https://real21c.github.io" target="_blank" rel="noopener">real21c</a></div>
</body></html>`;
}
