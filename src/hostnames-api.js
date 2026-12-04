// Cloudflare 관리자 툴킷 (cloudflare-admin-toolkit)
// MIT + Commons Clause 라이선스 (판매 금지)
// Copyright (c) 2026 Dongmin Kim
// Custom Hostnames — 유료 플랜 존(SaaS 존)에 다른 도메인을 Custom Hostname 으로 붙인다
//
// 도메인 하나 진행 (step — 여러 번 불러도 결과가 같다):
//   1. @ · www · m 중 레코드가 있는 이름 → SaaS 존에 Custom Hostname 등록 (인증 방식 TXT)
//   2. Cloudflare 가 준 인증 TXT(_cf-custom-hostname · _acme-challenge)를 그 도메인 존에 넣기
//   3. Hostname · 인증서가 둘 다 Active 가 된 이름만 레코드를 CNAME <대상>(DNS only)로 바꾸기
//      (Active 전에 바꾸면 인증서가 없어 HTTPS 오류)
//      예외 — 이미 Cloudflare 를 타는 이름(다른 SaaS 존 · 프록시)은 TXT 로 Active 가 안 되고
//      "CNAME 먼저" 오류가 난다. 인증서가 Active 면 그때 CNAME 을 먼저 바꾼다 (그 뒤 Hostname 이 Active)
//   4. 전환이 끝난 이름(Hostname · 인증서 Active + CNAME)은 인증 TXT 를 지운다
//      (Active 뒤엔 소유 확인 TXT 불필요, 인증서 갱신은 CNAME 으로 HTTP 자동 인증 — Cloudflare 문서)
// 되돌리기: 레코드를 원래대로(변경 이력에 남긴 값) → 인증 TXT · Custom Hostname 삭제
//
// Pages — CNAME 이 *.pages.dev 인 이름은 건드리지 않는다 (origin 서버에 사이트가 없다.
//   Custom origin 으로 pages.dev 를 주면 522 — 2026-11-05 시험)
//
// 이름 — 기본은 @ · www · m. 도메인마다 연결할 이름을 골라 둘 수 있다 (서브도메인만 연결하는 도메인)
//   저장: store 'chost:pick' = { zoneId: ['pk', 'tour', …] }. 없으면 기본
// 빈 도메인 — A · AAAA · CNAME 이 하나도 없으면 @ · www 를 대상으로. 연결 버튼을 누르면 등록 후 CNAME 을 바로 새로 만든다
//   (끊길 사이트가 없어 Active 를 기다리지 않음). 되돌리기는 그 CNAME 을 지운다
//
// 서버 — 설정 › Custom Hostnames › 서버 목록. 기본 서버 = Fallback origin 그대로 (다른 서버였던 것은 Custom origin 을 기본 서버 주소로)
//        나머지 서버: Custom origin 을 그 서버 주소로. 이미 연결된 도메인은 서버만 바꾼다
//
// 필요한 권한: 도메인 토큰에 Zone · SSL and Certificates · Edit (Custom Hostname), DNS · Edit 는 이미 있음

import { pool, nowStamp, toAscii, shortName } from './core.js';
import { parseServers } from './settings.js';

export const HOST_NAMES = ['@', 'www', 'm'];
const EMPTY_NAMES = ['@', 'www']; // 빈 도메인에 새로 만들 이름
const FREE = 100;     // Free · Pro · Business 플랜에 포함된 개수
const PRICE = 0.1;    // 넘는 1개당 월 $
const PRO = { monthly: 25, annual: 20 }; // Pro 플랜 월 $ — 월 결제 · 연 결제 (cloudflare.com/plans, 2026-11 확인)
const FX_URL = 'https://open.er-api.com/v6/latest/USD';
const ADDR = ['A', 'AAAA', 'CNAME'];
const PAGES = /\.pages\.dev$/;
const REDIRECT_IP = '192.0.2.1'; // Bulk Redirects 용 (서버 없이 Cloudflare 가 리다이렉트) — 연결 대상 아님
const PICK_KEY = 'chost:pick';
const PICK_NAME = /^(@|[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*)$/;

const rid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
// 한글 도메인 — zone 이름은 한글로, 레코드 이름은 punycode 로 온다 → 이름은 punycode 로 맞춘다
const fqdn = (n, zone) => (n === '@' ? toAscii(zone) : n + '.' + toAscii(zone));
const lc = (s) => String(s || '').toLowerCase().replace(/\.$/, '');
const unq = (s) => String(s || '').replace(/^"+|"+$/g, ''); // TXT 내용은 따옴표로 올 때가 있다
const slimRec = (r) => ({ id: r.id, type: r.type, content: r.content, proxied: !!r.proxied, ttl: r.ttl });
const errText = (e) => String((e && e.message) || e);
const SSL_WORD = { initializing: '준비', pending_validation: 'TXT 확인', pending_issuance: '발급 중', pending_deployment: '배포 중', active: 'Active' };
// 서버 — 설정 › Custom Hostnames › 서버 (saasServers). 키 → 화면 이름은 요청마다 설정에서 만든다
const WAIT_WARN_MS = 10 * 60 * 1000; // 인증서 TXT 가 이만큼 안 나오면 경고

// Custom Hostname 이 요구하는 TXT — 소유 확인 1개 + 인증서 발급용 1~2개
function neededTxt(h) {
  const out = [];
  const add = (name, value) => {
    if (!name || !value) return;
    if (!out.some((t) => lc(t.name) === lc(name) && t.value === value)) out.push({ name: lc(name), value });
  };
  const ov = h.ownership_verification;
  if (ov && ov.type === 'txt') add(ov.name, ov.value);
  const s = h.ssl || {};
  for (const v of s.validation_records || []) add(v.txt_name, v.txt_value);
  add(s.txt_name, s.txt_value);
  return out;
}

function slimHost(h) {
  const s = h.ssl || {};
  const cert = (s.certificates || [])[0] || {};
  return {
    id: h.id,
    hostname: lc(h.hostname),
    status: h.status || null,             // pending | active | …
    ssl: s.status || null,                // initializing | pending_validation | active | …
    expires: s.expires_on || cert.expires_on || null,
    created: h.created_at || null,
    origin: lc(h.custom_origin_server) || null, // 없으면 Fallback origin
    txt: neededTxt(h).map((t) => t.name + '	' + t.value), // 화면이 '이 TXT 를 넣었는지' 비교하는 키
    errors: (h.verification_errors || []).concat((s.validation_errors || []).map((x) => x.message)).filter(Boolean),
  };
}
const isActive = (h) => !!h && h.status === 'active' && h.ssl === 'active';
// Cloudflare 가 "CNAME 을 SaaS 존으로 먼저" 라고 한 이름 + 인증서는 이미 Active
const NEED_CNAME = /CNAME to this zone|DNS target needs to point/i;
const cnameFirst = (h) => !!h && h.status !== 'active' && h.ssl === 'active' && (h.errors || []).some((e) => NEED_CNAME.test(e));
// 인증서 발급용 TXT 값을 Cloudflare 가 줬는지
const hasCertTxt = (h) => { const s = (h && h.ssl) || {}; return (s.validation_records || []).some((v) => v.txt_name && v.txt_value) || !!(s.txt_name && s.txt_value); };
// 존의 TXT 키 중 이 이름의 인증용(_cf-custom-hostname · _acme-challenge)만
const txtFor = (keys, host) => keys.filter((k) => k.startsWith('_cf-custom-hostname.' + host + '	') || k.startsWith('_acme-challenge.' + host + '	'));

export function createHostnamesApi({ cf, store, data, config, appendLog, getCache, putCacheEntries }) {
  // 무료 Workers 는 요청 한 번에 바깥 호출 50번까지 (2026-11-27 Too many subrequests) — 40번에서 멈추고 나머지는 다음 요청에.
  // 남긴 10번은 429 재시도 · 레코드 되살리기 몫. 이 객체는 요청마다 새로 만들어지므로 횟수도 요청마다 0 부터
  const CALL_LIMIT = 40;
  let used = 0;
  const left = () => CALL_LIMIT - used;
  const call = (path, opts) => {
    if (used >= CALL_LIMIT) { const e = new Error('Cloudflare 호출 한도 — 다음 요청에서 이어서'); e.budget = true; return Promise.reject(e); }
    used++;
    return cf.call(path, opts);
  };
  const listRecords = async (zid) => { const r = await cf.listRecords(zid); used += Math.max(1, Math.ceil(r.length / 100)); return r; };
  const zoneName = lc(config.saasZone);
  const target = lc(config.saasTarget);
  const servers = parseServers(config.saasServers).filter((s) => s && s.id && s.origin);
  const origins = Object.fromEntries(servers.map((s) => [s.id, lc(s.origin)]));
  const SERVERS = Object.fromEntries(servers.map((s) => [s.id, s.name]));
  const fbId = (servers.find((s) => s.fallback) || {}).id || '';
  const blocked = new Set(servers.filter((s) => s.blocked).map((s) => s.id));
  // Hostname 이 지금 보내는 서버 — Custom origin 이 없으면 기본 서버(Fallback)
  const serverOf = (h) => {
    const o = lc(h && h.custom_origin_server);
    if (!o || o === origins[fbId]) return fbId;
    return Object.keys(origins).find((k) => origins[k] === o) || o;
  };
  const ttlMs = (config.cacheTtlMinutes || 10) * 60 * 1000;

  // 이 존의 연결 대상 이름 레코드 (A · AAAA · CNAME 만) — list: 고른 이름, 없으면 @ · www · m
  // 빈 도메인(A · AAAA · CNAME 이 하나도 없음) — @ · www 를 레코드 없이(fresh) 내준다. 연결 버튼을 누르면 CNAME 을 새로 만든다
  function namesOf(zone, records, list) {
    const out = [];
    const txt = records.filter((r) => r.type === 'TXT').map((r) => lc(r.name) + '	' + unq(r.content));
    const empty = !records.some((r) => ADDR.includes(r.type));
    for (const n of empty ? EMPTY_NAMES : list || HOST_NAMES) {
      const host = fqdn(n, zone);
      if (empty) { out.push({ name: n, host, recs: [], switched: false, txt: txtFor(txt, host), pages: false, fresh: true }); continue; }
      const recs = records.filter((r) => lc(r.name) === host && ADDR.includes(r.type)).map(slimRec);
      if (!recs.length) continue;
      const switched = recs.length === 1 && recs[0].type === 'CNAME' && lc(recs[0].content) === target;
      const pages = recs.length === 1 && recs[0].type === 'CNAME' && PAGES.test(lc(recs[0].content));
      out.push({ name: n, host, recs, switched, txt: txtFor(txt, host), pages });
    }
    return out;
  }

  // 도메인별로 고른 이름
  const getPicks = () => store.get(PICK_KEY, {}).then((v) => v || {});
  const listOf = (picks, zid) => (picks[zid] && picks[zid].length ? picks[zid] : HOST_NAMES);

  // 이름 고르기 화면 — 이 존의 A · AAAA · CNAME 이름 전부
  function candidates(zone, records) {
    const by = new Map();
    for (const r of records) {
      if (!ADDR.includes(r.type)) continue;
      const name = shortName(lc(r.name), zone);
      if (name.includes('*')) continue; // 와일드카드는 빼둔다
      if (!by.has(name)) by.set(name, []);
      by.get(name).push(r);
    }
    return [...by.entries()].map(([name, recs]) => ({
      name,
      recs: recs.map((r) => r.type + ' ' + r.content + (r.proxied ? ' (proxied)' : '')),
      redirect: recs.some((r) => r.content === REDIRECT_IP),
      pages: recs.length === 1 && recs[0].type === 'CNAME' && PAGES.test(lc(recs[0].content)),
      switched: recs.length === 1 && recs[0].type === 'CNAME' && lc(recs[0].content) === target,
    })).sort((a, b) => (a.name === '@' ? -1 : b.name === '@' ? 1 : a.name.localeCompare(b.name)));
  }

  async function saasId() {
    const j = await call('/zones?name=' + encodeURIComponent(zoneName));
    const z = (j.result || [])[0];
    if (!z) throw new Error('SaaS 존 ' + zoneName + ' 을 찾지 못했습니다 (설정 메뉴 확인)');
    return z.id;
  }

  async function listHosts(sid) {
    let page = 1, out = [];
    for (;;) {
      const j = await call('/zones/' + sid + '/custom_hostnames?per_page=50&page=' + page);
      out = out.concat(j.result || []);
      const info = j.result_info;
      if (!info || page >= info.total_pages) break;
      page++;
    }
    return out;
  }

  async function findHost(sid, host) {
    const j = await call('/zones/' + sid + '/custom_hostnames?hostname=' + encodeURIComponent(host));
    return (j.result || []).find((h) => lc(h.hostname) === host) || null;
  }

  const addRecord = (zid, rec) => call('/zones/' + zid + '/dns_records', { method: 'POST', body: rec }).then((j) => j.result);
  const delRecord = (zid, id) => call('/zones/' + zid + '/dns_records/' + id, { method: 'DELETE' });
  const rawAdd = (zid, rec) => cf.call('/zones/' + zid + '/dns_records', { method: 'POST', body: rec }).then((j) => j.result); // 한도 밖 — 되살리기 전용
  // 레코드 바꾸기에 드는 최대 호출 수 (지우기 + 고치기 + 새로 만들기) — 이만큼 안 남았으면 시작하지 않는다
  const replaceCost = (cur, next) => cur.length + next.length + 1;

  // 이름 하나의 레코드를 next[] 로 바꾼다. 첫 레코드는 그 자리에서 고치고(PATCH) 나머지는 지우거나 새로 만든다.
  // CNAME 은 같은 이름의 A · AAAA 와 같이 둘 수 없으므로 지울 것을 먼저 지운다.
  // 타입을 바꾸는 PATCH 가 거절되면 지우고 새로 만든다. 중간에 실패하면 원래 레코드를 다시 만든다.
  async function replaceRecords(zid, host, cur, next) {
    // 빈 이름에 새로 만들기 (빈 도메인) — 중간에 실패하면 만든 것을 지운다
    if (!cur.length) {
      const made = [];
      try { for (const n of next) made.push(await addRecord(zid, Object.assign({ name: host }, n))); }
      catch (e) { for (const r of made) await delRecord(zid, r.id).catch(() => {}); throw e; }
      return;
    }
    // 원래 없던 이름 되돌리기 — 지우기만
    if (!next.length) { for (const r of cur) await delRecord(zid, r.id); return; }
    const [first, ...rest] = cur;
    for (const r of rest) await delRecord(zid, r.id);
    try {
      const body = Object.assign({ name: host }, next[0]);
      try {
        await call('/zones/' + zid + '/dns_records/' + first.id, { method: 'PATCH', body });
      } catch (e) {
        await delRecord(zid, first.id);
        try { await addRecord(zid, body); }
        catch (e2) { await rawAdd(zid, Object.assign({ name: host }, keep(first))).catch(() => {}); throw e2; }
      }
      for (const n of next.slice(1)) await addRecord(zid, Object.assign({ name: host }, n));
    } catch (e) {
      for (const r of rest) await rawAdd(zid, Object.assign({ name: host }, keep(r))).catch(() => {});
      throw e;
    }
  }
  const keep = (r) => ({ type: r.type, content: r.content, proxied: !!r.proxied, ttl: r.ttl || 1 });

  // ── 도메인 하나 진행 ─────────────────────────────────────
  // server: 서버 키 | null(서버는 그대로 — 자동 진행)
  async function step(sid, z, server) {
    const records = await listRecords(z.id);
    const all = namesOf(z.name, records, listOf(await getPicks(), z.id));
    const names = all.filter((x) => !x.pages); // Pages 이름은 건드리지 않는다
    // events — 화면 콘솔에 찍을 줄 (순서대로). waits 는 오류가 아니라 기다리는 중
    const res = { zone: z.name, zoneId: z.id, names: [], created: 0, txtAdded: 0, txtRemoved: 0, switchedNow: 0, moved: 0, errors: [], events: [] };
    const ev = (t) => res.events.push(t);
    const fail = (what, e) => { if (e && e.budget) res.more = true; else res.errors.push(what + errText(e)); };
    const short = (host) => (host === toAscii(z.name) ? '@' : host.slice(0, -(toAscii(z.name).length + 1)));
    const pagesNames = all.filter((x) => x.pages).map((x) => ({ name: x.name, host: x.host, recs: x.recs, switched: false, txt: x.txt, pages: true, hostInfo: null }));
    if (!names.length) { res.names = pagesNames; return res; }

    // 이름이 많으면 목록 한 번(50개씩)으로 — 이름마다 조회하면 이름 수만큼 호출
    let hosts;
    if (names.length > 3) {
      const byName = new Map((await listHosts(sid)).map((h) => [lc(h.hostname), h]));
      hosts = names.map((x) => byName.get(x.host) || null);
    } else hosts = await Promise.all(names.map((x) => findHost(sid, x.host)));
    // 새로 등록 — z.add 가 있으면 그 이름만(화면에서 이름으로 고른 것), 없으면 빠진 이름 전부(도메인째 고른 것).
    // 자동 진행은 add: [] — 등록하지 않고 인증 · CNAME 만
    const addSet = Array.isArray(z.add) ? new Set(z.add.map((s) => lc(String(s)))) : null;
    const created = [];
    for (let i = 0; i < names.length; i++) {
      if (hosts[i]) continue;
      if (addSet && !addSet.has(lc(names[i].name))) continue;
      try {
        const body = { hostname: names[i].host, ssl: { method: 'txt', type: 'dv' } };
        if (server && server !== fbId) body.custom_origin_server = origins[server];
        const j = await call('/zones/' + sid + '/custom_hostnames', { method: 'POST', body });
        hosts[i] = j.result;
        created.push({ id: j.result.id, hostname: names[i].host });
      } catch (e) {
        fail(names[i].host + ' 등록 — ', e);
      }
    }
    if (created.length) ev('등록 — ' + created.map((c) => short(c.hostname)).join(' · ') + (server ? ' (' + SERVERS[server] + ')' : ''));

    // 이미 있던 Hostname — 화면에서 고른 이름(z.move)만 서버를 바꾼다. 고르지 않은 이름은 지금 서버 그대로
    // (도메인 단위로 바꾸면 서버가 섞인 도메인이 한쪽으로 다 바뀌므로)
    const moved = [];
    const moveSet = new Set((Array.isArray(z.move) ? z.move : []).map((s) => lc(String(s))));
    if (server && moveSet.size) {
      for (let i = 0; i < names.length; i++) {
        const h = hosts[i];
        if (!moveSet.has(lc(names[i].name))) continue;
        if (!h || created.some((c) => c.id === h.id) || serverOf(h) === server) continue;
        try {
          hosts[i] = (await call('/zones/' + sid + '/custom_hostnames/' + h.id, {
            method: 'PATCH', body: { custom_origin_server: origins[server] },
          })).result || h;
          moved.push(names[i].host);
        } catch (e) { fail(names[i].host + ' 서버 변경 — ', e); }
      }
    }
    if (moved.length) ev('서버 변경 → ' + SERVERS[server] + ' — ' + moved.map(short).join(' · '));

    // 인증서 TXT 값이 없으면 — 단건 조회, 그래도 없으면 인증을 다시 시작한다(같은 Hostname 에 10분에 한 번)
    for (let i = 0; i < names.length; i++) {
      const h = hosts[i];
      if (!h || (h.ssl && h.ssl.status === 'active') || hasCertTxt(h)) continue;
      try { hosts[i] = (await call('/zones/' + sid + '/custom_hostnames/' + h.id)).result || h; } catch (e) { /* 아래에서 다시 */ }
      if (hasCertTxt(hosts[i])) continue;
      const key = 'chost:retry:' + h.id;
      const last = Number(await store.get(key, 0)) || 0;
      if (left() > 0 && Date.now() - last > 10 * 60 * 1000) {
        await store.put(key, Date.now());
        try {
          hosts[i] = (await call('/zones/' + sid + '/custom_hostnames/' + h.id, {
            method: 'PATCH', body: { ssl: { method: 'txt', type: 'dv' } },
          })).result || hosts[i];
        } catch (e) { fail(names[i].host + ' 인증 다시 시작 — ', e); }
      }
      if (!hasCertTxt(hosts[i])) {
        const st = (hosts[i].ssl || {}).status;
        const age = hosts[i].created_at ? Date.now() - Date.parse(hosts[i].created_at) : 0;
        ev(short(names[i].host) + '  인증서 TXT 기다리는 중 (' + (SSL_WORD[st] || st || '없음') + ')' +
          (age > WAIT_WARN_MS ? ' — ' + Math.floor(age / 60000) + '분째 안 나옴' : ''));
      }
    }

    // 인증 TXT — 존에 없는 것만 넣는다
    const have = new Set(records.filter((r) => r.type === 'TXT').map((r) => lc(r.name) + '\t' + unq(r.content)));
    const txtAdded = [];
    for (let i = 0; i < hosts.length; i++) {
      const h = hosts[i];
      if (!h || (names[i].switched && isActive(slimHost(h)))) continue;
      for (const t of neededTxt(h)) {
        const key = t.name + '\t' + t.value;
        if (have.has(key)) continue;
        try {
          const r = await addRecord(z.id, { type: 'TXT', name: t.name, content: t.value, ttl: 1 });
          have.add(key);
          txtAdded.push({ id: r.id, name: t.name, kind: t.name.startsWith('_acme-challenge.') ? 'cert' : 'own' });
        } catch (e) {
          fail(t.name + ' TXT — ', e);
        }
      }
    }

    for (const [kind, word] of [['own', '소유 확인'], ['cert', '인증서']]) {
      const n = txtAdded.filter((t) => t.kind === kind).length;
      if (n) ev(word + ' TXT ' + n + '개 추가');
    }

    // Active 가 된 이름만 CNAME 으로
    const switched = [];
    for (let i = 0; i < names.length; i++) {
      const x = names[i];
      const h = hosts[i] ? slimHost(hosts[i]) : null;
      // 빈 도메인에 새로 만드는 이름은 끊길 사이트가 없으니 등록되면 바로 CNAME
      const ready = !x.switched && (isActive(h) || cnameFirst(h) || (x.fresh && !!h));
      if (ready && left() < replaceCost(x.recs, [1])) res.more = true;
      else if (ready) {
        try {
          await replaceRecords(z.id, x.host, x.recs, [{ type: 'CNAME', content: target, proxied: false, ttl: 1 }]);
          switched.push({ name: x.name, host: x.host, orig: x.recs.map(keep) });
          x.switched = true; x.fresh = false;
          x.recs = [{ type: 'CNAME', content: target, proxied: false, ttl: 1 }];
        } catch (e) {
          fail(x.host + ' CNAME 전환 — ', e);
        }
      }
      res.names.push({ name: x.name, host: x.host, recs: x.recs, switched: x.switched, txt: txtFor([...have], x.host), hostInfo: h, fresh: !!x.fresh });
    }

    // 끝난 이름 — 인증 TXT 지우기 (이 이름의 _acme-challenge · _cf-custom-hostname 전부, 다른 TXT 는 그대로)
    const txtRecs = records.filter((r) => r.type === 'TXT').map((r) => ({ id: r.id, name: lc(r.name), value: unq(r.content) }))
      .concat(txtAdded.map((t) => ({ id: t.id, name: t.name, value: null })));
    const cleaned = [];
    for (let i = 0; i < names.length; i++) {
      const x = names[i];
      if (!x.switched || !isActive(hosts[i] ? slimHost(hosts[i]) : null)) continue;
      for (const r of txtRecs.filter((r) => r.name === '_acme-challenge.' + x.host || r.name === '_cf-custom-hostname.' + x.host)) {
        try {
          await delRecord(z.id, r.id);
          cleaned.push(r.name);
          for (const k of [...have]) if (k.startsWith(r.name + '\t') && (r.value === null || k === r.name + '\t' + r.value)) have.delete(k);
        } catch (e) { fail(r.name + ' TXT 삭제 — ', e); }
      }
    }
    if (cleaned.length) for (const n of res.names) n.txt = txtFor([...have], n.host);

    if (switched.length) {
      const early = switched.filter((x) => !isActive(slimHost(hosts[names.findIndex((n) => n.host === x.host)])));
      const made = switched.filter((x) => !x.orig.length), changed = switched.filter((x) => x.orig.length);
      if (made.length) ev(made.map((x) => x.name).join(' · ') + ' → CNAME 새로 만듦 (빈 도메인)');
      if (changed.length) ev(changed.map((x) => x.name).join(' · ') + ' → CNAME 전환 완료' + (early.some((x) => x.orig.length) ? ' (Cloudflare 요청 — CNAME 먼저, Hostname Active 기다림)' : ''));
    }
    if (cleaned.length) ev('인증 끝 — 인증 TXT ' + cleaned.length + '개 삭제');
    if (res.more) ev('Cloudflare 호출 한도(요청 한 번에 50번)까지 해서 여기서 끊음 — 나머지는 바로 이어서');
    for (const e of res.errors) ev('오류 — ' + e);

    const log = [];
    if (created.length || txtAdded.length) {
      log.push({
        id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'chost-add',
        label: 'Custom Hostname 등록 — ' + (created.length ? created.map((c) => c.hostname).join(' · ') : '(이미 있음)') +
          (txtAdded.length ? ' · 인증 TXT ' + txtAdded.length + '개' : ''),
        hosts: created, txt: txtAdded,
      });
    }
    if (cleaned.length) {
      log.push({
        id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'chost-txtclean',
        label: 'Custom Hostname 인증 끝 — 인증 TXT ' + cleaned.length + '개 삭제 (' + [...new Set(cleaned)].join(' · ') + ')',
        reverted: false,
      });
    }
    if (moved.length) {
      log.push({
        id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'chost-origin',
        label: moved.join(' · ') + ' → 서버 ' + SERVERS[server] + ' (Custom origin ' + origins[server] + ')',
        reverted: false,
      });
    }
    if (switched.length) {
      log.push({
        id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'chost-switch',
        label: switched.map((s) => s.name).join(' · ') + ' → CNAME ' + target + ' (DNS only) — 원래 ' +
          switched.map((s) => s.orig.length ? s.orig.map((r) => r.type + ' ' + r.content).join(', ') : '없음(새로 만듦)').join(' / '),
        changes: switched, reverted: false,
      });
    }
    await appendLog(log);
    res.created = created.length; res.txtAdded = txtAdded.length; res.txtRemoved = cleaned.length; res.switchedNow = switched.length; res.moved = moved.length;
    res.names = res.names.concat(pagesNames);
    await putCacheEntries({ [z.id]: { hostNames: res.names.map(({ name, host, recs, switched, txt, pages, fresh }) => ({ name, host, recs, switched, txt, pages: !!pages, fresh: !!fresh })), hostAt: Date.now() } });
    return res;
  }

  // ── 도메인 하나 되돌리기 ─────────────────────────────────
  async function revert(sid, z) {
    const records = await listRecords(z.id);
    const list = listOf(await getPicks(), z.id);
    const names = namesOf(z.name, records, list);
    const res = { zone: z.name, zoneId: z.id, restored: 0, removed: 0, txtRemoved: 0, skipped: [], errors: [] };
    const fail = (what, e) => { if (e && e.budget) res.more = true; else res.errors.push(what + errText(e)); };

    // 원래 레코드 — 변경 이력의 CNAME 전환 기록 (최근 것 우선)
    const entries = (await data.readLog(1000)).filter((e) => e.zoneId === z.id && e.action === 'chost-switch' && !e.reverted);
    const orig = {};
    for (const e of entries) for (const c of e.changes || []) if (!orig[c.name]) orig[c.name] = c.orig;

    const restored = [];
    for (const x of names) {
      if (!x.switched) continue;
      if (!orig[x.name]) { res.skipped.push(x.host + ' — 원래 레코드 기록 없음 (손으로 바꾼 것), 그대로 둠'); continue; }
      if (left() < replaceCost(x.recs, orig[x.name])) { res.more = true; continue; }
      try {
        await replaceRecords(z.id, x.host, x.recs, orig[x.name]);
        x.switched = false;
        x.recs = orig[x.name].map(keep); x.fresh = !x.recs.length;
        restored.push({ name: x.name, to: orig[x.name] });
      } catch (e) {
        fail(x.host + ' 복구 — ', e);
      }
    }

    // CNAME 이 남아 있는 이름은 Hostname 을 지우면 사이트가 끊기므로 남긴다
    const keepHost = new Set(names.filter((x) => x.switched).map((x) => x.host));
    const txtRecs = records.filter((r) => r.type === 'TXT');
    const removed = [];
    let txtRemoved = 0;
    for (const n of list) {
      const host = fqdn(n, z.name);
      if (keepHost.has(host)) continue;
      let h;
      if (left() < 4) { res.more = true; break; } // 조회 1 + TXT 지우기 2 + Hostname 지우기 1
      try { h = await findHost(sid, host); } catch (e) { fail(host + ' 조회 — ', e); continue; }
      if (!h) continue;
      for (const t of neededTxt(h)) {
        for (const r of txtRecs.filter((r) => lc(r.name) === t.name && unq(r.content) === t.value)) {
          try { await delRecord(z.id, r.id); txtRemoved++; } catch (e) { fail(t.name + ' TXT 삭제 — ', e); }
        }
      }
      try {
        await call('/zones/' + sid + '/custom_hostnames/' + h.id, { method: 'DELETE' });
        removed.push(host);
      } catch (e) {
        fail(host + ' 삭제 — ', e);
      }
    }

    if (restored.length) for (const e of entries) await data.patchLog(e.id, { reverted: true });
    if (restored.length || removed.length || txtRemoved) {
      await appendLog([{
        id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'chost-revert',
        label: 'Custom Hostname 되돌리기 — ' +
          [restored.length ? restored.map((r) => r.name + ' → ' + (r.to.length ? r.to.map((t) => t.type + ' ' + t.content).join(', ') : '레코드 지움(원래 없음)')).join(' / ') : '',
           removed.length ? 'Hostname ' + removed.length + '개 삭제' : '',
           txtRemoved ? '인증 TXT ' + txtRemoved + '개 삭제' : ''].filter(Boolean).join(' · '),
        reverted: false,
      }]);
    }
    res.restored = restored.length; res.removed = removed.length; res.txtRemoved = txtRemoved;
    await putCacheEntries({ [z.id]: { hostNames: names, hostAt: Date.now() } });
    return res;
  }

  // 원/달러 환율 — 오늘(한국 날짜) 것을 받아 둔다. 못 받으면 예전 값, 그것도 없으면 null (화면은 달러만)
  // 날짜 = 환율이 갱신된 날 (한국 시간). 제공처는 하루 한 번(한국 오전 9시쯤) 갱신
  const kstDate = (ms) => new Date(ms + 9 * 3600 * 1000).toISOString().slice(0, 10);
  async function usdKrw() {
    const c = await store.get('fx:usdkrw', null);
    if (c && (c.date === kstDate(Date.now()) || Date.now() - c.at < 3600 * 1000)) return c; // 오늘 것이거나, 받은 지 1시간 안 됨
    try {
      const r = await fetch(FX_URL, { signal: AbortSignal.timeout(4000) });
      const j = await r.json();
      const rate = j && j.rates && j.rates.KRW;
      if (!rate) throw new Error('no KRW');
      const v = { rate: Math.round(rate), date: kstDate(j.time_last_update_unix * 1000), at: Date.now() };
      await store.put('fx:usdkrw', v);
      return v;
    } catch (e) {
      return c || null;
    }
  }

  return async function handle(method, path, query, body) {
    if (!zoneName || !target) {
      return { status: 200, body: { unset: true, message: '설정 메뉴에서 SaaS 존 · CNAME 대상을 넣으세요.' } };
    }
    if (!servers.length || !fbId) {
      return { status: 200, body: { unset: true, message: '설정 › Custom Hostnames › 서버에서 서버를 넣고 기본 서버를 정하세요.' } };
    }

    // 화면 — 도메인 목록 + 등록된 Custom Hostname + Fallback origin
    if (path === '/api/hostnames' && method === 'GET') {
      const [zones, groups, cache, fx, picks] = await Promise.all([cf.listZones(), store.get('groups', { order: [], map: {} }), getCache(), usdKrw(), getPicks()]);
      const saas = zones.find((z) => z.name === zoneName);
      const out = {
        saasZone: zoneName, target, origins, servers: servers.map(({ id, name, origin, fallback, blocked }) => ({ id, name, origin: lc(origin), fallback: !!fallback, blocked: !!blocked })), pro: PRO, fx, free: FREE, price: PRICE, names: HOST_NAMES, groups,
        maxZonesPerCall: 2,
        pins: String(config.hostPins || '').toLowerCase().split(/[\s,]+/).filter(Boolean), // 목록 맨 위 고정
        zones: zones.filter((z) => z.name !== zoneName).map((z) => {
          const c = cache[z.id] || {};
          return {
            id: z.id, name: z.name, plan: z.plan, group: groups.map[z.name] || null,
            pick: picks[z.id] && picks[z.id].length ? picks[z.id] : null,
            hostNames: c.hostNames || null,
            stale: !c.hostAt || Date.now() - c.hostAt >= ttlMs || (z.name !== toAscii(z.name) && !(c.hostNames || []).length),
          };
        }),
        hosts: [], fallback: null,
      };
      if (!saas) { out.hostError = 'SaaS 존 ' + zoneName + ' 이 이 토큰의 도메인 목록에 없습니다.'; return { status: 200, body: out }; }
      out.saasPlan = saas.plan;
      try { out.hosts = (await listHosts(saas.id)).map(slimHost); }
      catch (e) { out.hostError = errText(e); }
      try {
        const f = (await call('/zones/' + saas.id + '/custom_hostnames/fallback_origin')).result;
        out.fallback = f ? { origin: f.origin, status: f.status } : null;
      } catch (e) { out.fallback = null; }
      return { status: 200, body: out };
    }

    // Custom Hostname 상태만 다시 (자동 진행 중 주기적으로)
    if (path === '/api/hostnames/hosts' && method === 'GET') {
      const sid = await saasId();
      return { status: 200, body: { hosts: (await listHosts(sid)).map(slimHost) } };
    }

    // 도메인별 @ · www · m 레코드 읽기 — 존마다 1회+ 호출. 무료 Workers 호출 50번 한도 안이게 8개까지
    if (path === '/api/hostnames/records' && method === 'POST') {
      const zones = (body.zones || []).slice(0, 8);
      const [outs, picks] = await Promise.all([pool(zones, (z) => listRecords(z.id), config.concurrency), getPicks()]);
      const out = {}, upd = {};
      zones.forEach((z, i) => {
        if (outs[i].ok) {
          out[z.id] = { hostNames: namesOf(z.name, outs[i].value, listOf(picks, z.id)) };
          upd[z.id] = { hostNames: out[z.id].hostNames, hostAt: Date.now() };
        } else {
          out[z.id] = { error: errText(outs[i].error) };
        }
      });
      if (Object.keys(upd).length) await putCacheEntries(upd);
      return { status: 200, body: { records: out } };
    }

    // 이름 고르기 — 후보 목록 (이 존의 A · AAAA · CNAME 이름 전부)
    if (path === '/api/hostnames/pick' && method === 'POST' && body.read) {
      const z = body.zone || {};
      const [records, picks] = await Promise.all([listRecords(z.id), getPicks()]);
      return { status: 200, body: { names: candidates(z.name, records), pick: picks[z.id] || null } };
    }
    // 이름 고르기 — 저장 (빈 목록 = 기본 @ · www · m 으로)
    if (path === '/api/hostnames/pick' && method === 'POST') {
      const z = body.zone || {};
      if (!z.id || !z.name) return { status: 400, body: { error: '도메인이 없습니다.' } };
      const names = [...new Set((body.names || []).map((n) => lc(n)))];
      const bad = names.filter((n) => !PICK_NAME.test(n));
      if (bad.length) return { status: 400, body: { error: '이름이 올바르지 않습니다: ' + bad.join(', ') } };
      const picks = await getPicks();
      if (names.length) picks[z.id] = names; else delete picks[z.id];
      await store.put(PICK_KEY, picks);
      const records = await listRecords(z.id);
      const hostNames = namesOf(z.name, records, listOf(picks, z.id));
      await putCacheEntries({ [z.id]: { hostNames, hostAt: Date.now() } });
      return { status: 200, body: { pick: picks[z.id] || null, hostNames } };
    }

    // 진행 · 되돌리기 — 한 번에 2개 (도메인 하나에 Cloudflare 호출이 최대 20번 가까이 된다)
    if ((path === '/api/hostnames/step' || path === '/api/hostnames/revert') && method === 'POST') {
      const sid = await saasId();
      const zones = (body.zones || []).slice(0, 1);
      const isStep = path.endsWith('/step');
      const server = Object.prototype.hasOwnProperty.call(SERVERS, body.server) ? body.server : null;
      if (server && blocked.has(server)) return { status: 400, body: { error: SERVERS[server] + ' 로는 연결 · 서버 변경을 막아 두었습니다 (설정 › Custom Hostnames › 서버)' } };
      const result = [];
      for (const z of zones) {
        try { result.push(isStep ? await step(sid, z, server) : await revert(sid, z)); }
        catch (e) { result.push({ zone: z.name, zoneId: z.id, fatal: errText(e) }); }
      }
      return { status: 200, body: { result } };
    }

    return { status: 404, body: { error: 'Not found' } };
  };
}
