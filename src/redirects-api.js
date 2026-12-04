// Cloudflare 관리자 툴킷 (cloudflare-admin-toolkit)
// MIT + Commons Clause 라이선스 (판매 금지)
// Copyright (c) 2026 Dongmin Kim
// Bulk Redirects — 계정의 리다이렉트 목록(Bulk Redirect List)을 도착 도메인별 트리로 보고 고친다
//
// 목록 항목 = 출발(source_url) → 도착(target_url) + 상태 코드 + 옵션 4개 + 메모
// 규칙(Bulk Redirect Rule)은 읽기만 한다 — 목록이 켜진 규칙에 묶여 있는지 화면에 표시
//
// 추가할 때 같이 하는 것:
//   - 출발 도메인이 이 계정 Cloudflare 에 없으면 존을 새로 추가 (Free · DNS 자동 가져오기 끔) → 네임서버 2개를 알려 줌
//   - 출발 이름에 레코드가 없으면 A 192.0.2.1 (proxied) — 리다이렉트는 Cloudflare 프록시를 타야 동작한다.
//     서브도메인 포함이면 www 도 같이. 이미 있는 레코드는 건드리지 않는다
// 삭제할 때: 그 이름의 A 192.0.2.1 레코드도 지울지 고를 수 있다 (다른 레코드는 안 건드림)
//
// 목록 쓰기는 Cloudflare 가 비동기로 처리한다 (operation_id) — 끝날 때까지 잠깐 기다린다
// 고치기는 항목 하나만 바꾸는 API 가 없어서 목록 전체를 다시 넣는다 (PUT — 한 번에 바뀌어 빈 틈이 없음)
//
// 필요한 토큰 권한: Account · Account Filter Lists · Edit (목록), Account · Account Rulesets · Read (규칙 표시, 없어도 됨)
//                  Zone · Zone · Edit (존 추가), Zone · DNS · Edit (레코드)

import { nowStamp, toAscii } from './core.js';

export const REDIRECT_IP = '192.0.2.1';
const STATUS = [301, 302, 307, 308];
const ADDR = ['A', 'AAAA', 'CNAME'];
// 2단계 국가 도메인 (a.co.kr 의 co.kr) — 존 이름을 정할 때
const SLD = new Set(['co', 'or', 'go', 'ac', 'ne', 're', 'pe', 'ms', 'hs', 'es', 'sc', 'kg', 'mil', 'com', 'net', 'org', 'edu', 'gov']);
const rid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const lc = (s) => String(s || '').trim().toLowerCase().replace(/\.$/, '');
const srcKey = (u) => { const t = String(u || '').trim(); const i = t.indexOf('/'); const h = (i === -1 ? t : t.slice(0, i)).toLowerCase(); const pth = i === -1 ? '/' : t.slice(i); return (h + pth).replace(/\/$/, ''); };
const hostOfUrl = (u) => lc(String(u || '').split('/')[0]);
const errText = (e) => String((e && e.message) || e);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 권한이 없을 때 Cloudflare 오류 → 알아볼 수 있는 말
function permText(e, what) {
  const s = errText(e);
  if ((e && (e.status === 403 || e.status === 401)) || /Authentication error|not authorized|permission/i.test(s)) {
    return what + ' — 토큰 권한이 없습니다 (' + s + ')';
  }
  return what + ' — ' + s;
}

// 출발 주소 → { host, path, url } (url = Cloudflare 에 넣는 모양 host/path)
export function parseSource(raw) {
  let s = String(raw || '').trim().replace(/^https?:\/\//i, '');
  if (!s) throw new Error('출발 주소가 비어 있습니다.');
  if (/[\s"'\\?#]/.test(s)) throw new Error('출발 주소에 공백 · 따옴표 · ? · # 은 쓸 수 없습니다.');
  const i = s.indexOf('/');
  const hostRaw = i === -1 ? s : s.slice(0, i);
  const path = i === -1 ? '/' : s.slice(i);
  const host = toAscii(lc(hostRaw));
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(host)) throw new Error('출발 도메인이 올바르지 않습니다: ' + hostRaw);
  return { host, path, url: host + path };
}

// 도착 주소 — http(s) 주소
export function parseTarget(raw) {
  let s = String(raw || '').trim();
  if (!s) throw new Error('도착 주소가 비어 있습니다.');
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  let u;
  try { u = new URL(s); } catch (e) { throw new Error('도착 주소가 올바르지 않습니다: ' + raw); }
  if (!/^https?:$/.test(u.protocol) || !u.hostname.includes('.')) throw new Error('도착 주소가 올바르지 않습니다: ' + raw);
  if (/\s/.test(s)) throw new Error('도착 주소에 공백은 쓸 수 없습니다.');
  return s;
}

// 존 이름 짐작 — shop.example.com → example.com, a.b.co.kr → b.co.kr
export function zoneGuess(host) {
  const p = host.split('.');
  if (p.length <= 2) return host;
  const tld = p[p.length - 1], sld = p[p.length - 2];
  const n = tld.length === 2 && SLD.has(sld) ? 3 : 2;
  return p.slice(-n).join('.');
}

// 화면이 보낸 항목 → Cloudflare 항목
function toItem(b, src, keepSource) {
  const status = Number(b.status);
  if (!STATUS.includes(status)) throw new Error('상태 코드는 301 · 302 · 307 · 308 중 하나여야 합니다.');
  const redirect = {
    source_url: keepSource || src.url,
    target_url: parseTarget(b.target),
    status_code: status,
    include_subdomains: !!b.sub,
    subpath_matching: !!b.subpath,
    preserve_query_string: !!b.query,
    preserve_path_suffix: !!b.suffix,
  };
  if (redirect.preserve_path_suffix && !redirect.subpath_matching) throw new Error('경로 유지(Preserve path suffix)는 Subpath matching 을 같이 켜야 합니다.');
  const comment = String(b.comment || '').trim().slice(0, 500);
  return comment ? { redirect, comment } : { redirect };
}

// Cloudflare 항목 → 화면 항목
function slimItem(it) {
  const r = it.redirect || {};
  return {
    id: it.id, source: r.source_url || '', target: r.target_url || '', status: r.status_code || 301,
    sub: !!r.include_subdomains, subpath: !!r.subpath_matching, query: !!r.preserve_query_string, suffix: !!r.preserve_path_suffix,
    comment: it.comment || '', modified: it.modified_on || it.created_on || null,
  };
}
// PUT 할 때 — 읽은 항목에서 쓰는 칸만
const bareItem = (it) => (it.comment ? { redirect: it.redirect, comment: it.comment } : { redirect: it.redirect });
const optText = (r) => [r.include_subdomains && '서브도메인', r.subpath_matching && 'Subpath', r.preserve_path_suffix && '경로 유지', r.preserve_query_string && '쿼리 유지'].filter(Boolean).join(' · ') || '옵션 없음';

export function createRedirectsApi({ cf, store, config, appendLog }) {
  const call = cf.call;

  // 계정 ID — 설정값 → 저장해 둔 값 → 존 하나에서 찾기
  async function accountId() {
    if (config.ipAccountId) return config.ipAccountId;
    const saved = await store.get('rd:acct', null);
    if (saved && saved.id && Date.now() - (saved.at || 0) < 24 * 3600 * 1000) return saved.id;
    const j = await call('/zones?per_page=50');
    const ids = [...new Set((j.result || []).filter((z) => z.account).map((z) => z.account.id))];
    if (!ids.length) throw new Error('계정 ID 를 찾지 못했습니다 (토큰에 존이 하나도 없음)');
    if (ids.length > 1) throw new Error('토큰에 계정이 ' + ids.length + '개 걸려 있어 어느 계정인지 모릅니다 — 설정 메뉴의 계정 ID 를 넣으세요');
    await store.put('rd:acct', { id: ids[0], at: Date.now() });
    return ids[0];
  }

  async function lists(acct) {
    try { return ((await call('/accounts/' + acct + '/rules/lists')).result || []).filter((l) => l.kind === 'redirect'); }
    catch (e) {
      const perm = e && (e.status === 401 || e.status === 403);
      const x = new Error(perm ? permText(e, '리다이렉트 목록 읽기 (Account Filter Lists 권한)') : '리다이렉트 목록 읽기 — ' + errText(e));
      x.perm = perm; throw x;
    }
  }

  async function items(acct, listId) {
    let out = [], cursor = '';
    for (let n = 0; n < 20; n++) {
      const j = await call('/accounts/' + acct + '/rules/lists/' + listId + '/items?per_page=500' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''));
      out = out.concat(j.result || []);
      cursor = j.result_info && j.result_info.cursors && j.result_info.cursors.after;
      if (!cursor) return out;
    }
    throw new Error('목록이 너무 커서 다 읽지 못했습니다 — 고치기를 멈춥니다');
  }

  // 규칙 — 어떤 목록이 켜진 규칙에 묶였는지. 권한이 없으면 null
  async function rules(acct) {
    try {
      const j = await call('/accounts/' + acct + '/rulesets/phases/http_request_redirect/entrypoint');
      return ((j.result && j.result.rules) || []).filter((r) => r.action === 'redirect').map((r) => ({
        name: r.description || r.id, enabled: r.enabled !== false,
        list: (r.action_parameters && r.action_parameters.from_list && r.action_parameters.from_list.name) || '',
      }));
    } catch (e) {
      if (e && e.status === 404) return [];
      return null;
    }
  }

  // 목록 쓰기 — 비동기 작업이 끝날 때까지 (최대 8초쯤)
  async function waitOp(acct, j) {
    const op = j && j.result && j.result.operation_id;
    if (!op) return 'completed';
    await store.put('rd:op', { op, at: Date.now() });
    for (let n = 0; n < 8; n++) {
      await sleep(n < 3 ? 400 : 900);
      let s;
      try { s = (await call('/accounts/' + acct + '/rules/lists/bulk_operations/' + op)).result || {}; }
      catch (e) { return 'pending'; }
      if (s.status === 'completed') { await store.put('rd:op', null); return 'completed'; }
      if (s.status === 'failed') { await store.put('rd:op', null); throw new Error('Cloudflare 목록 반영 실패 — ' + (s.error || '이유 없음')); }
    }
    return 'pending';
  }

  // 앞 작업이 아직 반영 중이면 막는다 — 반영 전 목록으로 고치기(PUT)를 하면 방금 넣은 줄이 사라질 수 있어서
  async function opBusy(acct) {
    const o = await store.get('rd:op', null);
    if (!o || !o.op || Date.now() - (o.at || 0) > 10 * 60 * 1000) return false;
    try {
      const s = (await call('/accounts/' + acct + '/rules/lists/bulk_operations/' + o.op)).result || {};
      if (s.status === 'completed' || s.status === 'failed') { await store.put('rd:op', null); return false; }
      return true;
    } catch (e) { return false; }
  }
  const BUSY = { status: 409, body: { error: '앞에서 한 변경이 아직 Cloudflare 에 반영 중입니다. 잠시 뒤 새로고침하고 다시 하세요.' } };

  // 출발 이름이 속한 존 — 이름 끝을 줄여 가며 찾는다
  async function findZone(host) {
    if (host.includes('xn--')) {
      const zs = await cf.listZones();
      const z = zs.filter((x) => host === toAscii(x.name) || host.endsWith('.' + toAscii(x.name))).sort((a, b) => b.name.length - a.name.length)[0];
      return z ? { id: z.id, name: z.name, status: z.status, ns: z.nameServers || [] } : null;
    }
    const p = host.split('.');
    for (let i = 0; i <= p.length - 2; i++) {
      const name = p.slice(i).join('.');
      const z = ((await call('/zones?name=' + encodeURIComponent(name))).result || [])[0];
      if (z) return { id: z.id, name: z.name, status: z.status, ns: z.name_servers || [] };
    }
    return null;
  }

  const recordsOf = async (zid) => cf.listRecords(zid);
  // 이름 하나의 프록시 상태 — ok(프록시 켜짐) · noproxy(레코드는 있는데 꺼짐) · norec(레코드 없음)
  function hostState(records, host, zoneName) {
    let recs = records.filter((r) => lc(r.name) === host && ADDR.includes(r.type));
    if (!recs.length && host !== toAscii(zoneName)) recs = records.filter((r) => lc(r.name) === '*.' + host.split('.').slice(1).join('.') && ADDR.includes(r.type));
    if (!recs.length) return { state: 'norec', recs: [] };
    const slim = recs.map((r) => ({ id: r.id, type: r.type, content: r.content, proxied: !!r.proxied, name: lc(r.name) }));
    return { state: recs.some((r) => r.proxied) ? 'ok' : 'noproxy', recs: slim };
  }

  // 추가할 때 할 일 — 존 · 레코드
  async function planAdd(src, sub) {
    const zone = await findZone(src.host);
    const names = [src.host];
    const apex = zone ? src.host === toAscii(zone.name) : src.host === zoneGuess(src.host);
    if (sub && apex) names.push('www.' + src.host);
    const plan = { source: src.url, host: src.host, zone: zone ? zone.name : zoneGuess(src.host), zoneId: zone ? zone.id : null, zoneStatus: zone ? zone.status : null, createZone: !zone, ns: zone ? zone.ns : [], dns: [] };
    if (!zone) { plan.dns = names.map((n) => ({ host: n, state: 'norec', act: 'add' })); return plan; }
    const records = await recordsOf(zone.id);
    plan.dns = names.map((n) => { const s = hostState(records, n, zone.name); return { host: n, state: s.state, recs: s.recs, act: s.state === 'norec' ? 'add' : 'keep' }; });
    return plan;
  }

  // 삭제할 때 같이 지울 레코드 — A 192.0.2.1 만, 남은 다른 줄이 쓰는 이름은 뺀다
  //   출발 이름 · (서브도메인 포함이고 출발이 존 이름일 때만) www
  //   남은 줄이 같은 이름이거나, 서브도메인 포함으로 그 이름을 덮으면 그대로 둠
  async function dnsToRemove(it, its) {
    const r = it.redirect, host = hostOfUrl(r.source_url);
    const zone = await findZone(host);
    if (!zone) return { zone: null, zoneId: null, dns: [], keep: [] };
    const names = [host];
    if (r.include_subdomains && host === toAscii(zone.name)) names.push('www.' + host);
    const rest = its.filter((x) => x.id !== it.id).map((x) => ({ h: hostOfUrl(x.redirect.source_url), sub: !!x.redirect.include_subdomains, src: x.redirect.source_url }));
    const user = (n) => rest.find((x) => x.h === n || (x.sub && n.endsWith('.' + x.h)));
    const records = await recordsOf(zone.id);
    const dns = [], keep = [];
    for (const n of names) {
      const recs = records.filter((x) => lc(x.name) === n && x.type === 'A' && x.content === REDIRECT_IP);
      if (!recs.length) continue;
      const u = user(n);
      if (u) { keep.push({ host: n, by: u.src }); continue; }
      for (const x of recs) dns.push({ id: x.id, host: n });
    }
    return { zone: zone.name, zoneId: zone.id, dns, keep };
  }

  async function loadAll(listId, strict) {
    const acct = await accountId();
    const [ls, rs] = await Promise.all([lists(acct), rules(acct)]);
    let list = ls.find((l) => l.id === listId);
    if (!list && strict && listId) { const e = new Error('그 목록이 Cloudflare 에 없습니다. 새로고침하세요.'); e.gone = true; throw e; }
    if (!list) {
      const used = new Set((rs || []).filter((r) => r.enabled).map((r) => r.list));
      list = ls.find((l) => used.has(l.name)) || ls[0] || null;
    }
    return { acct, ls, rs, list };
  }

  return async function handle(method, path, query, body) {
    try {
      // 화면 — 목록 · 규칙 · 항목
      if (path === '/api/redirects' && method === 'GET') {
        const { acct, ls, rs, list } = await loadAll(query.get('list'));
        const its = list ? await items(acct, list.id) : [];
        return {
          status: 200,
          body: {
            accountId: acct,
            lists: ls.map((l) => ({ id: l.id, name: l.name, description: l.description || '', count: l.num_items })),
            list: list ? { id: list.id, name: list.name, description: list.description || '' } : null,
            rules: rs, // null = 규칙 읽기 권한 없음
            items: its.map(slimItem),
            redirectIp: REDIRECT_IP,
          },
        };
      }

      // 출발 이름 점검 — 프록시 상태 (존 8개씩, 화면이 나눠 보낸다)
      if (path === '/api/redirects/dns' && method === 'POST') {
        const hosts = [...new Set((body.hosts || []).map((h) => lc(String(h).split('/')[0])).filter(Boolean))];
        const zones = await cf.listZones();
        const zoneOf = (h) => zones.filter((z) => h === toAscii(z.name) || h.endsWith('.' + toAscii(z.name))).sort((a, b) => b.name.length - a.name.length)[0] || null;
        const byZone = new Map(), out = {};
        for (const h of hosts) {
          const z = zoneOf(h);
          if (!z) { out[h] = { state: 'nozone', zone: zoneGuess(h) }; continue; }
          if (!byZone.has(z.id)) byZone.set(z.id, { z, hosts: [] });
          byZone.get(z.id).hosts.push(h);
        }
        const groups = [...byZone.values()];
        const now = groups.slice(0, 5), rest = groups.slice(5).flatMap((g) => g.hosts);
        await Promise.all(now.map(async (g) => {
          try {
            const records = await recordsOf(g.z.id);
            for (const h of g.hosts) {
              const s = hostState(records, h, g.z.name);
              const zs = g.z.paused ? 'paused' : g.z.status === 'active' ? null : g.z.status === 'pending' || g.z.status === 'initializing' ? 'pending' : 'inactive';
              out[h] = { state: zs || s.state, dns: s.state, zone: g.z.name, zoneStatus: g.z.status, ns: g.z.status !== 'active' ? g.z.nameServers : undefined, recs: s.recs };
            }
          } catch (e) { for (const h of g.hosts) out[h] = { state: 'error', zone: g.z.name, error: errText(e) }; }
        }));
        return { status: 200, body: { result: out, rest } };
      }

      // 추가 · 고치기 전에 — 할 일 미리 보기
      if (path === '/api/redirects/plan' && method === 'POST') {
        const { acct, list } = await loadAll(body.list);
        if (!list) return { status: 400, body: { error: '리다이렉트 목록이 없습니다.' } };
        const its = await items(acct, list.id);
        if (body.id) {
          const cur = its.find((x) => x.id === body.id);
          if (!cur) return { status: 409, body: { error: '그 항목이 목록에 없습니다. 새로고침하세요.' } };
          toItem(body, null, cur.redirect.source_url); // 검사만
          return { status: 200, body: { edit: true, source: cur.redirect.source_url } };
        }
        const src = parseSource(body.source);
        toItem(body, src); // 검사만
        if (its.some((x) => srcKey(x.redirect && x.redirect.source_url) === srcKey(src.url))) {
          return { status: 409, body: { error: src.url + ' 은 이미 목록에 있습니다.' } };
        }
        return { status: 200, body: await planAdd(src, !!body.sub) };
      }

      // 추가
      if (path === '/api/redirects/add' && method === 'POST') {
        const { acct, list } = await loadAll(body.list, true);
        if (await opBusy(acct)) return BUSY;
        if (!list) return { status: 400, body: { error: '리다이렉트 목록이 없습니다.' } };
        const src = parseSource(body.source);
        const item = toItem(body, src);
        const its = await items(acct, list.id);
        if (its.some((x) => srcKey(x.redirect && x.redirect.source_url) === srcKey(src.url))) {
          return { status: 409, body: { error: src.url + ' 은 이미 목록에 있습니다.' } };
        }
        const plan = await planAdd(src, !!body.sub);
        const log = [], done = { zone: null, dns: [], ns: plan.ns, errors: [] };

        // 1) 존 추가
        let zoneId = plan.zoneId;
        if (plan.createZone) {
          if (!body.createZone) return { status: 400, body: { error: plan.zone + ' 이 Cloudflare 에 없습니다.' } };
          let z;
          try {
            z = (await call('/zones', { method: 'POST', body: { account: { id: acct }, name: plan.zone, type: 'full', jump_start: false } })).result;
          } catch (e) { return { status: 400, body: { error: permText(e, plan.zone + ' 존 추가 (Zone · Edit 권한)') } }; }
          zoneId = z.id; done.zone = z.name; done.ns = z.name_servers || [];
          log.push({ id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'redirect-zone',
            label: 'Cloudflare 에 도메인 추가 (Free · 리다이렉트용) — 네임서버 ' + done.ns.join(', ') });
        }

        // 2) 레코드 — 없는 이름만 A 192.0.2.1 (proxied)
        for (const d of plan.dns.filter((x) => x.act === 'add')) {
          try {
            await call('/zones/' + zoneId + '/dns_records', { method: 'POST', body: { type: 'A', name: d.host, content: REDIRECT_IP, proxied: true, ttl: 1, comment: 'Bulk Redirect' } });
            done.dns.push(d.host);
          } catch (e) { done.errors.push(d.host + ' 레코드 추가 — ' + errText(e)); }
        }
        if (done.dns.length) {
          log.push({ id: rid(), ts: nowStamp(), zone: plan.zone, zoneId, action: 'redirect-dns',
            label: 'A ' + REDIRECT_IP + ' (proxied) 추가 — ' + done.dns.join(' · ') + ' (리다이렉트용)' });
        }

        // 3) 목록에 한 줄
        let state;
        try {
          state = await waitOp(acct, await call('/accounts/' + acct + '/rules/lists/' + list.id + '/items', { method: 'POST', body: [item] }));
        } catch (e) {
          await appendLog(log);
          return { status: 400, body: { error: permText(e, '목록에 추가'), done } };
        }
        const r = item.redirect;
        log.push({ id: rid(), ts: nowStamp(), zone: plan.zone, zoneId: zoneId || '', action: 'redirect-add',
          label: 'Bulk Redirect 추가 (' + list.name + ') — ' + r.source_url + ' → ' + r.target_url + ' · ' + r.status_code + ' · ' + optText(r) });
        await appendLog(log);
        return { status: 200, body: { ok: true, state, done, plan } };
      }

      // 고치기 — 출발은 그대로, 나머지를 바꿔 목록 전체를 다시 넣는다
      if (path === '/api/redirects/edit' && method === 'POST') {
        const { acct, list } = await loadAll(body.list, true);
        if (await opBusy(acct)) return BUSY;
        if (!list) return { status: 400, body: { error: '리다이렉트 목록이 없습니다.' } };
        const its = await items(acct, list.id);
        const i = its.findIndex((x) => x.id === body.id);
        if (i === -1) return { status: 409, body: { error: '그 항목이 목록에 없습니다. 새로고침하세요.' } };
        const before = its[i].redirect;
        const next = toItem(body, null, before.source_url);
        const all = its.map(bareItem);
        all[i] = next;
        let state;
        try { state = await waitOp(acct, await call('/accounts/' + acct + '/rules/lists/' + list.id + '/items', { method: 'PUT', body: all })); }
        catch (e) { return { status: 400, body: { error: permText(e, '목록 고치기') } }; }
        const r = next.redirect;
        const diff = [];
        if (before.target_url !== r.target_url) diff.push('도착 ' + before.target_url + ' → ' + r.target_url);
        if (before.status_code !== r.status_code) diff.push(before.status_code + ' → ' + r.status_code);
        if (optText(before) !== optText(r)) diff.push('옵션 ' + optText(before) + ' → ' + optText(r));
        if ((its[i].comment || '') !== (next.comment || '')) diff.push('메모');
        await appendLog([{ id: rid(), ts: nowStamp(), zone: zoneGuess(lc(before.source_url.split('/')[0])), zoneId: '', action: 'redirect-edit',
          label: 'Bulk Redirect 고침 (' + list.name + ') — ' + before.source_url + ' · ' + (diff.join(' · ') || '바뀐 것 없음') }]);
        return { status: 200, body: { ok: true, state } };
      }

      // 삭제 전에 — 지울 수 있는 리다이렉트용 레코드
      if (path === '/api/redirects/plan-delete' && method === 'POST') {
        const { acct, list } = await loadAll(body.list);
        const its = list ? await items(acct, list.id) : [];
        const it = its.find((x) => x.id === body.id);
        if (!it) return { status: 409, body: { error: '그 항목이 목록에 없습니다. 새로고침하세요.' } };
        const d = await dnsToRemove(it, its);
        return { status: 200, body: { source: it.redirect.source_url, zone: d.zone, dns: d.dns.map((x) => ({ host: x.host })), keep: d.keep } };
      }

      // 삭제 — 목록에서 한 줄 + (고르면) 리다이렉트용 레코드. 지울 레코드는 서버가 다시 계산 (화면이 보낸 id 를 믿지 않음)
      if (path === '/api/redirects/delete' && method === 'POST') {
        const { acct, list } = await loadAll(body.list, true);
        if (await opBusy(acct)) return BUSY;
        const its = await items(acct, list.id);
        const it = its.find((x) => x.id === body.id);
        if (!it) return { status: 409, body: { error: '그 항목이 목록에 없습니다. 새로고침하세요.' } };
        const plan = body.removeDns ? await dnsToRemove(it, its) : null;
        let state;
        try { state = await waitOp(acct, await call('/accounts/' + acct + '/rules/lists/' + list.id + '/items', { method: 'DELETE', body: { items: [{ id: it.id }] } })); }
        catch (e) { return { status: 400, body: { error: permText(e, '목록에서 삭제') } }; }
        const r = it.redirect, host = hostOfUrl(r.source_url);
        const log = [{ id: rid(), ts: nowStamp(), zone: zoneGuess(host), zoneId: '', action: 'redirect-del',
          label: 'Bulk Redirect 삭제 (' + list.name + ') — ' + r.source_url + ' → ' + r.target_url + ' · ' + r.status_code }];
        const removed = [], errors = [];
        if (plan && plan.zoneId) {
          for (const d of plan.dns) {
            try { await call('/zones/' + plan.zoneId + '/dns_records/' + d.id, { method: 'DELETE' }); removed.push(d.host); }
            catch (e) { errors.push(d.host + ' 레코드 삭제 — ' + errText(e)); }
          }
          if (removed.length) log.push({ id: rid(), ts: nowStamp(), zone: plan.zone, zoneId: plan.zoneId, action: 'redirect-dns',
            label: 'A ' + REDIRECT_IP + ' 삭제 — ' + removed.join(' · ') + ' (리다이렉트 삭제와 함께)' });
        }
        await appendLog(log);
        return { status: 200, body: { ok: true, state, removed, errors, host } };
      }

      return { status: 404, body: { error: 'Not found' } };
    } catch (e) {
      return { status: e.perm ? 403 : 400, body: { error: e.perm ? errText(e) : errText(e) } };
    }
  };
}
