// Cloudflare 관리자 툴킷 (cloudflare-admin-toolkit)
// MIT + Commons Clause 라이선스 (판매 금지)
// Copyright (c) 2026 Dongmin Kim
// API 로직 — 로컬(server.mjs)과 Workers(worker.js) 가 공유한다.
// 런타임에 의존하는 것은 store 와 config 뿐이고, 둘 다 주입받는다.

import {
  createClient, pool, resolveScope, proxySummary, shortName,
  proxyWarning, collectIps, recordOrder, SSL_LABEL, nowStamp, CACHE_RULE_DESC, CACHE_RULE_EXPR,
  WAF_RULES, normExpr, ruleState, otherRules, validateScanExpr,
} from './core.js';
import { createIpApi } from './ip-api.js';
import { createChallengeApi } from './challenge-api.js';
import { createHostnamesApi } from './hostnames-api.js';
import { createRedirectsApi } from './redirects-api.js';
import { createStoreData } from './log-store.js';
import { FIELDS, SECTIONS, loadSettings, applySettings, pickDefaults, validateField, fieldLabel, isField } from './settings.js';
import { VERSION } from './version.js';

const rid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);

export function createApi({ store, config, data }) {
  const cf = config.token ? createClient(config.token) : null;
  // 정적파일 캐시 규칙 이름 — 이 이름으로 우리 규칙을 찾는다 (변수 CACHE_RULE_NAME)
  const CACHE_NAME = config.cacheRuleName || CACHE_RULE_DESC;

  // ── 캐시 ────────────────────────────────────────────────
  // 캐시 · 변경 이력은 data 에 — Workers 는 D1(store-d1.js), 로컬은 파일 store 위에서(log-store.js)
  data = data || createStoreData(store);
  const getCache = () => data.getCache();
  // 기존 항목에 덮어쓰지 않고 합친다 (상태와 설정을 따로 읽으므로)
  const putCacheEntries = (entries) => data.putCacheEntries(entries);

  const isFresh = (e) =>
    !!(e && e.at) && Date.now() - e.at < config.cacheTtlMinutes * 60 * 1000;

  // 설정(캐시규칙·Tiered·Smart)은 거의 안 바뀌므로 하루에 한 번만 다시 읽는다.
  // 도구로 바꾸면 그 자리에서 캐시에 반영된다.
  const CFG_TTL = 24 * 60 * 60 * 1000;
  // cfgAt 이 없던 예전 항목은 설정값을 함께 읽었던 시각(at)을 쓴다
  const cfgAtOf = (c) => (c ? c.cfgAt || (c.smart !== undefined ? c.at : 0) : 0);
  const isCfgFresh = (c) => Date.now() - cfgAtOf(c) < CFG_TTL;

  // 상태 — SSL·프록시 (zone 당 2회 호출)
  async function fetchZoneState(zoneId) {
    const [ssl, records] = await Promise.all([cf.getZoneSsl(zoneId), cf.listRecords(zoneId)]);
    return {
      ssl: ssl.ssl,
      autoMode: ssl.autoMode,
      alwaysHttps: ssl.alwaysHttps,
      records,
      summary: proxySummary(records),
      at: Date.now(),
    };
  }

  // 설정 — 캐시규칙·Tiered·Smart (zone 당 3회 호출)
  async function fetchZoneConfig(zoneId) {
    const [rules, tiered, smart] = await Promise.all([
      cf.getCacheRules(zoneId).catch(() => null), // 권한 없으면 null
      cf.getTieredCache(zoneId),
      cf.getSmartTopology(zoneId),
    ]);
    return {
      // null = 확인 못함, true/false = 규칙 유무
      cacheRule: rules === null ? null : rules.some((r) => r.description === CACHE_NAME),
      tiered: tiered,
      smart: smart,
      cfgAt: Date.now(),
    };
  }

  // ── 로그 ────────────────────────────────────────────────
  async function appendLog(entries) {
    if (!entries.length) return;
    // 누가 바꿨는지 — Workers 에서 OTP 로 로그인했으면 그 이름 (로컬·비밀번호만이면 없음)
    if (config.actor) for (const e of entries) e.by = config.actor;
    await data.appendLog(entries);
  }

  const readLog = (limit) => data.readLog(limit);
  const markReverted = (entryId) => data.patchLog(entryId, { reverted: true });

  function scopeLabel(mode, ip) {
    if (mode === 'ip') return ip;
    if (mode === 'all') return '모든 레코드';
    return '선택한 레코드';
  }

  // ── 변경 실행 (preview=true 면 아무것도 바꾸지 않음) ─────
  // 정적파일 캐시 규칙 적용/제거
  async function runCacheRule({ zones, value, preview }) {
    const result = [];
    const logEntries = [];

    const outs = await pool(
      zones,
      async (z) => {
        const cur = await cf.getCacheRules(z.id);
        const has = cur.some((r) => r.description === CACHE_NAME);
        if (has === value) return { zone: z, has, changed: false, others: cur.length - (has ? 1 : 0) };
        if (preview) return { zone: z, has, changed: true, others: cur.length - (has ? 1 : 0) };
        await cf.setCacheRule(z.id, value, CACHE_NAME);
        return { zone: z, has, changed: true, others: cur.length - (has ? 1 : 0), applied: true };
      },
      config.concurrency
    );

    for (let i = 0; i < zones.length; i++) {
      const z = zones[i];
      const o = outs[i];
      if (!o.ok) {
        result.push({ zone: z.name, zoneId: z.id, kind: 'cache', targets: [], skipped: [],
                      error: String(o.error.message || o.error) });
        continue;
      }
      const v = o.value;
      const label = value ? '적용' : '제거';
      if (!v.changed) {
        result.push({
          zone: z.name, zoneId: z.id, kind: 'cache', targets: [],
          skipped: [{ name: '정적파일 캐시 규칙', reason: value ? '이미 적용됨' : '규칙이 없음' }],
        });
        continue;
      }
      result.push({
        zone: z.name, zoneId: z.id, kind: 'cache',
        targets: [{ name: '정적파일 캐시 규칙', before: v.has ? '있음' : '없음', after: value ? '있음' : '없음' }],
        skipped: v.others ? [{ name: '기존 다른 규칙 ' + v.others + '개', reason: '건드리지 않음' }] : [],
        applied: !!v.applied,
      });
      if (!preview) {
        logEntries.push({
          id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'cache',
          label: '정적파일 캐시 규칙 ' + label + ' (CF엣지서버 30일 / 방문자 브라우저 1일)',
          cacheBefore: v.has, cacheAfter: value, reverted: false,
        });
      }
    }

    if (!preview) {
      await appendLog(logEntries);
      // 목록 뱃지가 바로 바뀌도록 캐시에도 반영
      const upd = {};
      const cache = await getCache();
      for (let i = 0; i < zones.length; i++) {
        if (!outs[i].ok || !outs[i].value.changed) continue;
        const c = cache[zones[i].id];
        if (c) upd[zones[i].id] = Object.assign({}, c, { cacheRule: value });
      }
      if (Object.keys(upd).length) await putCacheEntries(upd);
    }
    return { result, logged: logEntries.length };
  }

  // Tiered Cache 켜기/끄기
  async function runTiered({ zones, value, preview }) {
    const result = [];
    const logEntries = [];

    const outs = await pool(
      zones,
      async (z) => {
        const cur = await cf.getTieredCache(z.id);
        if (cur === value) return { has: cur, changed: false };
        if (preview) return { has: cur, changed: true };
        await cf.setTieredCache(z.id, value);
        return { has: cur, changed: true, applied: true };
      },
      config.concurrency
    );

    const upd = {};
    const cache = await getCache();

    for (let i = 0; i < zones.length; i++) {
      const z = zones[i];
      const o = outs[i];
      if (!o.ok) {
        result.push({ zone: z.name, zoneId: z.id, kind: 'tiered', targets: [], skipped: [],
                      error: String(o.error.message || o.error) });
        continue;
      }
      const v = o.value;
      if (!v.changed) {
        result.push({
          zone: z.name, zoneId: z.id, kind: 'tiered', targets: [],
          skipped: [{ name: 'Tiered Cache', reason: '이미 ' + (value ? 'ON' : 'OFF') }],
        });
        continue;
      }
      result.push({
        zone: z.name, zoneId: z.id, kind: 'tiered',
        targets: [{ name: 'Tiered Cache', before: v.has === null ? '알 수 없음' : (v.has ? 'ON' : 'OFF'),
                    after: value ? 'ON' : 'OFF' }],
        skipped: [], applied: !!v.applied,
      });
      if (!preview) {
        logEntries.push({
          id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'tiered',
          label: 'Tiered Cache ' + (value ? 'ON' : 'OFF'),
          tieredBefore: v.has, tieredAfter: value, reverted: false,
        });
        const c = cache[z.id];
        if (c) upd[z.id] = Object.assign({}, c, { tiered: value });
      }
    }

    if (!preview) {
      await appendLog(logEntries);
      if (Object.keys(upd).length) await putCacheEntries(upd);
    }
    return { result, logged: logEntries.length };
  }

  async function runSmart({ zones, value, preview }) {
    const result = [];
    const logEntries = [];

    const outs = await pool(
      zones,
      async (z) => {
        const [curSmart, curTier] = await Promise.all([cf.getSmartTopology(z.id), cf.getTieredCache(z.id)]);
        const needTier = value && curTier !== true;
        if (curSmart === value && !needTier) return { has: curSmart, changed: false };
        if (preview) return { has: curSmart, changed: true, needTier };
        if (needTier) await cf.setTieredCache(z.id, true);
        await cf.setSmartTopology(z.id, value);
        return { has: curSmart, changed: true, needTier, tierBefore: curTier, applied: true };
      },
      config.concurrency
    );

    const upd = {};
    const cache = await getCache();

    for (let i = 0; i < zones.length; i++) {
      const z = zones[i];
      const o = outs[i];
      if (!o.ok) {
        result.push({ zone: z.name, zoneId: z.id, kind: 'smart', targets: [], skipped: [],
                      error: String(o.error.message || o.error) });
        continue;
      }
      const v = o.value;
      if (!v.changed) {
        result.push({ zone: z.name, zoneId: z.id, kind: 'smart', targets: [],
                      skipped: [{ name: 'Smart Tiered Cache', reason: '이미 ' + (value ? 'ON' : 'OFF') }] });
        continue;
      }
      result.push({
        zone: z.name, zoneId: z.id, kind: 'smart',
        targets: [{ name: 'Smart Tiered Cache', before: v.has === null ? '알 수 없음' : (v.has ? 'ON' : 'OFF'),
                    after: value ? 'ON' : 'OFF' }],
        skipped: [], applied: !!v.applied,
      });
      if (!preview) {
        logEntries.push({
          id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'smart',
          label: 'Smart Tiered Cache ' + (value ? 'ON' : 'OFF') + (v.needTier ? ' (Tiered Cache 스위치도 ON)' : ''),
          smartBefore: v.has, smartAfter: value, tierBefore: v.tierBefore, reverted: false,
        });
        const c = cache[z.id];
        if (c) upd[z.id] = Object.assign({}, c, { smart: value }, v.needTier ? { tiered: true } : {});
      }
    }

    if (!preview) {
      await appendLog(logEntries);
      if (Object.keys(upd).length) await putCacheEntries(upd);
    }
    return { result, logged: logEntries.length };
  }

  async function runChange({ zones, action, value, manual, preview }) {
    if (action === 'smart') return runSmart({ zones, value, preview });
    if (action === 'cache') return runCacheRule({ zones, value, preview });
    if (action === 'tiered') return runTiered({ zones, value, preview });
    // 대상 IP 는 설정값으로 고정한다. 이 IP 가 아닌 레코드는 어떤 경우에도 안 바뀐다.
    const ip = config.serverIp;
    const mode = 'ip';

    const plans = await pool(
      zones,
      async (z) => {
        const state = await fetchZoneState(z.id); // 실행 직전 항상 재확인
        const scope = action === 'proxy'
          ? resolveScope(z.name, state.records, mode, value, (manual || {})[z.id], ip)
          : null;
        return { zone: z, state, scope };
      },
      config.concurrency
    );

    const result = [];
    const logEntries = [];
    const cacheUpdates = {};

    for (let i = 0; i < plans.length; i++) {
      const p = plans[i];
      const z = zones[i];

      if (!p.ok) {
        result.push({
          zone: z.name, zoneId: z.id,
          error: String(p.error.message || p.error), targets: [], skipped: [],
        });
        continue;
      }

      const { state, scope } = p.value;

      // ── SSL ──
      if (action === 'ssl') {
        const before = state.ssl;
        if (before === value) {
          result.push({
            zone: z.name, zoneId: z.id, kind: 'ssl', targets: [],
            skipped: [{ name: '(zone)', reason: '이미 ' + (SSL_LABEL[value] || value) }],
          });
          cacheUpdates[z.id] = state;
          continue;
        }

        const item = {
          zone: z.name, zoneId: z.id, kind: 'ssl',
          targets: [{
            name: '(zone)',
            before: SSL_LABEL[before] || before,
            after: SSL_LABEL[value] || value,
          }],
          skipped: [], autoMode: state.autoMode,
        };

        if (!preview) {
          try {
            const r = await cf.setSsl(z.id, value, state.autoMode);
            item.applied = true;
            item.switchedToCustom = r.switchedToCustom;
            state.ssl = r.ssl;
            state.autoMode = 'custom';
            logEntries.push({
              id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'ssl',
              label: 'SSL ' + (SSL_LABEL[before] || before) + ' → ' + (SSL_LABEL[value] || value),
              sslBefore: before, sslAfter: r.ssl, reverted: false,
            });
          } catch (e) {
            item.error = String(e.message || e);
          }
        }
        cacheUpdates[z.id] = state;
        result.push(item);
        continue;
      }

      // ── 프록시 ──
      const item = {
        zone: z.name, zoneId: z.id, kind: 'proxy',
        targets: scope.targets.slice().sort((a, b) => recordOrder(a, b, z.name)).map((r) => ({
          id: r.id, name: shortName(r.name, z.name), type: r.type, content: r.content,
          before: r.proxied, after: value,
          warn: value ? proxyWarning(r, z.name, state.records) : null,
        })),
        skipped: scope.skipped.map((s) => ({
          name: shortName(s.record.name, z.name), type: s.record.type,
          content: s.record.content, proxiable: s.record.proxiable,
          before: s.record.proxied, reason: s.reason,
        })),
      };

      if (!preview && scope.targets.length) {
        const outs = await pool(
          scope.targets,
          (r) => cf.setProxied(z.id, r.id, value),
          config.concurrency
        );
        const changes = scope.targets.map((r, k) => ({
          recordId: r.id, name: shortName(r.name, z.name), type: r.type,
          before: r.proxied, after: value,
          ok: outs[k].ok,
          error: outs[k].ok ? null : String(outs[k].error.message || outs[k].error),
        }));
        for (let k = 0; k < changes.length; k++) {
          if (!changes[k].ok) continue;
          const hit = state.records.find((x) => x.id === changes[k].recordId);
          if (hit) hit.proxied = value;
        }
        item.results = changes;
        item.failed = changes.filter((c) => !c.ok).length;
        state.summary = proxySummary(state.records);

        const okOnes = changes.filter((c) => c.ok);
        if (okOnes.length) {
          logEntries.push({
            id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'proxy',
            label: scopeLabel(mode, ip) + ' ' + (value ? 'proxy' : 'DNS only') +
                   '로 변경 (' + okOnes.length + '건)',
            changes: okOnes, reverted: false,
          });
        }
        const failed = changes.filter((c) => !c.ok);
        if (failed.length) {
          logEntries.push({
            id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: 'proxy-fail',
            label: '실패 ' + failed.length + '건 — ' +
                   failed.map((f) => f.name + ' (' + f.error + ')').join(', '),
            reverted: false,
          });
        }
      }

      cacheUpdates[z.id] = state;
      result.push(item);
    }

    if (!preview) await appendLog(logEntries);
    if (Object.keys(cacheUpdates).length) await putCacheEntries(cacheUpdates);

    return { result, logged: logEntries.length };
  }

  // ── 라우팅 ──────────────────────────────────────────────
  // 반환: { status, body }
  return async function handle(method, path, query, body) {
    // IP Rule 모듈 — 토큰(config.ipToken)이 따로라서 도메인 토큰이 없어도 동작한다. 변경은 같은 변경 이력에 남긴다.
    // 요청마다 새로 만든다 (로컬 서버는 요청이 겹칠 수 있어서 호출 수 calls 가 섞이지 않게)
    if (path.startsWith('/api/ip/')) return createIpApi({ store, config, log: appendLog })(method, path, query, body || {});

    // 설정 메뉴 — 토큰 없이도 동작. 바꾸는 건 관리자만 (config.canAdmin — Workers 는 OTP 관리자, 로컬은 누구나)
    if (path === '/api/settings') {
      const defaults = config.defaults || pickDefaults(config);
      const state = async (saved) => {
        const groups = await store.get('groups', { order: [], map: {} });
        return {
          version: VERSION, sections: SECTIONS, fields: FIELDS, defaults, saved, values: pickDefaults(applySettings(defaults, saved)),
          canEdit: !!config.canAdmin, groups: (groups && groups.order) || [],
        };
      };
      if (method === 'GET') return { status: 200, body: await state(await loadSettings(store)) };
      if (method === 'PUT') {
        if (!config.canAdmin) return { status: 403, body: { error: '설정은 관리자만 바꿀 수 있습니다.' } };
        const changes = body && body.changes;
        if (!changes || typeof changes !== 'object' || Array.isArray(changes)) return { status: 400, body: { error: 'changes 가 없습니다.' } };
        const saved = await loadSettings(store);
        const next = Object.assign({}, saved);
        const entries = [];
        const shownRaw = (v) => (v === '' || v == null ? '(없음)' : v);
        // 서버 목록(JSON)은 이름 · 주소만
        const srvText = (v) => { try { return JSON.parse(v).map((x) => x.name + ' ' + x.origin + (x.fallback ? '(기본)' : '') + (x.blocked ? '(막음)' : '')).join(' · '); } catch (e) { return shownRaw(v); } };
        let shownKey = '';
        const shown = (v) => (shownKey === 'saasServers' ? srvText(v) : shownRaw(v));
        const keys = Object.keys(changes);
        if (keys.length > FIELDS.length) return { status: 400, body: { error: '항목이 너무 많습니다.' } };
        for (const k of keys) if (!isField(k)) return { status: 400, body: { error: '알 수 없는 항목: ' + k } };
        for (const k of keys) {
          const v = changes[k];
          let val;
          try { val = v === null ? null : validateField(k, v); } catch (e) { return { status: 400, body: { error: e.message } }; }
          shownKey = k;
          const before = saved[k] !== undefined ? saved[k] : defaults[k];
          // 기본값과 같은 값이면 바꾼 값으로 두지 않는다 (= 기본값으로)
          const toDefault = val === null || String(val) === String(defaults[k]);
          if (toDefault) delete next[k]; else next[k] = val;
          const after = toDefault ? defaults[k] : val;
          if (String(before) === String(after)) continue; // 실제 값이 그대로면 기록하지 않는다
          entries.push({
            id: rid(), ts: nowStamp(), zone: '설정', zoneId: '', action: 'settings',
            label: fieldLabel(k) + ': ' + shown(before) + ' → ' + shown(after) + (toDefault ? ' (기본값으로)' : ''),
          });
        }
        await store.put('settings', next);
        // 이력 쓰기가 실패해도 설정은 이미 저장됐다 — 화면에 알린다
        let logError = '';
        if (entries.length) { try { await appendLog(entries); } catch (e) { logError = '변경 이력 기록 실패: ' + e.message; } }
        return { status: 200, body: Object.assign(await state(next), { changed: entries.length }, logError ? { logError } : {}) };
      }
    }

    if (!cf) {
      return {
        status: 503,
        body: { error: 'NO_TOKEN', message: 'Cloudflare API 토큰이 설정되지 않았습니다.' },
      };
    }

    // Challenge 메뉴 — 대상 존의 'Challenge check' 규칙 하나
    if (path.startsWith('/api/challenge')) {
      return createChallengeApi({ cf, store, config, appendLog })(method, path, query, body || {});
    }

    // Bulk Redirects 메뉴 — 계정 리다이렉트 목록을 도착 도메인별로
    if (path.startsWith('/api/redirects')) {
      return createRedirectsApi({ cf, store, config, appendLog })(method, path, query, body || {});
    }

    // Custom Hostnames 메뉴 — 다른 도메인을 유료 플랜 존(SaaS 존)에 붙인다
    if (path.startsWith('/api/hostnames')) {
      return createHostnamesApi({ cf, store, data, config, appendLog, getCache, putCacheEntries })(method, path, query, body || {});
    }

    if (path === '/api/verify' && method === 'GET') {
      const info = await cf.verify();
      return { status: 200, body: { ok: true, status: info.status, expiresOn: info.expires_on || null } };
    }

    if (path === '/api/zones' && method === 'GET') {
      const [zones, cache, groups] = await Promise.all([
        cf.listZones(),
        getCache(),
        store.get('groups', { order: [], map: {} }),
      ]);

      const rows = zones.map((z) => {
        const c = cache[z.id];
        const ipCounts = {};
        let proxyable = 0;
        let onCount = 0;
        for (const r of (c && c.records) || []) {
          if (['A', 'AAAA', 'CNAME'].indexOf(r.type) === -1 || !r.proxiable) continue;
          ipCounts[r.content] = (ipCounts[r.content] || 0) + 1;
          proxyable++;
          if (r.content === config.serverIp && r.proxied) onCount++;
        }
        return Object.assign({}, z, {
          group: groups.map[z.name] || null,
          ssl: c ? c.ssl : null,
          autoMode: c ? c.autoMode : null,
          summary: c ? c.summary : null,
          cachedAt: c ? c.at : null,
          stale: !isFresh(c),
          cfgStale: !isCfgFresh(c),
          cacheRule: c ? (c.cacheRule === undefined ? null : c.cacheRule) : null,
          tiered: c ? (c.tiered === undefined ? null : c.tiered) : null,
          smart: c ? (c.smart === undefined ? null : c.smart) : null,
          ipCounts, proxyable, onCount,
        });
      });

      const live = new Set(zones.map((z) => z.name));
      return {
        status: 200,
        body: {
          zones: rows,
          groups,
          orphans: Object.keys(groups.map).filter((n) => !live.has(n)),
          total: zones.length,
          ips: collectIps(cache),
          serverIp: config.serverIp,
          defaultGroup: config.defaultGroup,
          // 한 번에 처리할 zone 수 상한 (Workers 무료는 요청당 subrequest 50개 제한)
          maxZonesPerCall: config.maxZonesPerCall,
          cacheRuleExpr: CACHE_RULE_EXPR,
          pairZone: config.ipPairZoneName || '',   // IP Rules 짝 존 — DNS 화면 맨 위 고정
        },
      };
    }

    if (path === '/api/status' && method === 'POST') {
      const ids = body.zoneIds || [];
      const force = !!body.force;
      const cache = await getCache();
      const need = force ? ids : ids.filter((id) => !isFresh(cache[id]));

      const updates = {};
      if (need.length) {
        const outs = await pool(need, (id) => fetchZoneState(id), config.concurrency);
        for (let i = 0; i < need.length; i++) if (outs[i].ok) updates[need[i]] = outs[i].value;
        if (Object.keys(updates).length) await putCacheEntries(updates);
      }

      const out = {};
      for (const id of ids) {
        const c = Object.assign({}, cache[id], updates[id]); // 설정값이 지워지지 않게 항목 단위로 합친다
        if (c.at) out[id] = { ssl: c.ssl, autoMode: c.autoMode, summary: c.summary, cacheRule: c.cacheRule, tiered: c.tiered, smart: c.smart, at: c.at };
      }
      return { status: 200, body: { status: out, fetched: need.length } };
    }

    // 설정(캐시규칙·Tiered·Smart) 조회 — 하루 지난 것만, force 면 전부
    if (path === '/api/config' && method === 'POST') {
      const ids = body.zoneIds || [];
      const force = !!body.force;
      const cache = await getCache();
      const need = force ? ids : ids.filter((id) => !isCfgFresh(cache[id]));

      const updates = {};
      if (need.length) {
        const outs = await pool(need, (id) => fetchZoneConfig(id), config.concurrency);
        for (let i = 0; i < need.length; i++) if (outs[i].ok) updates[need[i]] = outs[i].value;
        if (Object.keys(updates).length) await putCacheEntries(updates);
      }

      const out = {};
      for (const id of ids) {
        const c = Object.assign({}, cache[id], updates[id]);
        out[id] = { cacheRule: c.cacheRule, tiered: c.tiered, smart: c.smart, cfgStale: !isCfgFresh(c) };
      }
      return { status: 200, body: { config: out, fetched: need.length } };
    }

    // ── Security — Scan check · Crawler check (WAF 사용자 정의 규칙) ─────────────
    // 규칙은 키로 고른다(rule = scan | crawler, 없으면 scan). 존마다 규칙 목록을 한 번 읽어 두 규칙 상태를 함께 계산한다.
    // 캐시: scan · crawler(상태) · scanExpr · crawlerExpr(그때의 조건식) · scanOthers(다른 규칙) · scanAt(읽은 시각)
    if (path.startsWith('/api/security')) {
      const KEYS = Object.keys(WAF_RULES);
      const ruleKey = (method === 'GET' ? query.get('rule') : body && body.rule) || 'scan';
      if (!WAF_RULES[ruleKey]) return { status: 400, body: { error: '알 수 없는 규칙: ' + ruleKey } };
      const R = WAF_RULES[ruleKey];
      const getExpr = async (k) => normExpr((await store.get(k + ':expr', null)) || WAF_RULES[k].defaultExpr);
      const getExprs = async () => { const o = {}; for (const k of KEYS) o[k] = await getExpr(k); return o; };
      // 규칙 목록 → 캐시에 넣을 값 (두 규칙 다)
      const cacheOf = (rules, exprs) => {
        const v = { scanOthers: otherRules(rules), scanAt: Date.now() };
        for (const k of KEYS) { v[k] = ruleState(rules, WAF_RULES[k].name, exprs[k]); v[k + 'Expr'] = exprs[k]; }
        return v;
      };
      // 캐시 → 화면 상태. 조건식을 바꾼 뒤에는 그 전에 'on' 이었던 존도 지금 식과 다르다
      const statesOf = (c, exprs) => {
        const o = {};
        for (const k of KEYS) {
          let s = c.scanAt && c[k] != null ? c[k] : null;
          if (s === 'on' && normExpr(c[k + 'Expr']) !== exprs[k]) s = 'diff';
          o[k] = s;
        }
        return o;
      };

      // 화면 — 규칙별 조건식 + 도메인 전체 + 마지막으로 읽은 상태
      if (path === '/api/security' && method === 'GET') {
        const [zones, cache, exprs, groups] = await Promise.all([
          cf.listZones(), getCache(), getExprs(), store.get('groups', { order: [], map: {} }),
        ]);
        const rules = {};
        for (const k of KEYS) rules[k] = { name: WAF_RULES[k].name, expr: exprs[k], defaultExpr: WAF_RULES[k].defaultExpr };
        return {
          status: 200,
          body: {
            rules, canEdit: !!config.canAdmin, maxZonesPerCall: config.maxZonesPerCall, groups,
            // 예전 화면 · 시험용 — Scan check 값
            expr: exprs.scan, defaultExpr: WAF_RULES.scan.defaultExpr, ruleName: WAF_RULES.scan.name,
            zones: zones.map((z) => {
              const c = cache[z.id] || {};
              return Object.assign({
                id: z.id, name: z.name, group: groups.map[z.name] || null,
                others: c.scanOthers || [], scanAt: c.scanAt || null,
                // Crawler check 가 생기기 전에 읽은 캐시도 다시 읽는다
                stale: !c.scanAt || c.crawler === undefined || Date.now() - c.scanAt >= CFG_TTL,
              }, statesOf(c, exprs));
            }),
          },
        };
      }

      // 상태 읽기 — 존마다 1회 호출. 하루 지난 것만, force 면 전부
      if (path === '/api/security/status' && method === 'POST') {
        const exprs = await getExprs();
        const ids = body.zoneIds || [];
        const cache = await getCache();
        const need = body.force ? ids : ids.filter((id) => !(cache[id] && cache[id].scanAt) || cache[id].crawler === undefined || Date.now() - cache[id].scanAt >= CFG_TTL);
        const outs = await pool(need, (id) => cf.getFirewallRules(id), config.concurrency);
        const out = {};
        const upd = {};
        for (let i = 0; i < need.length; i++) {
          const id = need[i];
          if (outs[i].ok) {
            const v = cacheOf(outs[i].value, exprs);
            upd[id] = v;
            out[id] = Object.assign({ others: v.scanOthers, scanAt: v.scanAt }, statesOf(v, exprs));
          } else {
            const nul = {}; for (const k of KEYS) nul[k] = null;
            out[id] = Object.assign(nul, { others: [], error: String(outs[i].error.message || outs[i].error) });
          }
        }
        if (Object.keys(upd).length) await putCacheEntries(upd);
        // 다시 읽지 않은 존 — 캐시 값
        for (const id of ids) {
          if (out[id]) continue;
          const c = cache[id] || {};
          out[id] = Object.assign({ others: c.scanOthers || [], scanAt: c.scanAt || null }, statesOf(c, exprs));
        }
        return { status: 200, body: { status: out, fetched: need.length } };
      }

      // 적용 / 제거 — value true = 지금 조건식으로 넣기(있으면 교체), false = 빼기. 존마다 읽기 1 + 쓰기 1
      if (path === '/api/security/apply' && method === 'POST') {
        const exprs = await getExprs();
        const expr = exprs[ruleKey];
        const value = !!body.value;
        const zones = body.zones || [];
        const outs = await pool(zones, async (z) => {
          const cur = await cf.getFirewallRules(z.id);
          const before = ruleState(cur, R.name, expr);
          if (value ? before === 'on' : before === 'off') return { before, after: before, changed: false, rules: cur };
          const rules = await cf.setWafRule(z.id, R.name, value, expr, cur);
          return { before, after: ruleState(rules, R.name, expr), changed: true, rules };
        }, config.concurrency);

        const result = [];
        const logEntries = [];
        const upd = {};
        const word = { on: '적용됨', off: '없음', diff: '다름' };
        for (let i = 0; i < zones.length; i++) {
          const z = zones[i];
          const o = outs[i];
          if (!o.ok) { result.push({ zone: z.name, zoneId: z.id, ok: false, error: String(o.error.message || o.error) }); continue; }
          const v = o.value;
          upd[z.id] = cacheOf(v.rules, exprs);
          result.push(Object.assign({ zone: z.name, zoneId: z.id, ok: true, changed: v.changed, others: otherRules(v.rules) }, statesOf(upd[z.id], exprs)));
          if (v.changed) {
            logEntries.push({
              id: rid(), ts: nowStamp(), zone: z.name, zoneId: z.id, action: ruleKey,
              label: R.name + ' ' + (value ? (v.before === 'diff' ? '업데이트' : '적용') : '제거') +
                ' (' + word[v.before] + ' → ' + word[v.after] + ')',
            });
          }
        }
        if (Object.keys(upd).length) await putCacheEntries(upd);
        await appendLog(logEntries);
        return { status: 200, body: { result, logged: logEntries.length } };
      }

      // 조건식 저장 — 관리자만. 각 도메인에는 [적용] 해야 반영된다
      if (path === '/api/security/expr' && method === 'PUT') {
        if (!config.canAdmin) return { status: 403, body: { error: '조건식은 관리자만 바꿀 수 있습니다.' } };
        let next;
        try { next = body.reset ? R.defaultExpr : validateScanExpr(body.expr); }
        catch (e) { return { status: 400, body: { error: e.message } }; }
        const before = await getExpr(ruleKey);
        if (normExpr(next) === before) return { status: 200, body: { expr: before, changed: false } };
        await store.put(ruleKey + ':expr', normExpr(next));
        await appendLog([{
          id: rid(), ts: nowStamp(), zone: 'Security', zoneId: '', action: ruleKey + '-expr',
          label: R.name + ' 조건식 변경: ' + before + ' → ' + normExpr(next),
        }]);
        return { status: 200, body: { expr: normExpr(next), changed: true } };
      }
    }

    if (path === '/api/records' && method === 'POST') {
      const state = await fetchZoneState(body.zoneId);
      await putCacheEntries({ [body.zoneId]: state });
      return {
        status: 200,
        body: { records: state.records, ssl: state.ssl, autoMode: state.autoMode, summary: state.summary },
      };
    }

    if ((path === '/api/preview' || path === '/api/apply') && method === 'POST') {
      const out = await runChange({
        zones: body.zones, action: body.action, value: body.value,
        manual: body.manual, preview: path === '/api/preview',
      });
      return { status: 200, body: out };
    }

    if (path === '/api/groups' && method === 'GET') {
      return { status: 200, body: await store.get('groups', { order: [], map: {} }) };
    }
    if (path === '/api/groups' && method === 'POST') {
      const saved = await store.put('groups', { order: body.order || [], map: body.map || {} });
      return { status: 200, body: saved };
    }

    if (path === '/api/log' && method === 'GET') {
      const limit = Number(query.get('limit') || 200);
      return { status: 200, body: { entries: await readLog(limit) } };
    }

    if (path === '/api/revert' && method === 'POST') {
      const entries = await readLog(1000);
      const entry = entries.find((e) => e.id === body.id);
      if (!entry) return { status: 404, body: { error: '이력을 찾을 수 없습니다' } };
      if (entry.reverted) return { status: 400, body: { error: '이미 되돌린 항목입니다' } };

      const out = { zone: entry.zone, results: [] };

      if (entry.action === 'ssl') {
        try {
          const state = await fetchZoneState(entry.zoneId);
          const r = await cf.setSsl(entry.zoneId, entry.sslBefore, state.autoMode);
          out.results.push({ name: '(zone)', ok: true, value: r.ssl });
          state.ssl = r.ssl;
          await putCacheEntries({ [entry.zoneId]: state });
        } catch (e) {
          out.results.push({ name: '(zone)', ok: false, error: String(e.message || e) });
        }
      } else if (entry.action === 'proxy') {
        const outs = await pool(
          entry.changes,
          (c) => cf.setProxied(entry.zoneId, c.recordId, c.before),
          config.concurrency
        );
        entry.changes.forEach((c, i) => {
          out.results.push({
            name: c.name, ok: outs[i].ok,
            error: outs[i].ok ? null : String(outs[i].error.message || outs[i].error),
          });
        });
        await putCacheEntries({ [entry.zoneId]: await fetchZoneState(entry.zoneId) });
      } else if (entry.action === 'smart') {
        try {
          await cf.setSmartTopology(entry.zoneId, !!entry.smartBefore);
          if (entry.tierBefore === false) await cf.setTieredCache(entry.zoneId, false);
          out.results.push({ name: 'Smart Tiered Cache', ok: true });
        } catch (e) {
          out.results.push({ name: 'Smart Tiered Cache', ok: false, error: String(e.message || e) });
        }
      } else if (entry.action === 'tiered') {
        try {
          await cf.setTieredCache(entry.zoneId, !!entry.tieredBefore);
          out.results.push({ name: 'Tiered Cache', ok: true });
        } catch (e) {
          out.results.push({ name: 'Tiered Cache', ok: false, error: String(e.message || e) });
        }
      } else if (entry.action === 'cache') {
        try {
          await cf.setCacheRule(entry.zoneId, entry.cacheBefore, CACHE_NAME);
          out.results.push({ name: '정적파일 캐시 규칙', ok: true });
        } catch (e) {
          out.results.push({ name: '정적파일 캐시 규칙', ok: false, error: String(e.message || e) });
        }
      } else {
        return { status: 400, body: { error: '되돌릴 수 없는 항목입니다' } };
      }

      await markReverted(entry.id);
      await appendLog([{
        id: rid(), ts: nowStamp(), zone: entry.zone, zoneId: entry.zoneId, action: 'revert',
        label: '되돌리기 — ' + entry.label + ' (' + out.results.filter((r) => r.ok).length + '건)',
        reverted: false,
      }]);

      return { status: 200, body: out };
    }

    return { status: 404, body: { error: 'Not found' } };
  };
}
