// Cloudflare 관리자 툴킷 (cloudflare-admin-toolkit)
// MIT + Commons Clause 라이선스 (판매 금지)
// Copyright (c) 2026 Dongmin Kim
// Challenge 메뉴 — 대상 존(설정 › Challenge check)의 WAF 사용자 정의 규칙 'Challenge check' 하나만 다룬다.
// 화면이 만든 조건식을 그 규칙에 넣는다(있으면 그 자리에서 교체, 없으면 맨 뒤에 추가). 다른 규칙은 순서까지 그대로.
// 동작은 Managed Challenge 고정 — 잘못 바꾸면 그 존의 사이트가 막힐 수 있어서.

import { SCAN_PHASE, normExpr, nowStamp } from './core.js';

export const CHALLENGE_RULE_DESC = 'Challenge check';
const ACTION = 'managed_challenge';
const MAX_EXPR = 4000;
const rid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const lc = (s) => String(s || '').trim().toLowerCase();

// 화면에 입력한 줄은 저장소(Workers 는 D1)에 'challenge:input' = { lines, expr } 로 둔다 — 적용할 때 같이 저장
const INPUT_KEY = 'challenge:input';

export function createChallengeApi({ cf, store, config, appendLog }) {
  const call = cf.call;
  const zoneName = lc(config.challengeZone);

  async function zoneId() {
    const j = await call('/zones?name=' + encodeURIComponent(zoneName));
    const z = (j.result || [])[0];
    if (!z) throw new Error('존 ' + zoneName + ' 을 찾지 못했습니다 (설정 › Challenge check › 대상 존 확인)');
    return z.id;
  }
  const slim = (r) => r && ({ id: r.id, action: r.action, enabled: r.enabled !== false, expression: r.expression || '' });

  return async function handle(method, path, query, body) {
    if (!zoneName) return { status: 200, body: { unset: true, message: '설정 › Challenge check 에서 대상 존을 넣으세요.' } };

    // 화면 — 지금 규칙
    if (path === '/api/challenge' && method === 'GET') {
      const zid = await zoneId();
      const [rules, saved] = await Promise.all([cf.getFirewallRules(zid), store.get(INPUT_KEY, null)]);
      const i = rules.findIndex((r) => r.description === CHALLENGE_RULE_DESC);
      return {
        status: 200,
        body: {
          zone: zoneName, zoneId: zid, ruleName: CHALLENGE_RULE_DESC, canEdit: !!config.canAdmin,
          rule: i === -1 ? null : Object.assign(slim(rules[i]), { order: i + 1 }), total: rules.length, saved,
        },
      };
    }

    // 입력 저장 — 적용 없이 입력한 줄만 그대로 저장 (규칙은 안 바꿈)
    if (path === '/api/challenge/save' && method === 'POST') {
      if (!config.canAdmin) return { status: 403, body: { error: '관리자만 저장할 수 있습니다.' } };
      const clean = (a) => (Array.isArray(a) ? a.map((l) => String(l).replace(/\s+$/, '')).slice(0, 2000) : []);
      const prev = (await store.get(INPUT_KEY, null)) || {};
      const at = Date.now();
      await store.put(INPUT_KEY, { lines: clean(body.lines), keep: clean(body.keep), expr: prev.expr || '', at });
      return { status: 200, body: { saved: true, at } };
    }

    // 적용 — 조건식을 그 규칙에 넣는다
    if (path === '/api/challenge/apply' && method === 'POST') {
      if (!config.canAdmin) return { status: 403, body: { error: 'Challenge 규칙은 관리자만 바꿀 수 있습니다.' } };
      const expr = String(body.expression || '').trim();
      if (!expr) return { status: 400, body: { error: '조건식이 비어 있습니다.' } };
      if (expr.length > MAX_EXPR) return { status: 400, body: { error: '조건식이 너무 깁니다 (' + MAX_EXPR.toLocaleString() + '자 이하).' } };

      const zid = await zoneId();
      const cur = await cf.getFirewallRules(zid);
      const i = cur.findIndex((r) => r.description === CHALLENGE_RULE_DESC);
      const before = i === -1 ? null : slim(cur[i]);
      const clean = (a) => (Array.isArray(a) ? a.map((l) => String(l).replace(/\s+$/, '')).slice(0, 2000) : null);
      const lines = clean(body.lines), keep = clean(body.keep) || [];
      const saveInput = () => (lines ? store.put(INPUT_KEY, { lines, keep, expr, at: Date.now() }) : null);
      if (before && before.action === ACTION && before.enabled && normExpr(before.expression) === normExpr(expr)) {
        await saveInput();
        return { status: 200, body: { changed: false, rule: Object.assign(before, { order: i + 1 }) } };
      }
      const mine = { action: ACTION, description: CHALLENGE_RULE_DESC, enabled: true, expression: expr };
      const rules = cur.slice();
      if (i === -1) rules.push(mine);
      else rules[i] = Object.assign({}, cur[i], mine); // 로깅 등 다른 설정은 그대로
      const j = await call('/zones/' + zid + '/rulesets/phases/' + SCAN_PHASE + '/entrypoint', { method: 'PUT', body: { rules } });
      const after = (j.result && j.result.rules) || [];
      const k = after.findIndex((r) => r.description === CHALLENGE_RULE_DESC);
      await saveInput();

      await appendLog([{
        id: rid(), ts: nowStamp(), zone: zoneName, zoneId: zid, action: 'scan-challenge',
        label: CHALLENGE_RULE_DESC + (before ? ' 조건식 변경' : ' 추가') + ' (Managed Challenge)',
      }]);
      return { status: 200, body: { changed: true, created: !before, rule: k === -1 ? null : Object.assign(slim(after[k]), { order: k + 1 }) } };
    }

    return { status: 404, body: { error: 'Not found' } };
  };
}
