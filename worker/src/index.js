/* TOKAGEの集計サーバー
 POST /send   {code, tok}  結果コードを保存(同じ人の同じ回は上書き)
 POST /forget {id, tok}    その端末から送ったデータをすべて消す
 GET  /codes               集計者だけ。Authorization: Bearer <ADMIN_KEY>
 tokは端末が作る乱数。ハッシュだけを保存し、他人による上書きと削除を防ぐ。IPアドレスは保存しない */
const VER = 'KG6', DAILY = 2000;
const chk = a => a.reduce((s, x) => (s * 31 + x + 7) % 46649, 1);

/* index.htmlのdecと同じ確認に、日付と回数の範囲を加えたもの */
export function parse(code) {
  if (typeof code != 'string' || !new RegExp(`^${VER}(-[0-9a-z]{1,8}){20}$`).test(code)) return null;
  const a = code.split('-').slice(1).map(x => parseInt(x, 36));
  if (chk(a.slice(0, 19)) != a[19]) return null;
  const [id, round, day, rank, mr, hours, years, age, ctrl, grit, dev, hz] = a, today = (Date.now() - Date.UTC(2026, 0, 1)) / 864e5;
  const ok = id < 36 ** 5 && round >= 1 && round <= 999 && day <= today + 1 && rank < 8 && mr <= 4000 && hours <= 60000 && years <= 45
    && age < 5 && ctrl < 5 && grit < 5 && dev < 5 && hz <= 1000 && a.slice(12, 19).every(x => x >= 0 && x <= 31000);
  return ok ? { id, round } : null;
}

const hash = async s => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))].map(x => x.toString(16).padStart(2, '0')).join('');
const TABLE = 'CREATE TABLE IF NOT EXISTS codes (ver TEXT, id INTEGER, round INTEGER, code TEXT NOT NULL, tok TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (ver, id, round))';
const INDEX = 'CREATE INDEX IF NOT EXISTS codes_at ON codes (at)';

export default {
  async fetch(req, env) {
    const { pathname } = new URL(req.url), head = { 'Access-Control-Allow-Origin': env.ORIGIN, Vary: 'Origin', 'Cache-Control': 'no-store' };
    const say = (status, o) => Response.json(o, { status, headers: head });
    if (req.method == 'OPTIONS') return new Response(null, { status: 204, headers: { ...head, 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Max-Age': '86400' } });
    try {
      const route = req.method + ' ' + pathname;
      if (!['POST /send', 'POST /forget', 'GET /codes'].includes(route)) return say(404, { error: 'not found' });
      /* IPアドレスは連続送信の制限にだけ使い、保存も記録もしない */
      if (!(await env.LIMIT.limit({ key: req.headers.get('CF-Connecting-IP') || '-' })).success) return say(429, { error: 'busy' });
      await env.DB.batch([env.DB.prepare(TABLE), env.DB.prepare(INDEX)]);

      if (route == 'GET /codes') {
        const key = (req.headers.get('Authorization') || '').replace(/^Bearer /, '');
        if (!env.ADMIN_KEY || env.ADMIN_KEY.length < 16 || await hash(key) != await hash(env.ADMIN_KEY)) return say(401, { error: 'key' });
        const { results } = await env.DB.prepare('SELECT code FROM codes WHERE ver = ? ORDER BY id, round').bind(VER).all();
        return say(200, { codes: results.map(r => r.code) });
      }

      const text = await req.text();
      if (text.length > 500) return say(400, { error: 'bad' });
      let b; try { b = JSON.parse(text) } catch { return say(400, { error: 'bad' }) }
      if (typeof b?.tok != 'string' || !/^[0-9a-f]{32}$/.test(b.tok)) return say(400, { error: 'bad' });
      const tok = await hash(b.tok);

      if (route == 'POST /forget') {
        if (!Number.isInteger(b.id)) return say(400, { error: 'bad' });
        const r = await env.DB.prepare('DELETE FROM codes WHERE id = ? AND tok = ?').bind(b.id, tok).run();
        return say(200, { deleted: r.meta.changes });
      }

      const o = parse(b.code);
      if (!o) return say(400, { error: 'code' });
      const at = new Date().toISOString().slice(0, 10);
      const [{ results: [other] }, { results: [today] }] = await env.DB.batch([
        env.DB.prepare('SELECT 1 AS n FROM codes WHERE id = ? AND tok <> ? LIMIT 1').bind(o.id, tok),
        env.DB.prepare('SELECT COUNT(*) AS n FROM codes WHERE at = ?').bind(at)]);
      if (other) return say(403, { error: 'owner' });
      if (today.n >= DAILY) return say(429, { error: 'full' });
      await env.DB.prepare('INSERT INTO codes (ver, id, round, code, tok, at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (ver, id, round) DO UPDATE SET code = excluded.code, at = excluded.at WHERE tok = excluded.tok')
        .bind(VER, o.id, o.round, b.code, tok, at).run();
      return say(200, { ok: true });
    } catch (e) {
      console.error(e?.message);
      return say(500, { error: 'server' });
    }
  }
};
