import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { Database } from 'bun:sqlite';

const scryptAsync = promisify(scrypt) as (
  password: string,
  salt: Buffer,
  keylen: number,
  options: { N: number; r: number; p: number; maxmem: number },
) => Promise<Buffer>;

const SCRYPT_PARAMS = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const KEY_LENGTH = 64;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const db = new Database(process.env.DB_PATH ?? 'data/app.sqlite', { create: true });
db.run(`CREATE TABLE IF NOT EXISTS users (email TEXT PRIMARY KEY, password TEXT NOT NULL)`);
db.run(`CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, email TEXT NOT NULL, expires INTEGER NOT NULL)`);

async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const derived = await scryptAsync(password, salt, KEY_LENGTH, SCRYPT_PARAMS);
  return `scrypt$${salt.toString('base64')}$${derived.toString('base64')}`;
}

async function checkPassword(password: string, stored: string): Promise<boolean> {
  const [scheme, saltB64, hashB64] = stored.split('$');
  if (scheme !== 'scrypt' || !saltB64 || !hashB64) return false;
  const expected = Buffer.from(hashB64, 'base64');
  const actual = await scryptAsync(password, Buffer.from(saltB64, 'base64'), expected.length, SCRYPT_PARAMS);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// ETags only have to change when the file does. Bun.hash (wyhash) is plenty here;
// this is cache validation, not a security boundary.
function etagFor(bytes: ArrayBuffer): string {
  return `W/"${Bun.hash(bytes).toString(36)}"`;
}

const json = (body: unknown, status = 200) => Response.json(body, { status });

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  async fetch(req) {
    const url = new URL(req.url);

    if (req.method === 'POST' && url.pathname === '/signup') {
      const { email, password } = (await req.json()) as { email?: string; password?: string };
      if (!email || !password || password.length < 10) return json({ error: 'invalid input' }, 400);
      try {
        db.query('INSERT INTO users (email, password) VALUES (?, ?)').run(email, await hashPassword(password));
      } catch {
        return json({ error: 'account exists' }, 409);
      }
      return json({ ok: true }, 201);
    }

    if (req.method === 'POST' && url.pathname === '/login') {
      const { email, password } = (await req.json()) as { email?: string; password?: string };
      const row = db.query('SELECT password FROM users WHERE email = ?').get(email ?? '') as
        | { password: string }
        | null;
      if (!row || !password || !(await checkPassword(password, row.password))) {
        return json({ error: 'invalid credentials' }, 401);
      }
      const id = crypto.randomUUID();
      db.query('INSERT INTO sessions (id, email, expires) VALUES (?, ?, ?)').run(id, email!, Date.now() + SESSION_TTL_MS);
      return new Response(null, {
        status: 204,
        headers: { 'set-cookie': `sid=${id}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800` },
      });
    }

    if (req.method === 'GET' && url.pathname.startsWith('/static/')) {
      if (url.pathname.includes('..')) return new Response('bad path', { status: 400 });
      const file = Bun.file(`./public/${url.pathname.slice('/static/'.length)}`);
      if (!(await file.exists())) return new Response('not found', { status: 404 });
      const bytes = await file.arrayBuffer();
      const tag = etagFor(bytes);
      if (req.headers.get('if-none-match') === tag) return new Response(null, { status: 304 });
      return new Response(bytes, { headers: { etag: tag, 'content-type': file.type } });
    }

    return new Response('not found', { status: 404 });
  },
});
