// The SQL rules: every dialect's crypto functions and statements. Each rule: what it reads, in several spellings, the
// same names where they are not a use (a comment, a string, a column, a label, a table, a routine being defined), and
// every edge its code tests. These are the author's fixtures; the blind corpus is scored only in the sealed run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanWith, kindOf, readAs } from '../src/reader.mjs';
import BASE from '../src/rules-base.mjs';
import MOD, * as SQL from '../src/rules-sql.mjs';

const P = 'db/migrations/0001_init.sql';
const hits = (path, text) => scanWith([MOD], path, text).map((h) => h.line + ' ' + h.primitive + ' ' + h.axis);
const vias = (text, path = P) => scanWith([MOD], path, text).map((h) => h.via);
// eq(text, 'line primitive axis, ...') — the exact hits, in the engine's order
const eq = (text, want, path = P) => assert.deepEqual(hits(path, text), want ? want.split(/\s*,\s*/) : [], path + ': ' + text);
const none = (text, path = P) => eq(text, '', path);
const L = (...ls) => ls.join('\n');
const HEX = (n) => '0123456789abcdef'.repeat(8).slice(0, n);

test('the module: its name, its shape, rules that are global and never match nothing', () => {
  assert.equal(MOD.NAME, 'sql'); assert.equal(SQL.NAME, 'sql'); assert.equal(SQL.default, MOD);
  assert.ok(Object.isFrozen(MOD));
  assert.deepEqual(Object.keys(MOD).sort(), ['NAME', 'RULES', 'applies']);
  assert.ok(MOD.RULES.length > 50);
  for (const [re, fn] of MOD.RULES) {
    assert.ok(re instanceof RegExp && re.flags.includes('g'), String(re));
    assert.equal(typeof fn, 'function');
    re.lastIndex = 0;
    assert.equal(re.exec(''), null, 'matches the empty string: ' + re);
    re.lastIndex = 0;
  }
});

test('applies: SQL files read with -- comments, and nothing else', () => {
  for (const p of ['db/schema.sql', 'a.SQL', 'x.psql', 'x.pgsql', 'pkg/body.plsql', 'C:\\repo\\db\\seed.sql', 'migrations/V2__keys.sql']) assert.equal(MOD.applies(kindOf(p), readAs(p)), true, p);
  for (const p of ['models/users.sql.j2', 'seed.sql.tpl', 'init.sql.example']) assert.equal(MOD.applies(kindOf(p), readAs(p)), true, p);
  for (const p of ['init.lua', 'Main.hs', 'x.cabal', 'a.rockspec', 'q.sql.md', 'sql/README', 'db.sqlite', 'q.hql']) assert.equal(MOD.applies(kindOf(p), readAs(p)), false, p);
  assert.equal(MOD.applies('hash', 'a.sql'), false);
  assert.equal(MOD.applies('js', 'a.sql'), false);
  assert.equal(MOD.applies('dash', 'a.lua'), false);
  assert.equal(MOD.applies('dash', 'a.sqlx'), false);
  assert.equal(MOD.applies(null, null), false);
  assert.equal(MOD.applies(undefined, 7), false);
  // the module reads nothing that is not SQL, its own source included
  const src = readFileSync('src/rules-sql.mjs', 'utf8');
  assert.deepEqual(scanWith([MOD], 'src/rules-sql.mjs', src), []);
  assert.deepEqual(scanWith([BASE, MOD], 'src/rules-sql.mjs', src), []);
  assert.deepEqual(hits('app/hash.py', 'h = md5(x)'), []);
});

test('hostile input: arrays always, never a throw, a 2 MB file read in time', () => {
  for (const bad of [null, undefined, 7, NaN, {}, [], () => 1, true]) { assert.deepEqual(scanWith([MOD], P, bad), []); assert.deepEqual(scanWith([MOD], bad, 'SELECT md5(x);'), []); }
  for (const t of ['\u0000\u0001md5(\u0000', "'", '"', '`', '$$', '$a$', "q'[", '{#', '(', ')', "md5('", 'digest(', 'crypt(x, gen_salt(', "E'\\", 'PRAGMA key =', 'SET ssl =', '\uffff'.repeat(99)]) {
    assert.ok(Array.isArray(scanWith([MOD], P, t)), JSON.stringify(t));
  }
  // 2 MB: calls whose arguments name variables first, then unterminated quotes, dollar quotes and doubled quotes to the
  // end. Every file-wide lookup (assignments, gen_salt types, keys, hints) is made once per file, so it reads in time;
  // one made per call would read the whole 2 MB again for each of these calls
  const calls = "SELECT digest(a, v1), HASHBYTES(@a, b), AES_ENCRYPT(a, b), encrypt(a, b), DBMS_CRYPTO.HASH(a, t1), crypt(a, b), sign(a, b), DECRYPTBYKEY(c), ENCRYPTBYKEY(KEY_GUID('k'), x), pgp_sym_decrypt(a, b);\n".repeat(400);
  const unit = ["SELECT md5x(a), 'it''s', \"q\" FROM t WHERE a = 'b' AND c := d;", "v_alg text := 'sha256' + x ||", '$$ x(y) $$ $q$ (z, w) $q$ ' + "'".repeat(4), ''].join('\n');
  const big = calls + unit.repeat(Math.floor((2 * 1024 * 1024 - calls.length - 40) / unit.length)) + '\n;SELECT md5(x);\n';
  assert.ok(big.length > 2 * 1024 * 1024 - 200 && big.length <= 2 * 1024 * 1024);
  const t0 = Date.now(), h = scanWith([MOD], 'big.sql', big);
  assert.ok(Date.now() - t0 < 20000, String(Date.now() - t0));
  assert.ok(h.length > 400); assert.equal(h.at(-1).primitive, 'md5');
  assert.ok(Array.isArray(scanWith([MOD], 'deep.sql', 'SELECT md5(' + '('.repeat(5000) + "'x'")));
  assert.ok(Array.isArray(scanWith([MOD], 'q.sql', "SELECT 'x" + '\\'.repeat(5000) + "' FROM `t`")));
});

test('what is code: comments, strings, quoted names and comment lines are words', () => {
  eq('SELECT md5(email) FROM users;', '1 md5 integrity');
  none('-- SELECT md5(email);\n/* digest(x, \'sha1\') */');
  none("INSERT INTO audit (note) VALUES ('rotated from SHA-1 and md5(x)');");
  none('SELECT "md5(x)" FROM t;');
  none('SELECT `md5(x)` FROM t;');
  none("# SELECT MD5('a');\nSELECT 1; # sha1(b)\nSELECT 2 # md5(c)\n## sha1(d)\n#\tmd5(e)\n#");
  eq('SELECT md5(x) FROM #tmp;', '1 md5 integrity');
  eq('SELECT x\n#tmp md5(y)', '2 md5 integrity');
  eq('INSERT INTO ##tmp SELECT HASHBYTES(\'SHA1\', a) FROM t;', '1 sha1 integrity');
  eq("SELECT a #> '{b}', md5(x) FROM t;", '1 md5 integrity');
  eq("SELECT 1;#\nSELECT md5(x);", '2 md5 integrity');
  none('\\echo md5(x)\n  \\set alg sha1(x)');
  none('REM md5(x)\nREMARK sha1(y)\nPROMPT digest(z, \'md5\')\n  prompt md5(w)');
  eq('PROMPTS\nSELECT md5(x) FROM t;', '2 md5 integrity');
  none('{# SELECT md5(x) #}\n{#\n sha1(y)\n#}');
  none("SELECT q'[md5(x)]', Q'{sha1(y)}', nq'!sha256(z)!', q'<md5(w)>', q'(md5(v))' FROM dual;");
  eq("SELECT q'[a]', md5(x) FROM dual;", '1 md5 integrity');
  // a doubled quote is one quote; the string ends at its last quote
  eq("SELECT 'a''', md5(x);", '1 md5 integrity');
  eq("SELECT '', md5(x);", '1 md5 integrity');
  none("SELECT 'it''s md5(x)';");
  // a standard string keeps its backslash; an E string and a MySQL file escape a quote with it
  eq("SELECT 'C:\\', md5(x);", '1 md5 integrity');
  none("SELECT E'it\\'s md5(x)', 1;");
  none("SELECT e'\\\\\\' md5(x)';");
  eq("SELECT E'a\\\\', md5(x);", '1 md5 integrity');
  none("SELECT 'Don\\'t call MD5(x)' AS note FROM `t`;");
  eq("SELECT 'Don\\'t' AS note, MD5(x) FROM `t`;", '1 md5 integrity');
  none("SELECT 'Don\\'t call MD5(x)' AS note FROM t ENGINE = InnoDB;");
  // an unterminated string runs to the end
  none("SELECT 'x\nmd5(y)");
  none("SELECT q'[x\nmd5(y)");
  none('{# x\nmd5(y)');
  none('SELECT $$ x\nmd5(y)');
  none('# x md5(y)');
});

test('dollar quotes: a routine body is code, any other dollar quote is a string', () => {
  const fn = L(
    'CREATE OR REPLACE FUNCTION hash_email(p text) RETURNS text AS $$',
    'BEGIN',
    "  RETURN encode(digest(p, 'sha256'), 'hex');",
    'END;',
    '$$ LANGUAGE plpgsql;',
    'SELECT md5(x) FROM t;');
  eq(fn, '3 sha-256 integrity, 6 md5 integrity');
  eq("DO $$ BEGIN PERFORM md5('x'); END $$;", '1 md5 integrity');
  eq("DO LANGUAGE plpgsql $body$ BEGIN PERFORM sha1('x'); END $body$;", '1 sha1 integrity');
  eq("CREATE FUNCTION f() RETURNS text LANGUAGE sql AS $fn$ SELECT md5('a') $fn$;\nSELECT sha1(b);", '1 md5 integrity, 2 sha1 integrity');
  eq("EXECUTE $q$ SELECT md5('a') $q$;", '1 md5 integrity');
  none("COMMENT ON FUNCTION hash_email(text) IS $$use digest(x, 'md5')$$;");
  eq("COMMENT ON TABLE t IS $$md5(x)$$;\nSELECT sha1(y);", '2 sha1 integrity');
  none("INSERT INTO docs VALUES ($tag$ sha1(x) $tag$);");
  none("CREATE FUNCTION f() RETURNS text AS $$ BEGIN RAISE NOTICE $n$ md5(x) $n$; END $$ LANGUAGE plpgsql;");
  eq("CREATE FUNCTION f() RETURNS text AS $$ SELECT 'md5(x)' || sha1('y') $$ LANGUAGE sql;", '1 sha1 integrity');
  // a MySQL file uses $$ as a statement delimiter, not a quote
  eq(L('DELIMITER $$', 'CREATE PROCEDURE p() BEGIN SELECT MD5(\'x\'); END$$', 'DELIMITER ;'), '2 md5 integrity');
  // a dollar inside a name, a positional parameter
  eq('SELECT md5($1), a$b$c FROM t;', '1 md5 integrity');
});

test('SQL that runs: EXECUTE, EXEC, sp_executesql, PREPARE, a quoted routine body', () => {
  eq("EXECUTE 'SELECT md5(x) FROM t';", '1 md5 integrity');
  eq("EXECUTE format('UPDATE %I SET h = digest(x, ''sha1'')', tbl);", '1 sha1 integrity');
  eq("EXEC('SELECT HASHBYTES(''SHA2_256'', @x)');", '1 sha-256 integrity');
  eq("EXEC sp_executesql N'SELECT HASHBYTES(''MD5'', @v)';", '1 md5 integrity');
  eq("EXEC sp_executesql @stmt = N'SELECT HASHBYTES(''SHA1'', @v)';", '1 sha1 integrity');
  eq("EXECUTE IMMEDIATE 'SELECT STANDARD_HASH(x, ''SHA512'') FROM dual';", '1 sha-512 integrity');
  eq('PREPARE s FROM "SELECT SHA1(?)";', '1 sha1 integrity');
  eq(L('x;', "EXECUTE E'SELECT md5(x)';"), '2 md5 integrity');
  eq("CREATE FUNCTION h(text) RETURNS text AS 'SELECT md5($1)' LANGUAGE sql;", '1 md5 integrity');
  eq("CREATE OR REPLACE FUNCTION h(bytea) RETURNS bytea AS 'SELECT digest($1, ''sha384'')' LANGUAGE sql IMMUTABLE;", '1 sha-384 integrity');
  eq(L('SELECT 1;', "CREATE PROCEDURE p() AS 'SELECT sha1(1)';"), '2 sha1 integrity');
  none("SELECT 1 AS 'md5(x)';");
  none("SELECT 'md5(x)' AS label;");
  none("RAISE NOTICE 'digest(%, sha1)', x;");
  none("SELECT format('md5(%s)', x);");
  none('EXECUTE `SELECT md5(x)`;');
  none("CREATE TABLE t (a text DEFAULT 'md5(x)');");
  none(L('SELECT 1;', "SELECT x AS 'sha1(y)';"));
});

test('a call is a name and its "(": not a routine being defined, nor a table before its columns', () => {
  eq('SELECT md5 (email) FROM users;', '1 md5 integrity');
  eq("SELECT h FROM md5('abc') AS h;", '1 md5 integrity');
  eq("SELECT extensions.digest(x, 'sha256'), public.crypt(p, extensions.gen_salt('bf'));", '1 bcrypt confidentiality, 1 sha-256 integrity');
  none('CREATE FUNCTION md5(text) RETURNS text AS $$ SELECT 1 $$ LANGUAGE sql;');
  none('CREATE OR REPLACE FUNCTION public.digest(bytea, text) RETURNS bytea LANGUAGE c AS $$x$$;');
  none('DROP FUNCTION IF EXISTS sha256(bytea);');
  none('GRANT EXECUTE ON FUNCTION crypt(text, text) TO app;');
  none("COMMENT ON FUNCTION hmac(text, text, text) IS 'x';");
  none('ALTER FUNCTION sha1(bytea) OWNER TO app;');
  // a call to a routine the file defines is the file's own routine; its body is read on its own
  eq(L('CREATE OR REPLACE FUNCTION app.encrypt(p text) RETURNS bytea AS $$', "  SELECT pgp_sym_encrypt(p, current_setting('app.key'))", '$$ LANGUAGE sql;', 'SELECT app.encrypt(ssn), encrypt(x) FROM people;'),
    '2 aes-128 confidentiality, 2 pgp confidentiality');
  eq(L('CREATE DEFINER=`root`@`%` FUNCTION sha2(x TEXT) RETURNS TEXT DETERMINISTIC RETURN MD5(x);', 'SELECT sha2(pw, 256) FROM `u`;'), '1 md5 integrity');
  eq(L('GRANT EXECUTE ON FUNCTION digest(text, text) TO app;', "SELECT digest(x, 'sha1');"), '2 sha1 integrity');
  // a statement that lists routines lists signatures, every one of them
  none('REVOKE ALL ON FUNCTION digest(text, text), hmac(text, text, text) FROM PUBLIC;');
  none('GRANT EXECUTE ON FUNCTION extensions.crypt(text, text), extensions.gen_salt(text) TO app;');
  none('DROP FUNCTION IF EXISTS md5_legacy(text), sha1(bytea), hmac(bytea, bytea, text);');
  none('COMMENT ON PROCEDURE p(int) IS $$x$$; ALTER ROUTINE r(int) RENAME TO s;\nGRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA s TO app;');
  eq(L('REVOKE ALL ON FUNCTION digest(text, text) FROM PUBLIC;', "UPDATE t SET h = digest(x, 'sha256');", 'ALTER TABLE t ALTER COLUMN h SET DEFAULT md5(x);'), '2 sha-256 integrity, 3 md5 integrity');
  none('CREATE AGGREGATE sha3_agg(text) (sfunc = f, stype = text);');
  none('INSERT INTO md5 (a, b) VALUES (1, 2);');
  none('CREATE TABLE sha1 (id int);');
  none('CREATE TABLE IF NOT EXISTS sha256 (id int);');
  none('ALTER TABLE ONLY md5 (a);');
  none('CREATE TABLE f (k int REFERENCES sha1 (id));');
  none('CREATE TABLE files (id int, md5_hash text, sha256_checksum bytea, sha1 char(40), md5 varchar(32));');
  none('CREATE INDEX idx_md5_hash ON files (md5_hash);\nALTER TABLE files ADD COLUMN sha1_digest text;');
  none('SELECT f.md5_hash, sha256_checksum FROM files f;');
  none('SELECT xxhash64(a), farm_fingerprint(a), crc32(a), hashtext(a), checksum(a), binary_checksum(a), ORA_HASH(a), HASH(a), gen_random_uuid(), gen_random_bytes(16), uuid_generate_v4() FROM t;');
});

test('hash functions by name, every dialect', () => {
  eq("SELECT md5('a'), sha1('b'), sha('c'), sha224('d'), sha256('e'), sha384('f'), sha512('g');", '1 md5 integrity, 1 sha-256 integrity, 1 sha-384 integrity, 1 sha-512 integrity, 1 sha1 integrity');
  eq('SELECT MD5_HEX(a), MD5_BINARY(b), MD5_NUMBER_LOWER64(c), MD5_NUMBER_UPPER64(d), halfMD5(e) FROM t;', '1 md5 integrity');
  eq('SELECT SHA1_HEX(a), SHA1_BINARY(b), FUNC_SHA1(c), sha1_query(d) FROM t;', '1 sha1 integrity');
  eq('SELECT SHA512_256(a) FROM t;\nSELECT BLAKE3(b);\nSELECT sha3(c, 256), sha3_query(d), sha3_agg(e);\nSELECT MD4(f);', '1 sha-512 integrity, 2 blake3 integrity, 3 sha3 integrity, 4 unknown integrity');
  assert.deepEqual(vias("SELECT Sha256(x);"), ['SQL sha256']);
  // SHA2 takes its bits second; 0 is 256 (MySQL), no bits is 256 (Snowflake)
  eq(L('SELECT SHA2(a, 224), SHA2(b, 256), SHA2(c, 0);', 'SELECT SHA2(d, 384);', 'SELECT SHA2(e, 512), sha2_hex(f, 512), SHA2_BINARY(g, 512);', 'SELECT SHA2_HEX(h), SHA2(i, 1);'),
    '1 sha-256 integrity, 2 sha-384 integrity, 3 sha-512 integrity, 4 sha-256 integrity');
  eq(L("SET @bits = 512;", 'SELECT SHA2(pw, @bits);'), '2 sha-512 integrity');
  eq('SELECT sha2(col, n) FROM t;', '1 sha-256 integrity');
  assert.deepEqual(vias('SELECT SHA2(a, 384), sha2(b);'), ['SQL sha2', 'SQL sha2 384']);
});

test('pgcrypto digest and hmac: the algorithm argument, a literal or through a variable', () => {
  eq("SELECT encode(digest(email, 'sha256'), 'hex'), digest(x, 'sha1'), digest(y, 'md5') FROM users;", '1 md5 integrity, 1 sha-256 integrity, 1 sha1 integrity');
  eq("SELECT digest(x, 'sha224'), digest(y, 'SHA384'::text), digest(z, E'sha512');", '1 sha-256 integrity, 1 sha-384 integrity, 1 sha-512 integrity');
  eq("SELECT digest(data := x, type := 'md5');", '1 md5 integrity');
  eq('SELECT digest(x, alg_column) FROM t;', '1 unknown integrity');
  eq('SELECT digest(x, upper(a)) FROM t;', '1 unknown integrity');
  eq("SELECT digest(x, 'whirlpool');", '1 unknown integrity');
  eq("SELECT digest('a,b', 'md5');", '1 md5 integrity');
  eq("SELECT digest(concat(a, ',', b), 'sha1');", '1 sha1 integrity');
  eq("SELECT digest(x[1], 'sha1');", '1 sha1 integrity');
  const fn = L(
    'CREATE FUNCTION fp(p text, p_alg text DEFAULT \'sha512\') RETURNS bytea AS $$',
    'DECLARE',
    "  v_alg CONSTANT text := 'md5';",
    'BEGIN',
    '  RETURN digest(p, v_alg) || digest(p, p_alg) || digest(p, pkg.v_alg);',
    'END $$ LANGUAGE plpgsql;');
  eq(fn, '5 md5 integrity, 5 sha-512 integrity');
  eq(L("v_alg := 'sha1';", "v_alg := 'sha256';", 'SELECT digest(x, v_alg);'), '3 sha-256 integrity, 3 sha1 integrity');
  // an assignment in a string or a comment is not one
  eq(L("SELECT 'v_alg := ''md5''';", '-- v_alg := \'sha1\'', 'SELECT digest(x, v_alg);'), '3 unknown integrity');
  assert.deepEqual(vias("SELECT digest(x, 'sha256');\nSELECT digest(y, z);"), ['pgcrypto digest sha256', 'pgcrypto digest']);
  // an unknown beside a named use on the same line and axis is dropped by the engine: the named one says more
  eq("SELECT digest(x, 'sha256'), digest(y, z);", '1 sha-256 integrity');
  eq("SELECT hmac(payload, 'k', 'sha256'), hmac(x, k, 'md5'), hmac(y, k, 'sha1'), hmac(z, k, 'sha512'), hmac(w, k, 'sha384');",
    '1 hmac-md5 integrity, 1 hmac-sha1 integrity, 1 hmac-sha256 integrity, 1 hmac-sha384 integrity, 1 hmac-sha512 integrity');
  eq('SELECT hmac(payload, secret, alg) FROM t;', '1 unknown integrity');
  eq("SELECT hmac(payload, 'k', 'ripemd160');", '1 unknown integrity');
  eq("SELECT hmac_sha256(to_utf8(x), k), hmac_sha1(a, b), hmac_sha512(c, d), hmac_md5(e, f);", '1 hmac-md5 integrity, 1 hmac-sha1 integrity, 1 hmac-sha256 integrity, 1 hmac-sha512 integrity');
});

test('pgcrypto passwords: crypt and gen_salt', () => {
  eq("UPDATE users SET pw = crypt('hunter2', gen_salt('bf', 10));", '1 bcrypt confidentiality');
  eq("SELECT gen_salt('md5'), gen_salt('des'), gen_salt('xdes'), gen_salt('sha256crypt'), gen_salt('sha512crypt');\nSELECT gen_salt('nope');",
    '1 des confidentiality, 1 md5 confidentiality, 1 sha-256 confidentiality, 1 sha-512 confidentiality, 2 unknown confidentiality');
  eq("SELECT crypt(p, gen_salt('md5'));", '1 md5 confidentiality');
  eq("SELECT crypt(\n  p,\n  gen_salt('xdes')\n);", '1 des confidentiality, 3 des confidentiality');
  eq("SELECT crypt(p, '$2a$06$abcdefghijklmnopqrstuv'), crypt(q, '$2b$10$x');", '1 bcrypt confidentiality');
  eq("SELECT crypt(p, '$1$saltsalt'), crypt(q, '$5$rounds=5000$s'), crypt(r, '$6$s');", '1 md5 confidentiality, 1 sha-256 confidentiality, 1 sha-512 confidentiality');
  eq("SELECT crypt(p, 'ab'), crypt(q, '_J9..abcd');", '1 des confidentiality');
  eq("SELECT crypt(p, '$argon2id$v=19');", '1 unknown confidentiality');
  eq(L("INSERT INTO users VALUES (crypt('x', gen_salt('bf')));", 'SELECT 1 FROM users WHERE pw = crypt($1, pw);'), '1 bcrypt confidentiality, 2 bcrypt confidentiality');
  eq(L("SELECT gen_salt('bf'), gen_salt('md5');", 'SELECT crypt(p, stored);'), '1 bcrypt confidentiality, 1 md5 confidentiality, 2 bcrypt confidentiality, 2 md5 confidentiality');
  eq('SELECT 1 FROM users WHERE pw = crypt($1, pw);', '1 unknown confidentiality');
  eq(L("-- gen_salt('md5')", "SELECT 'gen_salt(''des'')';", 'SELECT crypt($1, pw);'), '3 unknown confidentiality');
  eq(L("v_salt text := '$1$abc';", 'SELECT crypt(p, v_salt);'), '2 md5 confidentiality');
  eq("SELECT gen_salt(v_type), crypt(p, gen_salt(kind));", '1 unknown confidentiality');
  assert.deepEqual(vias("SELECT gen_salt('bf');"), ['pgcrypto gen_salt bf']);
});

test('encrypt and decrypt: pgcrypto, ClickHouse, Snowflake, MySQL ENCRYPT', () => {
  // pgcrypto (data, key, type): AES sized by its key
  const k = (hex) => `decode('${hex}', 'hex')`;
  eq(L(`SELECT encrypt('d', ${k(HEX(32))}, 'aes');`, `SELECT encrypt('d', ${k(HEX(48))}, 'aes-cbc');`, `SELECT decrypt(c, ${k(HEX(64))}, 'aes-ecb/pad:none');`, `SELECT encrypt('d', ${k(HEX(30))}, 'aes');`),
    '1 aes-128 confidentiality, 2 aes-192 confidentiality, 3 aes-256 confidentiality, 4 aes-unknown confidentiality');
  eq("SELECT encrypt('d', 'sixteen byte key', 'aes'), encrypt('d', 'a key of exactly thirty-two by!!', 'aes-cbc/pad:pkcs');", '1 aes-128 confidentiality, 1 aes-256 confidentiality');
  eq("SELECT encrypt('d', '24 bytes of key material', 'aes');", '1 aes-192 confidentiality');
  eq("SELECT encrypt('d', 'short', 'aes');", '1 aes-unknown confidentiality');
  eq("SELECT encrypt('d', digest('passphrase', 'sha256'), 'aes');", '1 aes-256 confidentiality, 1 sha-256 integrity');
  eq("SELECT encrypt('d', digest('passphrase', 'md5'), 'aes');", '1 aes-128 confidentiality, 1 md5 integrity');
  eq("SELECT encrypt('d', '\\x" + HEX(32) + "'::bytea, 'aes');", '1 aes-128 confidentiality');
  eq("SELECT encrypt('d', decode('" + Buffer.alloc(32, 7).toString('base64') + "', 'base64'), 'aes');", '1 aes-256 confidentiality');
  eq("SELECT encrypt('d', gen_random_bytes(32), 'aes'), encrypt('e', convert_to('sixteen byte key', 'utf8'), 'aes');", '1 aes-128 confidentiality, 1 aes-256 confidentiality');
  eq(L(`v_key bytea := ${k(HEX(64))};`, "SELECT encrypt(x, v_key, 'aes');"), '2 aes-256 confidentiality');
  eq("SELECT encrypt(x, k, 'bf');\nSELECT encrypt(y, k, '3des'), encrypt(z, k, 'des-cbc');", '1 unknown confidentiality, 2 3des confidentiality, 2 des confidentiality');
  eq("SELECT encrypt(x, key := k, type := 'aes');\nSELECT decrypt(y, k, v_type);", '1 aes-unknown confidentiality, 2 unknown confidentiality');
  eq(L("v_type text := 'aes-cbc';", `v_key bytea := ${k(HEX(32))};`, 'SELECT encrypt(x, v_key, v_type);'), '3 aes-128 confidentiality');
  assert.deepEqual(vias(`SELECT encrypt('d', ${k(HEX(64))}, 'aes');`), ['pgcrypto encrypt aes, 256-bit key']);
  eq(`SELECT encrypt_iv('d', ${k(HEX(64))}, '\\x00', 'aes-cbc');\nSELECT decrypt_iv(c, k, iv, 'bf');`, '1 aes-256 confidentiality, 2 unknown confidentiality');
  eq("SELECT encrypt_iv('d', k, iv, '3des');", '1 3des confidentiality');
  // ClickHouse: the mode first
  eq("SELECT encrypt('aes-256-gcm', ssn, k, iv), decrypt('aes-128-cbc', c, k), tryDecrypt('aes-192-ofb', c, k);", '1 aes-128 confidentiality, 1 aes-192 confidentiality, 1 aes-256 confidentiality');
  eq("SELECT aes_encrypt_mysql('aes-256-ecb', x, k), aes_decrypt_mysql('aes-128-cbc', y, k);\nSELECT aes_encrypt_mysql(mode, z, k);", '1 aes-128 confidentiality, 1 aes-256 confidentiality, 2 unknown confidentiality');
  eq(L("SET mode = 'des-ede3-cbc';", 'SELECT encrypt(mode, x, k);'), '2 3des confidentiality');
  // Snowflake: ENCRYPT (value, passphrase[, aad, method]) is AES-256-GCM
  eq('SELECT ENCRYPT(ssn, $passphrase), DECRYPT(c, $passphrase), TRY_DECRYPT(c, $p) FROM t;', '1 aes-256 confidentiality');
  eq("SELECT ENCRYPT(ssn, 'a long passphrase here', 'aad', 'AES-GCM');", '1 aes-256 confidentiality');
  assert.deepEqual(vias('SELECT DECRYPT(c, $p);'), ['Snowflake decrypt, AES-256-GCM']);
  // MySQL ENCRYPT (str[, salt]): Unix crypt
  eq("SELECT ENCRYPT('pw');", '1 des confidentiality');
  eq("SELECT ENCRYPT('pw', 'ab'), ENCRYPT('pw', '$6$salt$'), ENCRYPT('pw', '$1$s$');", '1 des confidentiality, 1 md5 confidentiality, 1 sha-512 confidentiality');
  eq("SELECT ENCRYPT(pw, salt_col) FROM `users`;", '1 des confidentiality');
  eq('SELECT DECRYPT(c, k) FROM `t`;', '1 aes-256 confidentiality');
  none('SELECT DECRYPT(c) FROM t;');
});

test('pgp: symmetric and public-key, the cipher and the S2K digest their options name', () => {
  eq("SELECT pgp_sym_encrypt(ssn, 'pass');", '1 aes-128 confidentiality, 1 pgp confidentiality');
  eq("SELECT pgp_sym_encrypt(ssn, 'pass', 'compress-algo=1, cipher-algo=aes256');", '1 aes-256 confidentiality, 1 pgp confidentiality');
  eq("SELECT pgp_sym_encrypt(ssn, 'pass', 'cipher-algo=3des, s2k-digest-algo=md5'), pgp_sym_encrypt_bytea(b, 'p', 'cipher-algo = aes192');", '1 3des confidentiality, 1 aes-192 confidentiality, 1 md5 confidentiality, 1 pgp confidentiality');
  eq("SELECT pgp_sym_encrypt(ssn, 'pass', 'cipher-algo=bf');", '1 pgp confidentiality');
  eq("SELECT pgp_sym_encrypt(ssn, 'p', 's2k-digest-algo=sha1, cipher-algo=aes');", '1 aes-128 confidentiality, 1 pgp confidentiality, 1 sha1 confidentiality');
  eq(L("SELECT pgp_sym_encrypt(a, 'p', 'cipher-algo=aes256');", "SELECT pgp_sym_decrypt(b::bytea, 'p');"), '1 aes-256 confidentiality, 1 pgp confidentiality, 2 aes-256 confidentiality, 2 pgp confidentiality');
  eq("SELECT pgp_sym_decrypt(b, 'p');", '1 aes-128 confidentiality, 1 pgp confidentiality');
  eq(L("v_opts text := 'cipher-algo=aes256';", 'SELECT pgp_sym_encrypt(a, k, v_opts);'), '2 aes-256 confidentiality, 2 pgp confidentiality');
  eq("SELECT pgp_pub_encrypt(ssn, dearmor(pubkey)), pgp_pub_decrypt_bytea(c, dearmor(k), 'pw', 'cipher-algo=aes256');", '1 aes-128 confidentiality, 1 aes-256 confidentiality, 1 pgp confidentiality');
  eq('SELECT pgp_key_id(dearmor(k));', '1 pgp identity');
  assert.deepEqual(vias("SELECT pgp_sym_decrypt(b, 'p');"), ['pgcrypto cipher-algo aes128', 'pgcrypto pgp_sym_decrypt']);
});

test('pgsodium and pgjwt', () => {
  eq('SELECT pgsodium.crypto_aead_det_encrypt(m, ad, kid), crypto_secretbox(m, n, k), crypto_box(m, n, pk, sk), crypto_box_seal(m, pk);',
    '1 chacha20-poly1305 confidentiality, 1 nacl-box confidentiality, 1 xsalsa20-poly1305 confidentiality');
  eq('SELECT crypto_sign_detached(m, sk), crypto_auth(m, k), crypto_auth_hmacsha256(m, k), crypto_auth_hmacsha512_verify(h, m, k);', '1 hmac-sha256 integrity, 1 hmac-sha512 integrity, 1 nacl-sign identity');
  eq('SELECT crypto_generichash(m), crypto_pwhash_str(p), crypto_kx_new_keypair(), crypto_hash_sha256(m), crypto_hash_sha512(m), crypto_kdf_derive_from_key(32, 1, c, k);',
    '1 argon2 confidentiality, 1 blake2 confidentiality, 1 blake2 integrity, 1 sha-256 integrity, 1 sha-512 integrity, 1 x25519 confidentiality');
  eq('SELECT crypto_aead_ietf_encrypt(m, a, n, k), crypto_signcrypt_sign_before(a, b), crypto_stream_xchacha20_xor(m, n, k), crypto_secretstream_xchacha20poly1305_init_push(k);',
    '1 chacha20-poly1305 confidentiality, 1 ed25519 identity');
  none("SELECT 'crypto_box(m)' AS doc, crypto_boxes FROM t;");
  // pgjwt
  eq("SELECT sign(json_build_object('sub', id), 'secret', 'HS512') FROM users;", '1 jwt-hs identity');
  eq("SELECT verify(token, 'secret', 'HS256'), sign(p, s, 'RS256');", '1 jwt-hs identity, 1 jwt-rs identity');
  eq("SELECT jwt.sign(row_to_json(r), current_setting('app.jwt_secret')) FROM r;", '1 jwt-hs identity');
  eq("SELECT extensions.verify(t, s);", '1 jwt-hs identity');
  eq('CREATE EXTENSION IF NOT EXISTS pgjwt;\nSELECT sign(p, s);', '2 jwt-hs identity');
  none('SELECT sign(balance), sign(a - b) FROM accounts;');
  none('SELECT sign(p, s), verify(t, s) FROM t;');
  none("SELECT jwt_label, 'pgjwt' FROM t;");
  assert.deepEqual(vias("SELECT verify(t, s, 'HS256');\nSELECT jwt.sign(p, s);"), ['pgjwt verify HS256', 'pgjwt sign, HS256 by default']);
});

test('MySQL and MariaDB: AES_ENCRYPT and block_encryption_mode, DES, PASSWORD, enterprise functions', () => {
  eq("SELECT AES_ENCRYPT('text', 'key');", '1 aes-128 confidentiality');
  eq(L("SET block_encryption_mode = 'aes-256-cbc';", "SELECT AES_ENCRYPT('x', UNHEX(SHA2('pw', 512)), RANDOM_BYTES(16));", 'SELECT AES_DECRYPT(c, k, iv);'),
    '1 aes-256 confidentiality, 2 aes-256 confidentiality, 2 sha-512 integrity, 3 aes-256 confidentiality');
  eq(L("SET @@SESSION.block_encryption_mode := 'aes-192-ecb';", 'SELECT AES_ENCRYPT(a, k);'), '1 aes-192 confidentiality, 2 aes-192 confidentiality');
  eq(L("-- SET block_encryption_mode = 'aes-256-cbc';", 'SELECT AES_ENCRYPT(a, k);'), '2 aes-128 confidentiality');
  eq("SELECT AES_ENCRYPT(ssn, 'a key of exactly thirty-two by!!') FROM `people`;", '1 aes-128 confidentiality');
  // Spark and Databricks: the size of its key
  eq("SELECT base64(aes_encrypt(ssn, 'abcdefghijklmnopqrstuvwxyz012345', 'GCM')) FROM people;", '1 aes-256 confidentiality');
  eq("SELECT aes_encrypt(ssn, '0123456789abcdef', 'ECB');", '1 aes-128 confidentiality');
  eq("SELECT aes_decrypt(c, key_col, 'CBC', 'PKCS');", '1 aes-unknown confidentiality');
  eq('SELECT try_aes_decrypt(c, key_col) FROM t;', '1 aes-unknown confidentiality');
  eq("SELECT try_aes_decrypt(unbase64(c), '0123456789abcdef01234567') FROM t;", '1 aes-192 confidentiality');
  eq("CREATE TABLE p USING DELTA AS SELECT aes_encrypt(ssn, k) AS e FROM raw;", '1 aes-unknown confidentiality');
  eq("SELECT aes_encrypt(ssn, unhex('" + HEX(64) + "')) FROM t TBLPROPERTIES ('a' = 'b');", '1 aes-256 confidentiality');
  // neither: MySQL's default, and the key's own size when it shows one
  eq("SELECT aes_encrypt(ssn, 'a key of exactly thirty-two by!!');", '1 aes-128 confidentiality, 1 aes-256 confidentiality');
  eq("SELECT aes_encrypt(ssn, unhex(sha2('pass', 256)));", '1 aes-128 confidentiality, 1 aes-256 confidentiality, 1 sha-256 integrity');
  assert.deepEqual(vias("SELECT AES_ENCRYPT('t', k);"), ['MySQL aes_encrypt, aes-128-ecb by default']);
  eq("SELECT DES_ENCRYPT('x', 'k'), DES_DECRYPT(c);", '1 3des confidentiality, 1 des confidentiality');
  eq("SET PASSWORD FOR 'a'@'%' = PASSWORD('x');\nSELECT OLD_PASSWORD('y');", '1 sha1 confidentiality, 2 unknown confidentiality');
  eq("CREATE USER u IDENTIFIED VIA ed25519 USING PASSWORD('secret');", '1 ed25519 identity');
  none('CREATE TABLE password (id int);\nSELECT check_password(x), password FROM t;');
  eq("SELECT create_asymmetric_priv_key('RSA', 2048), create_asymmetric_pub_key('DSA', k);\nSELECT create_asymmetric_priv_key('EC', k);", '1 dsa identity, 1 rsa identity, 2 unknown identity');
  eq("SELECT asymmetric_encrypt('RSA', 'x', pub), asymmetric_decrypt('RSA', c, priv);", '1 rsa confidentiality');
  eq("SELECT asymmetric_sign('RSA', d, priv, 'SHA256'), asymmetric_verify('DSA', d, sig, pub, 'SHA1');", '1 dsa identity, 1 rsa identity, 1 sha-256 integrity, 1 sha1 integrity');
  eq("SELECT create_digest('SHA512', 'x'), create_dh_parameters(2048), asymmetric_derive(pub, priv);", '1 dh confidentiality, 1 sha-512 integrity');
});

test('MySQL and MariaDB accounts, TLS, encryption at rest, replication', () => {
  eq("CREATE USER 'app'@'%' IDENTIFIED WITH mysql_native_password BY 'x';", '1 sha1 confidentiality');
  eq("ALTER USER 'app'@'%' IDENTIFIED WITH 'caching_sha2_password' BY 'x';\nCREATE USER b IDENTIFIED WITH sha256_password;", '1 sha-256 confidentiality, 2 sha-256 confidentiality');
  eq("CREATE USER m IDENTIFIED VIA mysql_native_password USING PASSWORD('x') OR unix_socket OR ed25519 USING 'h';", '1 ed25519 identity, 1 sha1 confidentiality');
  eq("CREATE USER c IDENTIFIED WITH double_sha1_password BY 'a';\nCREATE USER d IDENTIFIED WITH bcrypt_password BY 'b';\nCREATE USER e IDENTIFIED WITH ssl_certificate CN 'svc';\nCREATE USER f IDENTIFIED WITH scram_sha256_password BY 'c';",
    '1 sha1 confidentiality, 2 bcrypt confidentiality, 3 x509-classic identity, 4 pbkdf2-sha256 confidentiality');
  eq("CREATE USER g IDENTIFIED WITH ssh_key BY KEY 'AAAAC3NzaFAKE' TYPE 'ssh-ed25519', KEY 'AAAAB3FAKE' TYPE 'ssh-rsa';", '1 ssh-ed25519 identity');
  eq("CREATE USER h IDENTIFIED WITH ssh_key BY KEY 'AAAAE2FAKE' TYPE 'ecdsa-sha2-nistp256';\nCREATE USER i IDENTIFIED WITH ssh_key BY KEY 'AAAAFAKE';", '1 ssh-ecdsa identity, 2 unknown identity');
  none("CREATE USER j IDENTIFIED WITH auth_socket;\nCREATE USER 'k' IDENTIFIED BY 'plain';\nSELECT 'IDENTIFIED WITH mysql_native_password';");
  eq("CREATE USER l IDENTIFIED BY PASSWORD '*" + 'A'.repeat(40) + "';", '1 sha1 confidentiality');
  none("CREATE USER l IDENTIFIED BY PASSWORD 'plain';");
  eq("CREATE USER a REQUIRE SSL;\nALTER USER b REQUIRE X509;\nGRANT ALL ON db.* TO c REQUIRE SUBJECT '/CN=c' AND ISSUER '/CN=ca';\nALTER USER d REQUIRE CIPHER 'X509-ECDHE';",
    '1 tls-classic confidentiality, 2 tls-classic confidentiality, 2 x509-classic identity, 3 tls-classic confidentiality, 3 x509-classic identity, 4 tls-classic confidentiality');
  none("CREATE USER a REQUIRE NONE;\nSELECT 'REQUIRE SSL';");
  eq("CREATE TABLE `t` (id int) ENGINE=InnoDB ENCRYPTION='Y';\nALTER TABLE t ENCRYPTION = 'y';\nCREATE TABLESPACE ts ADD DATAFILE 'ts.ibd' ENCRYPTION 'Y';\nCREATE SCHEMA s DEFAULT ENCRYPTION='Y';",
    '1 aes-256 confidentiality, 2 aes-256 confidentiality, 3 aes-256 confidentiality, 4 aes-256 confidentiality');
  eq("CREATE TABLE m (id int) ENGINE=InnoDB ENCRYPTED=YES ENCRYPTION_KEY_ID=2;", '1 aes-unknown confidentiality');
  none("ALTER TABLE t ENCRYPTION='N';\nUPDATE t SET encryption = 'Y';\nINSERT INTO t SELECT 1 WHERE ENCRYPTION = 'Y';\nSELECT 'ENCRYPTION=''Y''';");
  eq('ALTER INSTANCE ROTATE INNODB MASTER KEY;\nALTER INSTANCE ROTATE BINLOG MASTER KEY;\nALTER INSTANCE RELOAD TLS;', '1 aes-256 confidentiality, 2 aes-256 confidentiality, 3 tls-classic confidentiality');
  eq(L("CHANGE REPLICATION SOURCE TO SOURCE_HOST='db1', SOURCE_SSL=1, SOURCE_SSL_CA='certs/ca.pem',", "  SOURCE_SSL_CERT='certs/client-cert.pem', SOURCE_SSL_KEY='certs/client-key.pem', SOURCE_TLS_VERSION='TLSv1.3';"),
    '1 tls-classic confidentiality, 1 x509-classic identity, 2 private-key-file confidentiality, 2 tls-classic confidentiality, 2 x509-classic identity');
  eq("CHANGE MASTER TO MASTER_SSL=0, MASTER_SSL_KEY='/etc/mysql/client-key.pem', MASTER_SSL_CIPHER='ECDHE-RSA-AES256-SHA:DES-CBC3-SHA';", '1 3des confidentiality, 1 tls-classic confidentiality');
});

test('server settings set from SQL, by kind', () => {
  eq("ALTER SYSTEM SET password_encryption = 'md5';\nSET password_encryption TO 'scram-sha-256';\nALTER SYSTEM SET password_encryption = on;\nSET password_encryption = 'off';",
    '1 md5 confidentiality, 2 pbkdf2-sha256 confidentiality, 3 md5 confidentiality');
  eq('ALTER SYSTEM SET ssl = on;\nSET PERSIST require_secure_transport = ON;\nALTER SYSTEM SET ssl = off;', '1 tls-classic confidentiality, 2 tls-classic confidentiality');
  eq("ALTER SYSTEM SET ssl_ciphers = 'HIGH:MEDIUM:+3DES:!aNULL:!RC4';\nALTER SYSTEM SET ssl_min_protocol_version = 'TLSv1.2';\nSET GLOBAL tls_version = 'TLSv1.2,TLSv1.3';\nSET GLOBAL ssl_cipher = '';",
    '1 3des confidentiality, 1 tls-classic confidentiality, 2 tls-classic confidentiality, 3 tls-classic confidentiality');
  eq("SET GLOBAL ssl_cipher = 'RC4-SHA:AES128-SHA';", '1 rc4 confidentiality, 1 tls-classic confidentiality');
  eq("ALTER SYSTEM SET ssl_groups = 'X25519MLKEM768:X25519:prime256v1';\nALTER SYSTEM SET ssl_ecdh_curve = 'prime256v1';\nALTER SYSTEM SET ssl_groups = '';",
    '1 tls-pq-hybrid confidentiality, 2 tls-classic confidentiality');
  eq("ALTER SYSTEM SET ssl_cert_file = 'server.crt';\nALTER SYSTEM SET ssl_ca_file = '/etc/ssl/root.crt';\nSET GLOBAL ssl_ca = '';", '1 x509-classic identity, 2 x509-classic identity');
  eq("ALTER SYSTEM SET ssl_key_file = 'certs/server.key';\nALTER SYSTEM SET ssl_key_file = '/etc/ssl/private/server.key';\nSET GLOBAL ssl_key = 'C:\\mysql\\key.pem';\nSET GLOBAL ssl_key = '';\nSET GLOBAL admin_ssl_key = '~/k.pem';",
    '1 private-key-file confidentiality');
  eq("SET GLOBAL block_encryption_mode = 'aes-256-cbc';\nSET block_encryption_mode = 'des-ede3';", '1 aes-256 confidentiality, 2 3des confidentiality');
  eq("SET PERSIST_ONLY default_authentication_plugin = 'mysql_native_password';\nSET PERSIST authentication_policy = '*,caching_sha2_password,';", '1 sha1 confidentiality, 2 sha-256 confidentiality');
  eq("SET GLOBAL binlog_encryption = ON;\nSET GLOBAL innodb_redo_log_encrypt = 1;\nSET GLOBAL default_table_encryption = OFF;\nSET GLOBAL innodb_encrypt_tables = FORCE;\nSET GLOBAL encrypt_binlog = 0;",
    '1 aes-256 confidentiality, 2 aes-256 confidentiality, 4 aes-unknown confidentiality');
  eq("SET PERSIST caching_sha2_password_private_key_path = 'keys/private_key.pem';\nSET PERSIST sha256_password_private_key_path = '/var/lib/mysql/private_key.pem';",
    '1 private-key-file confidentiality, 1 rsa confidentiality, 2 rsa confidentiality');
  eq("ALTER SYSTEM SET TABLESPACE_ENCRYPTION_DEFAULT_ALGORITHM = 'AES256' SCOPE = SPFILE;\nALTER SYSTEM SET tablespace_encryption_default_algorithm = 'AES128';", '1 aes-256 confidentiality, 2 aes-128 confidentiality');
  // the forms a setting is written in
  eq("SET @@global.ssl_ca = 'ca.pem';\nSET @@ssl_cert = 'c.pem';\nSET SESSION block_encryption_mode := 'aes-128-ecb';\nALTER ROLE app SET password_encryption = 'md5';\nALTER DATABASE app SET password_encryption TO 'scram-sha-256';",
    '1 x509-classic identity, 2 x509-classic identity, 3 aes-128 confidentiality, 4 md5 confidentiality, 5 pbkdf2-sha256 confidentiality');
  eq("ALTER SYSTEM\n  SET ssl = on;\nSET GLOBAL ssl_ca = 'ca.pem', GLOBAL ssl_cert = 'c.pem';", '2 tls-classic confidentiality, 3 x509-classic identity');
  eq("SELECT set_config('password_encryption', 'md5', false), set_config('ssl', 'on', true), set_config('work_mem', '4MB', false);", '1 md5 confidentiality, 1 tls-classic confidentiality');
  // data, not settings: an UPDATE, a WHERE, an INSERT, a SHOW
  none("UPDATE servers SET ssl = 'on', ssl_ciphers = 'RC4';\nUPDATE servers\nSET password_encryption = 'md5'\nWHERE id = 1;");
  none("SELECT * FROM pg_settings WHERE password_encryption = 'md5';\nINSERT INTO settings (name, value) VALUES ('ssl_ciphers', 'RC4');\nSHOW ssl;\nSELECT current_setting('ssl');");
  none("INSERT INTO s (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET ssl = 'on';");
  none("SELECT a, ssl = 'on' FROM t;");
  none("SET work_mem = '64MB';\nSET search_path TO app;");
});

test('role passwords: PostgreSQL and Redshift hashes written into SQL', () => {
  eq("CREATE ROLE app LOGIN PASSWORD 'md5" + HEX(32) + "';", '1 md5 confidentiality');
  eq("ALTER ROLE app WITH ENCRYPTED PASSWORD 'SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:c2VydmVy';", '1 pbkdf2-sha256 confidentiality');
  eq("SELECT 1;\nCREATE USER etl PASSWORD 'sha256|Plaintext1';\nCREATE GROUP g WITH PASSWORD 'md5" + HEX(32) + "';", '2 sha-256 confidentiality, 3 md5 confidentiality');
  none("ALTER USER app WITH PASSWORD 'correct horse';\nCREATE ROLE r PASSWORD 'md5short';");
  none("SELECT rolname FROM pg_authid WHERE rolpassword = 'md5x' OR PASSWORD 'md5" + HEX(32) + "' IS NULL;");
  assert.deepEqual(vias("CREATE ROLE app PASSWORD 'md5" + HEX(32) + "';"), ['role password hash']);
});

test('password hashes written into SQL: seed rows and fixtures, in their whole forms', () => {
  const bc = '$2b$12$' + 'abcdefghijklmnopqrstuv'.repeat(3).slice(0, 53);
  eq(`INSERT INTO users (email, password) VALUES ('a@example.com', '${bc}');`, '1 bcrypt confidentiality');
  eq(`INSERT INTO users VALUES ('b', '$2y$10$${'x'.repeat(53)}');`, '1 bcrypt confidentiality');
  none(`INSERT INTO users VALUES ('c', '$2b$12$short'), ('d', '$2b$5$${'x'.repeat(53)}'), ('e', '$2b$12$${'x'.repeat(54)}');`);
  eq(`INSERT INTO u VALUES ('$6$saltsalt$${'A'.repeat(86)}');\nINSERT INTO u VALUES ('$5$rounds=5000$salt$${'B'.repeat(43)}');\nINSERT INTO u VALUES ('$1$abcdefgh$${'C'.repeat(22)}');`,
    '1 sha-512 confidentiality, 2 sha-256 confidentiality, 3 md5 confidentiality');
  none(`INSERT INTO u VALUES ('$6$salt'), ('$1$x$short'), ('x$6$s$${'A'.repeat(86)}');`);
  eq(`INSERT INTO u VALUES ('$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$${'R'.repeat(43)}');`, '1 argon2 confidentiality');
  none("INSERT INTO u VALUES ('$argon2id$'), ('argon2id');");
  eq(`INSERT INTO ldap VALUES ('{SSHA}${'Q'.repeat(28)}'), ('{SHA256}${'W'.repeat(44)}');\nINSERT INTO ldap VALUES ('{MD5}${'E'.repeat(24)}');`, '1 sha-256 confidentiality, 1 sha1 confidentiality, 2 md5 confidentiality');
  eq(`INSERT INTO auth_user (password) VALUES ('pbkdf2_sha256$600000$salt$${'Z'.repeat(44)}'), ('pbkdf2_sha1$10000$s$${'Y'.repeat(28)}');`, '1 pbkdf2-sha1 confidentiality, 1 pbkdf2-sha256 confidentiality');
  none("INSERT INTO docs VALUES ('{SSHA} is the salted SHA-1 scheme'), ('pbkdf2_sha256$ prefix');");
  assert.deepEqual(vias(`SELECT '${bc}';`), ['password hash 2b']);
});

test('PostgreSQL connections: subscriptions, foreign servers, user mappings, dblink', () => {
  eq("CREATE SUBSCRIPTION s CONNECTION 'host=db1 dbname=app sslmode=verify-full sslcert=certs/client.crt sslkey=certs/client.key sslrootcert=/etc/ssl/root.crt' PUBLICATION p;",
    '1 private-key-file confidentiality, 1 tls-classic confidentiality, 1 x509-classic identity');
  eq("CREATE SERVER s FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host 'db2', sslmode 'require');\nCREATE USER MAPPING FOR app SERVER s OPTIONS (user 'a', sslkey '/etc/k.key', sslcert 'c.crt');",
    '1 tls-classic confidentiality, 2 x509-classic identity');
  eq("SELECT dblink_connect('c', 'host=db3 sslmode=require');\nALTER SUBSCRIPTION s CONNECTION 'postgresql://db?sslmode=verify-ca&sslcrl=crl.pem';", '1 tls-classic confidentiality, 2 tls-classic confidentiality, 2 x509-classic identity');
  none("CREATE SUBSCRIPTION s CONNECTION 'host=db1 sslmode=disable' PUBLICATION p;\nCREATE SERVER t OPTIONS (sslmode 'prefer');");
  none("INSERT INTO docs VALUES ('sslmode=require sslcert=c.crt');\nSELECT 'sslkey=k.key';");
});

test('SQL Server: HASHBYTES, keys, certificates, Always Encrypted, endpoints', () => {
  eq("SELECT HASHBYTES('SHA2_256', @x), HASHBYTES('SHA2_512', @y), HASHBYTES('SHA1', @z), HASHBYTES('SHA', @w), HASHBYTES(N'MD5', @v);\nSELECT HASHBYTES('MD2', @u), HASHBYTES ('MD4', @t);",
    '1 md5 integrity, 1 sha-256 integrity, 1 sha-512 integrity, 1 sha1 integrity, 2 unknown integrity');
  eq(L("DECLARE @alg NVARCHAR(10) = N'SHA2_512';", "SET @alg2 = 'MD5';", 'SELECT HASHBYTES(@alg, @x), HASHBYTES(@alg2, @y);', 'SELECT HASHBYTES(@other, @z);'), '3 md5 integrity, 3 sha-512 integrity, 4 unknown integrity');
  eq('SELECT ENCRYPTBYCERT(CERT_ID(\'c\'), @x), DECRYPTBYCERT(CERT_ID(\'c\'), @y), ENCRYPTBYASYMKEY(ASYMKEY_ID(\'k\'), @z), DECRYPTBYASYMKEY(ASYMKEY_ID(\'k\'), @w);', '1 rsa confidentiality');
  eq("SELECT SIGNBYCERT(CERT_ID('c'), @x), VERIFYSIGNEDBYCERT(CERT_ID('c'), @x, @s), SIGNBYASYMKEY(ASYMKEY_ID('k'), @x), IS_OBJECTSIGNED('OBJECT', 1, 'certificate', 0x00);", '1 rsa identity');
  const keys = L(
    'CREATE SYMMETRIC KEY SsnKey WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE SsnCert;',
    'CREATE SYMMETRIC KEY [OldKey] WITH ALGORITHM = TRIPLE_DES ENCRYPTION BY PASSWORD = \'x\';',
    'OPEN SYMMETRIC KEY SsnKey DECRYPTION BY CERTIFICATE SsnCert;',
    "SELECT ENCRYPTBYKEY(KEY_GUID('SsnKey'), @ssn), ENCRYPTBYKEY(KEY_GUID(N'OldKey'), @x);",
    'SELECT CONVERT(varchar, DECRYPTBYKEY(ssn_enc)) FROM people;',
    "SELECT DECRYPTBYKEYAUTOCERT(CERT_ID('SsnCert'), NULL, ssn_enc);",
    "SELECT ENCRYPTBYKEY(KEY_GUID('Missing'), @x);");
  eq(keys, '1 aes-256 confidentiality, 1 rsa confidentiality, 2 3des confidentiality, 3 rsa confidentiality, 4 3des confidentiality, 4 aes-256 confidentiality, 5 3des confidentiality, 5 aes-256 confidentiality, 6 3des confidentiality, 6 aes-256 confidentiality, 6 rsa confidentiality, 7 3des confidentiality, 7 aes-256 confidentiality');
  // the key named is the key used: only its cipher
  eq(L('CREATE SYMMETRIC KEY SsnKey WITH ALGORITHM = AES_256 ENCRYPTION BY PASSWORD = \'p\';', 'CREATE SYMMETRIC KEY OldKey WITH ALGORITHM = DES ENCRYPTION BY PASSWORD = \'p\';', "SELECT ENCRYPTBYKEY(KEY_GUID('ssnkey'), @ssn);", "SELECT ENCRYPTBYKEY(KEY_GUID('OldKey'), @x);"),
    '1 aes-256 confidentiality, 2 des confidentiality, 3 aes-256 confidentiality, 4 des confidentiality');
  eq("SELECT ENCRYPTBYKEY(KEY_GUID('k'), @x), DECRYPTBYKEY(c);", '1 unknown confidentiality');
  eq("-- CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256\nSELECT DECRYPTBYKEY(c);", '2 unknown confidentiality');
  eq("CREATE SYMMETRIC KEY #tmp WITH ALGORITHM = RC4_128 ENCRYPTION BY PASSWORD = 'p';\nSELECT ENCRYPTBYKEY(KEY_GUID('#tmp'), @x);", '1 rc4 confidentiality, 2 rc4 confidentiality');
  eq("SELECT ENCRYPTBYPASSPHRASE('p', @x), DECRYPTBYPASSPHRASE('p', @y);\nSELECT PWDENCRYPT(@p), PWDCOMPARE(@p, hash);", '1 aes-256 confidentiality, 2 sha-512 confidentiality');
  assert.deepEqual(vias("SELECT ENCRYPTBYPASSPHRASE('p', @x);"), ['T-SQL EncryptByPassPhrase, AES-256 on SQL Server 2017 and later']);
  // ALGORITHM = …: symmetric, asymmetric, database encryption keys, backups, Always Encrypted
  eq(L('CREATE SYMMETRIC KEY a WITH ALGORITHM = AES_128 ENCRYPTION BY PASSWORD = \'p\';', 'CREATE SYMMETRIC KEY b WITH ALGORITHM = DESX, KEY_SOURCE = \'s\' ENCRYPTION BY PASSWORD = \'p\';', 'CREATE SYMMETRIC KEY c WITH ALGORITHM = RC2 ENCRYPTION BY PASSWORD = \'p\';', 'CREATE ASYMMETRIC KEY d WITH ALGORITHM = RSA_2048;', 'CREATE DATABASE ENCRYPTION KEY WITH ALGORITHM = AES_192 ENCRYPTION BY SERVER CERTIFICATE TdeCert;', "BACKUP DATABASE app TO DISK = 'x.bak' WITH ENCRYPTION (ALGORITHM = TRIPLE_DES_3KEY, SERVER CERTIFICATE = BackupCert);"),
    '1 aes-128 confidentiality, 2 des confidentiality, 3 unknown confidentiality, 4 rsa identity, 5 aes-192 confidentiality, 5 rsa confidentiality, 6 3des confidentiality, 6 rsa confidentiality');
  eq("CREATE COLUMN ENCRYPTION KEY cek WITH VALUES (COLUMN_MASTER_KEY = cmk, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x01);", '1 rsa-oaep confidentiality');
  eq("CREATE TABLE p (ssn char(11) ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = cek, ENCRYPTION_TYPE = DETERMINISTIC, ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256'));", '1 aes-256 confidentiality, 1 hmac-sha256 integrity');
  none("UPDATE settings SET algorithm = AES_128;\nSELECT * FROM keys WHERE ALGORITHM = AES_256;\nALTER TABLE t ADD c int, ALGORITHM=INPLACE;\nCREATE ALGORITHM = MERGE VIEW v AS SELECT 1;\nSELECT ALGORITHM = 'AES_256';");
  none("INSERT INTO k (a) SELECT x FROM y WHERE ALGORITHM = 'RSA_OAEP';");
  // certificates, asymmetric keys and their key files
  eq("CREATE CERTIFICATE SsnCert WITH SUBJECT = 'SSN';\nALTER CERTIFICATE SsnCert WITH PRIVATE KEY (FILE = 'certs/ssn.pvk', DECRYPTION BY PASSWORD = 'p');\nBACKUP CERTIFICATE SsnCert TO FILE = 'out/ssn.cer' WITH PRIVATE KEY (FILE = 'out/ssn.pvk', ENCRYPTION BY PASSWORD = 'p');",
    '1 x509-classic identity, 2 private-key-file confidentiality, 2 x509-classic identity, 3 x509-classic identity');
  eq("CREATE CERTIFICATE c FROM FILE = 'C:\\certs\\c.cer' WITH PRIVATE KEY (FILE = 'C:\\certs\\c.pvk', DECRYPTION BY PASSWORD = 'p');\nCREATE CERTIFICATE d FROM FILE = '/var/opt/mssql/d.cer';", '1 x509-classic identity, 2 x509-classic identity');
  eq(L('CREATE CERTIFICATE e', "  FROM FILE = 'certs/e.cer'", "  WITH PRIVATE KEY (FILE = 'certs/e.pvk', DECRYPTION BY PASSWORD = 'p')", 'GO', "CREATE CERTIFICATE f FROM FILE = 'f.cer'"), '1 private-key-file confidentiality, 1 x509-classic identity, 5 x509-classic identity');
  eq("CREATE ASYMMETRIC KEY k FROM FILE = 'keys/signing.snk';\nCREATE ASYMMETRIC KEY m FROM EXECUTABLE FILE = 'C:\\keys\\m.snk';\nCREATE ASYMMETRIC KEY n FROM FILE = 'keys/n.cer';\nCREATE ASYMMETRIC KEY o FROM PROVIDER ekm WITH PROVIDER_KEY_NAME = 'o';",
    '1 private-key-file confidentiality, 1 rsa identity, 2 rsa identity, 3 rsa identity, 4 rsa identity');
  eq("CREATE ASYMMETRIC KEY p WITH ALGORITHM = RSA_3072 ENCRYPTION BY PASSWORD = 'x';\nCREATE ASYMMETRIC KEY q FROM FILE = 'q.pub' WITH PRIVATE KEY (FILE = 'keys/q.pvk', DECRYPTION BY PASSWORD = 'p');", '1 rsa identity, 2 private-key-file confidentiality, 2 rsa identity');
  eq('CREATE MASTER KEY ENCRYPTION BY PASSWORD = \'x\';\nALTER SERVICE MASTER KEY REGENERATE;\nOPEN MASTER KEY DECRYPTION BY PASSWORD = \'x\';', '1 aes-256 confidentiality, 2 aes-256 confidentiality');
  eq("CREATE COLUMN MASTER KEY cmk WITH (KEY_STORE_PROVIDER_NAME = N'MSSQL_CERTIFICATE_STORE', KEY_PATH = N'CurrentUser/My/ABC');\nCREATE COLUMN MASTER KEY k2 WITH (KEY_STORE_PROVIDER_NAME = N'AZURE_KEY_VAULT', KEY_PATH = N'https://v.example.net/keys/k');",
    '1 rsa confidentiality, 1 x509-classic identity, 2 rsa confidentiality');
  eq('ADD SIGNATURE TO dbo.Proc BY CERTIFICATE c;\nADD COUNTER SIGNATURE TO dbo.P2 BY ASYMMETRIC KEY k;', '1 rsa identity, 1 x509-classic identity'.replace(', 1 x509-classic identity', '') + ', 2 rsa identity');
  eq('CREATE ENDPOINT m STATE = STARTED AS TCP (LISTENER_PORT = 7022) FOR DATABASE_MIRRORING (AUTHENTICATION = CERTIFICATE MirrorCert, ENCRYPTION = REQUIRED ALGORITHM AES);\nALTER ENDPOINT m FOR DATABASE_MIRRORING (AUTHENTICATION = WINDOWS NEGOTIATE CERTIFICATE c, ENCRYPTION = SUPPORTED ALGORITHM RC4 AES);',
    '1 aes-unknown confidentiality, 1 x509-classic identity, 2 aes-unknown confidentiality, 2 rc4 confidentiality, 2 x509-classic identity');
  eq("CREATE LOGIN a WITH PASSWORD = 0x0100" + HEX(48) + " HASHED;\nCREATE LOGIN b WITH PASSWORD = 0x0200" + HEX(64) + " HASHED;\nCREATE LOGIN c WITH PASSWORD = 'plain';", '1 sha1 confidentiality, 2 sha-512 confidentiality');
});

test('Oracle: DBMS_CRYPTO, its constants and the variables holding them', () => {
  const pkg = L(
    'CREATE OR REPLACE PACKAGE BODY sec AS',
    '  l_mode PLS_INTEGER := DBMS_CRYPTO.ENCRYPT_AES256',
    '                      + DBMS_CRYPTO.CHAIN_CBC',
    '                      + DBMS_CRYPTO.PAD_PKCS5;',
    '  FUNCTION h(p RAW) RETURN RAW IS BEGIN RETURN DBMS_CRYPTO.HASH(p, DBMS_CRYPTO.HASH_SH1); END;',
    '  FUNCTION e(p RAW, k RAW) RETURN RAW IS BEGIN RETURN DBMS_CRYPTO.ENCRYPT(src => p, typ => l_mode, key => k); END;',
    '  FUNCTION m(p RAW, k RAW) RETURN RAW IS BEGIN RETURN DBMS_CRYPTO.MAC(p, DBMS_CRYPTO.HMAC_SH256, k); END;',
    'END;');
  eq(pkg, '5 sha1 integrity, 6 aes-256 confidentiality, 7 hmac-sha256 integrity');
  eq("SELECT DBMS_CRYPTO.HASH(UTL_RAW.CAST_TO_RAW(x), 3), dbms_crypto.hash(y, 2), DBMS_CRYPTO.Hash(z, DBMS_CRYPTO.HASH_SH512) FROM dual;", '1 md5 integrity, 1 sha-512 integrity, 1 sha1 integrity');
  eq("SELECT DBMS_CRYPTO.HASH(src => x, typ => DBMS_CRYPTO.HASH_SH256), SYS.DBMS_CRYPTO.HASH(y, DBMS_CRYPTO.HASH_SH384) FROM dual;\nSELECT DBMS_CRYPTO.HASH(z, DBMS_CRYPTO.HASH_MD4) FROM dual;", '1 sha-256 integrity, 1 sha-384 integrity, 2 unknown integrity');
  eq(L('c_typ CONSTANT PLS_INTEGER := DBMS_CRYPTO.HASH_MD5;', 'x := DBMS_CRYPTO.HASH(src, sec.c_typ);'), '2 md5 integrity');
  // a typ passed in from outside: the constants of that kind the file uses, else unknown
  eq(L('h := DBMS_CRYPTO.HASH(src, p_typ);', 'IF p_typ = DBMS_CRYPTO.HASH_SH256 THEN NULL; END IF;'), '1 sha-256 integrity');
  eq(L('h := DBMS_CRYPTO.HASH(src, p_typ);', "s := 'DBMS_CRYPTO.HASH_MD5';"), '1 unknown integrity');
  eq('h := DBMS_CRYPTO.MAC(src, 1, k); g := DBMS_CRYPTO.MAC(src, DBMS_CRYPTO.HMAC_SH1, k); f := DBMS_CRYPTO.MAC(src, DBMS_CRYPTO.HMAC_SH512, k);', '1 hmac-md5 integrity, 1 hmac-sha1 integrity, 1 hmac-sha512 integrity');
  eq("r := DBMS_CRYPTO.ENCRYPT(src, DBMS_CRYPTO.ENCRYPT_DES + DBMS_CRYPTO.CHAIN_CBC + DBMS_CRYPTO.PAD_PKCS5, k);\nr := DBMS_CRYPTO.DECRYPT(src, DBMS_CRYPTO.DES3_CBC_PKCS5, k);\nr := DBMS_CRYPTO.ENCRYPT(src, DBMS_CRYPTO.ENCRYPT_RC4, k);",
    '1 des confidentiality, 2 3des confidentiality, 3 rc4 confidentiality');
  eq("r := DBMS_CRYPTO.ENCRYPT(src, 4360, k);\nr := DBMS_CRYPTO.ENCRYPT(src, DBMS_CRYPTO.ENCRYPT_PBE_MD5DES, k);\nr := DBMS_CRYPTO.ENCRYPT(src, DBMS_CRYPTO.ENCRYPT_3DES_2KEY + DBMS_CRYPTO.CHAIN_ECB, k);",
    '1 aes-256 confidentiality, 2 des confidentiality, 2 md5 confidentiality, 3 3des confidentiality');
  eq("r := DBMS_CRYPTO.ENCRYPT(src, DBMS_CRYPTO.ENCRYPT_AES + DBMS_CRYPTO.CHAIN_CBC, HEXTORAW('" + HEX(32) + "'));\nr := DBMS_CRYPTO.ENCRYPT(src, DBMS_CRYPTO.ENCRYPT_AES, k);\nr := DBMS_CRYPTO.DECRYPT(src, DBMS_CRYPTO.ENCRYPT_AES128, k);\nr := DBMS_CRYPTO.DECRYPT(src, DBMS_CRYPTO.ENCRYPT_AES192, k);",
    '1 aes-128 confidentiality, 2 aes-unknown confidentiality, 3 aes-128 confidentiality, 4 aes-192 confidentiality');
  eq(L("l_key RAW(32) := UTL_I18N.STRING_TO_RAW('a key of exactly thirty-two by!!', 'AL32UTF8');", 'r := DBMS_CRYPTO.ENCRYPT(src => s, typ => DBMS_CRYPTO.ENCRYPT_AES + DBMS_CRYPTO.PAD_ZERO, key => l_key);'), '2 aes-256 confidentiality');
  eq('r := DBMS_CRYPTO.ENCRYPT(src, p_mode, k);', '1 unknown confidentiality');
  none('n := DBMS_CRYPTO.RANDOMBYTES(16);\nx := DBMS_CRYPTO.ENCRYPT_AES256;');
  eq("SELECT DBMS_SQLHASH.GETHASH('SELECT * FROM t', DBMS_CRYPTO.HASH_SH256) FROM dual;\nSELECT DBMS_SQLHASH.GETHASH(q, 2) FROM dual;", '1 sha-256 integrity, 2 md5 integrity');
  eq("SELECT STANDARD_HASH(email) FROM u;\nSELECT STANDARD_HASH(email, 'SHA256'), STANDARD_HASH(x, 'MD5') FROM u;\nSELECT STANDARD_HASH(x, m) FROM u;", '1 sha1 integrity, 2 md5 integrity, 2 sha-256 integrity, 3 unknown integrity');
  eq("x := DBMS_OBFUSCATION_TOOLKIT.MD5(input => UTL_RAW.CAST_TO_RAW(p));\nDBMS_OBFUSCATION_TOOLKIT.DESEncrypt(input_string => s, key_string => k, encrypted_string => e);\nDBMS_OBFUSCATION_TOOLKIT.DES3Encrypt(input => r, key => k, encrypted_data => e);\nk := dbms_obfuscation_toolkit.des3getkey(seed_string => s);",
    '1 md5 integrity, 2 des confidentiality, 3 3des confidentiality, 4 3des confidentiality');
});

test('Oracle: TDE tablespaces and columns, keystores, password verifiers', () => {
  eq("CREATE TABLESPACE sec DATAFILE 'sec.dbf' SIZE 10M ENCRYPTION USING 'AES256' DEFAULT STORAGE (ENCRYPT);\nCREATE TABLESPACE s2 DATAFILE 's2.dbf' SIZE 1M ENCRYPTION USING '3DES168' ENCRYPT;\nALTER TABLESPACE s3 ENCRYPTION ONLINE USING 'AES192' ENCRYPT;",
    '1 aes-256 confidentiality, 2 3des confidentiality, 3 aes-192 confidentiality');
  eq("CREATE TABLESPACE s4 DATAFILE 's4.dbf' SIZE 1M ENCRYPTION ENCRYPT;\nCREATE TABLESPACE s5 DATAFILE 's5.dbf' SIZE 1M DEFAULT STORAGE(ENCRYPT);\nCREATE TABLESPACE s6 ENCRYPTION USING 'ARIA256' ENCRYPT;",
    '1 aes-128 confidentiality, 2 aes-128 confidentiality, 3 unknown confidentiality');
  eq("ADMINISTER KEY MANAGEMENT SET KEY USING ALGORITHM 'AES256' IDENTIFIED BY pw WITH BACKUP;", '1 aes-256 confidentiality');
  eq(L('CREATE TABLE emp (', "  ssn VARCHAR2(11) ENCRYPT USING 'AES256' 'SHA-1',", "  card VARCHAR2(19) ENCRYPT USING '3DES168' 'NOMAC' NO SALT,", '  sal NUMBER ENCRYPT,', '  pin VARCHAR2(4) ENCRYPT IDENTIFIED BY pw);'),
    '2 aes-256 confidentiality, 2 sha1 integrity, 3 3des confidentiality, 4 aes-192 confidentiality, 4 sha1 integrity, 5 aes-192 confidentiality, 5 sha1 integrity');
  eq("ALTER TABLE emp MODIFY (ssn ENCRYPT USING 'AES128' NO SALT);\nALTER TABLE emp ADD (dob DATE ENCRYPT, ts TIMESTAMP(6) WITH TIME ZONE ENCRYPT USING 'AES256' 'NOMAC');\nALTER TABLE emp MODIFY ssn ENCRYPT;",
    '1 aes-128 confidentiality, 1 sha1 integrity, 2 aes-192 confidentiality, 2 aes-256 confidentiality, 2 sha1 integrity, 3 aes-192 confidentiality, 3 sha1 integrity');
  // a column named encrypt, a flag, a word: not an encrypted column
  none("CREATE TABLE settings (encrypt BOOLEAN, compress BOOLEAN);\nSELECT encrypt, x FROM settings;\nUPDATE settings SET encrypt = 1;\nCREATE TABLE t (a INT, encrypt NUMBER(1) DEFAULT 0);");
  none("CREATE PROCEDURE p WITH ENCRYPTION AS SELECT 1;\nSELECT 'ENCRYPT USING ''AES256''' FROM dual;\nSELECT ENCRYPT FROM t;");
  eq("CREATE USER a IDENTIFIED BY VALUES 'S:" + HEX(60) + ";T:" + HEX(60) + "';\nALTER USER b IDENTIFIED BY VALUES '" + HEX(16) + "';\nALTER USER c IDENTIFIED BY VALUES 'H:" + HEX(32) + "';\nALTER USER d IDENTIFIED BY VALUES 'xyz';",
    '1 sha-512 confidentiality, 1 sha1 confidentiality, 2 des confidentiality, 3 md5 confidentiality');
});

test('SQLite and SQLCipher', () => {
  eq("PRAGMA key = 'passphrase';\nPRAGMA main.rekey = 'new';\nPRAGMA hexkey = \"" + HEX(64) + "\";\nPRAGMA key('x');", '1 aes-256 confidentiality, 2 aes-256 confidentiality, 3 aes-256 confidentiality, 4 aes-256 confidentiality');
  eq("PRAGMA cipher = 'aes-128-cbc';\nPRAGMA cipher_hmac_algorithm = HMAC_SHA1;\nPRAGMA cipher_default_hmac_algorithm = HMAC_SHA512;\nPRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1;\nPRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;",
    '1 aes-128 confidentiality, 2 hmac-sha1 integrity, 3 hmac-sha512 integrity, 4 pbkdf2-sha1 confidentiality, 5 pbkdf2-sha256 confidentiality');
  eq('PRAGMA cipher_compatibility = 3;\nPRAGMA cipher_default_compatibility = 4;\nPRAGMA cipher_compatibility = 9;', '1 hmac-sha1 integrity, 1 pbkdf2-sha1 confidentiality, 2 hmac-sha512 integrity, 2 pbkdf2-sha256 confidentiality');
  eq("ATTACH DATABASE 'enc.db' AS enc KEY 'secret';\nATTACH 'plain.db' AS p;", '1 aes-256 confidentiality');
  none("PRAGMA journal_mode = WAL;\nPRAGMA foreign_keys = ON;\nSELECT 'PRAGMA key = x';");
  assert.equal(vias("PRAGMA key = 'hunter2';").join(' ').includes('hunter2'), false);
});

test('Snowflake, BigQuery, Redshift', () => {
  eq("SELECT ENCRYPT_RAW(v, TO_BINARY('" + HEX(32) + "', 'HEX'), iv), DECRYPT_RAW(c, HEX_DECODE_BINARY('" + HEX(64) + "'), iv, aad, 'AES-GCM'), TRY_DECRYPT_RAW(c, k, iv) FROM t;",
    '1 aes-128 confidentiality, 1 aes-256 confidentiality');
  eq('SELECT TRY_DECRYPT_RAW(c, k, iv) FROM t;', '1 aes-unknown confidentiality');
  eq("ALTER USER etl SET RSA_PUBLIC_KEY = 'MIIBIjANFAKE';\nALTER USER etl SET RSA_PUBLIC_KEY_2 = 'MIIBFAKE';\nCREATE SECURITY INTEGRATION s TYPE = SAML2 SAML2_X509_CERT = 'MIIC' EXTERNAL_OAUTH_RSA_PUBLIC_KEY = 'MIIB';",
    '1 rsa identity, 2 rsa identity, 3 rsa identity, 3 x509-classic identity');
  none("UPDATE users SET rsa_public_key = 'MIIB';\nSELECT * FROM keys WHERE rsa_public_key = 'x';\nSELECT 'RSA_PUBLIC_KEY = ''x''';");
  eq("CREATE STAGE s URL = 's3://b/' ENCRYPTION = (TYPE = 'AWS_SSE_S3');\nCREATE STAGE c URL = 's3://b/' ENCRYPTION = (TYPE = 'AWS_CSE' MASTER_KEY = '" + Buffer.alloc(16, 1).toString('base64') + "');\nCREATE STAGE d ENCRYPTION = (TYPE = 'AZURE_CSE' MASTER_KEY = 'abc');\nCREATE STAGE e ENCRYPTION = (TYPE = 'NONE');",
    '1 aes-256 confidentiality, 2 aes-128 confidentiality, 3 aes-unknown confidentiality');
  eq("SELECT AEAD.ENCRYPT(KEYS.KEYSET_CHAIN('gcp-kms://x', b'..'), ssn, 'aad'), AEAD.DECRYPT_STRING(ks, c, 'a'), DETERMINISTIC_ENCRYPT(ks, x, '');", '1 aes-256 confidentiality');
  eq("SELECT KEYS.NEW_KEYSET('AEAD_AES_GCM_256');\nSELECT KEYS.ROTATE_KEYSET(ks, 'DETERMINISTIC_AEAD_AES_SIV_CMAC_256');\nSELECT KEYS.KEYSET_LENGTH(ks), KEYS.KEYSET_TO_JSON(ks);", '1 aes-256 confidentiality, 2 aes-256 confidentiality');
  eq("COPY sales FROM 's3://b/sales' IAM_ROLE 'arn:x' MASTER_SYMMETRIC_KEY 'k' ENCRYPTED;\nUNLOAD ('select * from venue') TO 's3://b/venue_' IAM_ROLE 'arn:x' ENCRYPTED AUTO;",
    '1 aes-256 confidentiality, 2 aes-256 confidentiality');
  none("COPY users (id, encrypted) FROM '/data/users.csv';\nCOPY t FROM '/x.csv' ENCRYPTED;\nCREATE TABLE t (encrypted boolean);\nALTER ROLE r ENCRYPTED PASSWORD 'x';");
});

test('the long tail: sqlean, Db2, HANA, Exasol, Informix, Firebird, CockroachDB, Oracle wallets', () => {
  eq('SELECT crypto_sha256(x), crypto_md5(y);\nSELECT crypto_sha1(a), crypto_sha384(b), crypto_sha512(c), crypto_blake3(d);\nSELECT HASH_SHA256(z), hash_md5(w), HASH_SHA1(v), HASH_SHA512(u) FROM t;',
    '1 md5 integrity, 1 sha-256 integrity, 2 blake3 integrity, 2 sha-384 integrity, 2 sha-512 integrity, 2 sha1 integrity, 3 md5 integrity, 3 sha-256 integrity, 3 sha-512 integrity, 3 sha1 integrity');
  none("SELECT 'HASH_SHA256(x)', crypto_sha256_label FROM t;\nx := DBMS_CRYPTO.HASH_SH256;");
  eq("SELECT ENCRYPT_TDES(d, 'pw', 'hint'), ENCRYPT_AES256(e, 'pw');\nSELECT ENCRYPT_AES(d, 'pw');\nSELECT ENCRYPT_RC2(d, 'pw');", '1 3des confidentiality, 1 aes-256 confidentiality, 2 aes-unknown confidentiality, 3 unknown confidentiality');
  eq('SELECT CRYPT_HASH(x USING SHA256), CRYPT_HASH(y USING SHA3_512);\nSELECT CRYPT_HASH(z USING MD5);\nSELECT CRYPT_HASH(w);', '1 sha-256 integrity, 1 sha3 integrity, 2 md5 integrity, 3 unknown integrity');
  eq("SELECT ENCRYPT('data' USING AES MODE CBC KEY '0123456789abcdef' IV '0123456789abcdef');\nSELECT DECRYPT(x USING CHACHA20 KEY k IV iv);\nSELECT ENCRYPT(x USING RC4 KEY 'k');\nSELECT ENCRYPT(x USING AES MODE ECB KEY k);\nSELECT ENCRYPT(x USING TWOFISH MODE CBC KEY k IV iv);",
    '1 aes-128 confidentiality, 2 chacha20-poly1305 confidentiality, 3 rc4 confidentiality, 4 aes-unknown confidentiality, 5 unknown confidentiality');
  // MySQL CONVERT (… USING charset) inside an argument is not Firebird's USING
  eq('SELECT ENCRYPT(CONVERT(pw USING utf8mb4));\nSELECT ENCRYPT(CAST(CONVERT(pw USING utf8) AS CHAR));', '1 des confidentiality, 2 des confidentiality');
  eq('SELECT RSA_ENCRYPT(x KEY pub);\nSELECT RSA_DECRYPT(c KEY priv PKCS_1_5);\nSELECT RSA_SIGN_HASH(h KEY priv HASH SHA512);\nSELECT RSA_VERIFY_HASH(h SIGNATURE s KEY pub PKCS_1_5);\nSELECT RSA_PRIVATE(2048), RSA_PUBLIC(k);',
    '1 rsa-oaep confidentiality, 2 rsa-pkcs1 confidentiality, 3 rsa-pss identity, 3 sha-512 integrity, 4 rsa-pkcs1 identity, 5 rsa identity');
  eq("BEGIN UTL_HTTP.SET_WALLET('file:/u01/wallet', NULL); END;\nc := UTL_SMTP.STARTTLS(c);\nc := UTL_TCP.SECURE_CONNECTION(c);", '1 tls-classic confidentiality, 2 tls-classic confidentiality, 3 tls-classic confidentiality');
  eq("SET CLUSTER SETTING server.user_login.password_encryption = 'crdb-bcrypt';\nSET CLUSTER SETTING server.user_login.password_encryption TO 'scram-sha-256';\nSET CLUSTER SETTING sql.defaults.distsql = 'on';",
    '1 bcrypt confidentiality, 2 pbkdf2-sha256 confidentiality');
  eq("ALTER SYSTEM SET ssl_dh_params_file = 'dh2048.pem';\nALTER SYSTEM SET ssl_dh_params_file = '';", '1 dh confidentiality');
});

test('the helpers, at their edges', () => {
  assert.deepEqual(SQL.callArgs("a, 'b,c', f(d, e), [g, h])x", 0), ['a', "'b,c'", 'f(d, e)', '[g, h]']);
  assert.deepEqual(SQL.callArgs('a, b', 0), ['a', 'b']);
  assert.deepEqual(SQL.callArgs('', 0), ['']);
  assert.deepEqual(SQL.callArgs("'it''s', x)", 0), ["'it''s'", 'x']);
  assert.deepEqual(SQL.callArgs('x' + 'y'.repeat(5000) + ', z)', 0), ['x' + 'y'.repeat(3999)]);
  assert.deepEqual(SQL.vals("'sha256'", ''), ['sha256']);
  assert.deepEqual(SQL.vals("N'it''s'", ''), ["it's"]);
  assert.deepEqual(SQL.vals('"a""b"', ''), ['a"b']);
  assert.deepEqual(SQL.vals(' 512 ', ''), ['512']);
  assert.deepEqual(SQL.vals('f(x)', ''), []);
  assert.deepEqual(SQL.vals('', ''), []);
  assert.equal(SQL.stmt('a; b; CREATE ROLE', 18), ' CREATE ROLE');
  assert.equal(SQL.stmt('CREATE ROLE', 11), 'CREATE ROLE');
  assert.equal(SQL.stmt('x'.repeat(4000), 4000).length, 3000);
  assert.equal(SQL.data('INSERT INTO t VALUES (1)', 24), true);
  assert.equal(SQL.data('UPDATE t SET a', 14), true);
  assert.equal(SQL.data("ALTER SYSTEM SET 'UPDATE' a", 27), false);
  assert.equal(SQL.data('SET a', 5), false);
  const t = "SELECT 'a', md5(b), \"c\"";
  assert.deepEqual(SQL.spanAt(t, 8), [7, 10]);
  assert.equal(SQL.spanAt(t, 12), null);
  assert.deepEqual(SQL.spanAt(t, 21), [20, 23]);
  assert.equal(SQL.spanAt(t, 99), null);
  assert.equal(SQL.spanAt('', 0), null);
  // the cache follows the text it is asked about
  assert.deepEqual(SQL.spanAt("'x' y", 1), [0, 3]);
  assert.equal(SQL.spanAt("y 'x'", 1), null);
  assert.deepEqual(SQL.spanAt("'x' y", 1), [0, 3]);
});

test('a via names the API or the algorithm: never a line, a key, a password or a "("', () => {
  const t = L(
    "SELECT digest(x, 'sha256'), hmac(x, 'k3y', 'sha1'), crypt('p4ss', gen_salt('bf')), encrypt('d', 'sixteen byte key', 'aes');",
    "ALTER SYSTEM SET ssl_ciphers = 'HIGH:(x)'; SET GLOBAL ssl_key = 'keys/k(1).pem';",
    "SELECT digest(x, 'a(b)'), pgp_sym_encrypt(a, 'pw', 'cipher-algo=aes256');",
    "CREATE ROLE r PASSWORD 'md5" + HEX(32) + "'; PRAGMA key = 'x(y)';");
  const vs = vias(t);
  assert.ok(vs.length > 8);
  for (const v of vs) {
    assert.ok(!v.includes('(') && v.length <= 80, v);
    for (const secret of ['k3y', 'p4ss', 'sixteen', 'pw', HEX(32), 'x(y)']) assert.equal(v.includes(secret), false, v);
  }
});

test('a migration in full: every use found once, every label left alone', () => {
  const file = L(
    '-- V7: login table. Never md5(); see the security notes.',
    'CREATE EXTENSION IF NOT EXISTS pgcrypto;',
    'CREATE TABLE accounts (',
    '  id bigserial PRIMARY KEY,',
    '  email text NOT NULL,',
    '  email_sha256 bytea GENERATED ALWAYS AS (digest(lower(email), \'sha256\')) STORED,',
    '  legacy_md5 text,',
    '  password_hash text',
    ');',
    "COMMENT ON COLUMN accounts.legacy_md5 IS 'md5(email) from the old system';",
    'CREATE INDEX accounts_legacy_md5 ON accounts (legacy_md5);',
    'CREATE OR REPLACE FUNCTION accounts_set_password(p_id bigint, p_password text) RETURNS void AS $$',
    'BEGIN',
    "  UPDATE accounts SET password_hash = crypt(p_password, gen_salt('bf', 12)) WHERE id = p_id;",
    'END;',
    '$$ LANGUAGE plpgsql;',
    'UPDATE accounts SET legacy_md5 = md5(email) WHERE legacy_md5 IS NULL;',
    "INSERT INTO algorithms (name, label) VALUES ('sha1', 'SHA-1 (deprecated)'), ('bf', 'bcrypt');");
  eq(file, '6 sha-256 integrity, 14 bcrypt confidentiality, 17 md5 integrity');
});
