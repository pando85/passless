'use strict';
// A user's own passless as the server sees it (docs of the format: passless-core/src/sync): a passkey made here, sealed for
// the daemon and sent to `/sync/v1` of `raa-gateway` (E2E-89).

const crypto = require('node:crypto');

/** CBOR of what a passkey needs: integers, byte strings (Buffer), text, booleans, null and maps (Map). */
function cbor(v) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([major << 5 | n]);
    const [size, code] = n < 2 ** 8 ? [1, 24] : n < 2 ** 16 ? [2, 25] : n < 2 ** 32 ? [4, 26] : [8, 27];
    const b = Buffer.alloc(9);
    b.writeBigUInt64BE(BigInt(n), 1);
    return Buffer.concat([Buffer.from([major << 5 | code]), b.subarray(9 - size)]);
  };
  if (v === null) return Buffer.from([0xf6]);
  if (typeof v === 'boolean') return Buffer.from([v ? 0xf5 : 0xf4]);
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === 'string') return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
  throw new Error(`no CBOR for ${v}`);
}

const hmac = (key, ...data) => crypto.createHmac('sha256', key).update(Buffer.concat(data.map(d => Buffer.from(d)))).digest();
const u16 = n => Buffer.from([n >> 8, n & 255]);
const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

/** HPKE (RFC 9180): base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM. */
function hpkeSeal(publicKey, info, aad, plaintext) {
  const labeled = suite => ({
    extract: (salt, label, ikm) => hmac(salt, 'HPKE-v1', suite, label, ikm),
    // One block of HKDF-Expand is enough for all that is asked for.
    expand: (prk, label, context, length) => hmac(prk, u16(length), 'HPKE-v1', suite, label, context, [1]).subarray(0, length),
  });
  const ephemeral = crypto.createECDH('prime256v1');
  const encapsulated = ephemeral.generateKeys();
  const kem = labeled(Buffer.concat([Buffer.from('KEM'), u16(0x10)]));
  const shared = kem.expand(kem.extract('', 'eae_prk', ephemeral.computeSecret(publicKey)), 'shared_secret', Buffer.concat([encapsulated, publicKey]), 32);
  const hpke = labeled(Buffer.concat([Buffer.from('HPKE'), u16(0x10), u16(1), u16(2)]));
  const context = Buffer.concat([Buffer.from([0]), hpke.extract('', 'psk_id_hash', ''), hpke.extract('', 'info_hash', info)]);
  const secret = hpke.extract(shared, 'secret', '');
  const cipher = crypto.createCipheriv('aes-256-gcm', hpke.expand(secret, 'key', context, 32), hpke.expand(secret, 'base_nonce', context, 12));
  cipher.setAAD(aad);
  return Buffer.concat([encapsulated, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

const unixSeconds = () => Math.floor(Date.now() / 1000);

/** Register a passkey of `username` at `rp`, as their own passless does. */
async function registerPasskey(rp, username) {
  const options = await rp.registerOptions({ username });
  const id = crypto.randomBytes(32);
  const key = crypto.createECDH('prime256v1');
  const point = key.generateKeys();
  const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, point.subarray(1, 33)], [-3, point.subarray(33)]]));
  // Present, verified, with a new credential; not backed up; the counter is 1.
  const authData = Buffer.concat([crypto.createHash('sha256').update(rp.rpID).digest(), Buffer.from([0x45, 0, 0, 0, 1]), Buffer.alloc(16), u16(id.length), id, cose]);
  const clientData = { type: 'webauthn.create', challenge: options.challenge, origin: rp.origin, crossOrigin: false };
  const verified = await rp.registerVerify({
    response: {
      id: id.toString('base64url'), rawId: id.toString('base64url'), type: 'public-key', clientExtensionResults: {},
      response: {
        clientDataJSON: Buffer.from(JSON.stringify(clientData)).toString('base64url'),
        attestationObject: cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]])).toString('base64url'),
        transports: ['usb'],
      },
    },
  });
  if (!verified.ok) throw new Error(`registering ${username}: ${JSON.stringify(verified)}`);
  // Without leading zeros it would be shorter.
  const secret = Buffer.concat([Buffer.alloc(32), key.getPrivateKey()]).subarray(-32);
  return { id, rp: rp.rpID, username, userId: Buffer.from(options.user.id, 'base64url'), secret, created: unixSeconds() };
}

/** `passkey` sealed for the server of `info`, as if at `sealedAt` (unix seconds). */
function sealPasskey(info, passkey, sealedAt = unixSeconds()) {
  const record = cbor(new Map(Object.entries({
    alg: -7, key: passkey.secret, key_format: 1, rp: passkey.rp, rp_name: null,
    user: passkey.userId, user_name: passkey.username, user_display_name: null,
    created: passkey.created, sign_count: 1, discoverable: true, backup_eligible: false, backed_up: false,
    cred_protect: null, cred_random: null, sealed_at: sealedAt,
  })));
  const bound = [Buffer.from(info.store), Buffer.from(passkey.rp), passkey.id];
  const aad = Buffer.concat([Buffer.from([0, 0, 0, 1]), ...bound.flatMap(field => [u64(field.length), field])]);
  return hpkeSeal(Buffer.from(info.key.public, 'base64url'), 'passless/sync/v1', aad, record).toString('base64url');
}

/** One request to `/sync/v1` of the gateway `gw`: the status, `Retry-After` and the JSON. */
async function syncRequest(gw, token, method, path, body) {
  const headers = { authorization: `Bearer ${token}`, ...(body && { 'content-type': 'application/json' }) };
  const res = await fetch(`${gw.base}/sync/v1/${path}`, { method, headers, body: body && JSON.stringify(body), signal: AbortSignal.timeout(15000) });
  return { status: res.status, json: await res.json() };
}

module.exports = { registerPasskey, sealPasskey, syncRequest };
