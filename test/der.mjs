// Makes the certificates and signatures the test files are signed with. Everything is
// invented here and every key is thrown away when the test ends.
//
// This file is the same in apk-viewer.us and exe-viewer.us; change them together.
import crypto from "node:crypto";

export const der = (tag, ...parts) => {
  const body = Buffer.concat(parts.map((p) => Buffer.from(p))), n = body.length;
  const size = n < 128 ? [n] : n < 256 ? [129, n] : n < 65536 ? [130, n >> 8, n & 255] : [131, n >> 16, n >> 8 & 255, n & 255];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
};
export const seq = (...p) => der(0x30, ...p);
export const set = (...p) => der(0x31, ...p);
export const oct = (b) => der(4, b);
export const int = (n) => der(2, Buffer.isBuffer(n) ? n : Buffer.from([n]));
export const NULL = der(5);
export const oid = (s) => {
  const v = s.split(".").map(Number), out = [v[0] * 40 + v[1]];
  for (const n of v.slice(2)) {
    const t = [n & 127];
    for (let x = Math.floor(n / 128); x; x = Math.floor(x / 128)) t.unshift(x & 127 | 128);
    out.push(...t);
  }
  return der(6, Buffer.from(out));
};
export const HASH = { sha1: "1.3.14.3.2.26", md5: "1.2.840.113549.2.5", sha256: "2.16.840.1.101.3.4.2.1", sha384: "2.16.840.1.101.3.4.2.2", sha512: "2.16.840.1.101.3.4.2.3" };
export const hash = (name, b) => crypto.createHash(name).update(b).digest();
export const alg = (id, ...p) => seq(oid(id), ...(p.length ? p : [NULL]));

const utf8 = (s) => der(0x0c, Buffer.from(s, "utf8"));
const time = (d) => der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"));
// `text` picks the string type, so a name can also be written the old 16-bit way.
const name = (cn, o, text = utf8) => seq(...(o ? [set(seq(oid("2.5.4.10"), text(o)))] : []), set(seq(oid("2.5.4.3"), text(cn))));
export const bmp = (s) => der(0x1e, Buffer.from(s, "utf16le").swap16());

const pair = {
  rsa: () => crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }),
  ec: () => crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }),
  dsa: () => crypto.generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 256 }),
};
let count = 0;
// A signer: a key, and a certificate that names it. Nobody vouches for either name, unless
// `issuer` is another person made here. `ids` is [its key's number, its issuer's key's number].
export function person(cn, { type = "rsa", issuer = cn, org = "", text, ids } = {}) {
  const more = ids ? [der(0xa3, seq(seq(oid("2.5.29.14"), oct(oct(ids[0]))), seq(oid("2.5.29.35"), oct(seq(der(0x80, ids[1]))))))] : [];
  const { privateKey, publicKey } = pair[type]();
  const spki = publicKey.export({ type: "spki", format: "der" }), serial = int(++count), from = issuer.subject || name(issuer, "", text), subject = name(cn, org, text);
  const by = typeof issuer === "string" ? { key: privateKey, type } : issuer, sig = { rsa: alg("1.2.840.113549.1.1.11"), ec: seq(oid("1.2.840.10045.4.3.2")), dsa: seq(oid("2.16.840.1.101.3.4.3.2")) }[by.type];
  const tbs = seq(der(0xa0, int(2)), serial, sig, from, seq(time(new Date("2026-01-01")), time(new Date("2046-01-01"))), subject, spki, ...more);
  const cert = seq(tbs, sig, der(3, Buffer.concat([Buffer.from([0]), crypto.sign("sha256", tbs, by.key)])));
  return { key: privateKey, spki, cert, serial, subject, issuer: from, type, sign: (h, data) => crypto.sign(h, data, privateKey) };
}
export const fingerprint = (who) => hash("sha256", who.cert).toString("hex");

const KEY = { rsa: "1.2.840.113549.1.1.1", ec: "1.2.840.10045.2.1", dsa: "1.2.840.10040.4.1" };
// PKCS #7. `content` is what is signed; `attrs` signs it through a list of attributes, as
// EXE files do; `unsigned` goes where the signature does not reach, and so does `bag`, kept
// among the certificates.
export function pkcs7(who, h, content, { info = seq(oid("1.2.840.113549.1.7.1")), attrs = null, unsigned = null, bag = [] } = {}) {
  const list = attrs && [seq(oid("1.2.840.113549.1.9.3"), set(oid(attrs))), seq(oid("1.2.840.113549.1.9.4"), set(oct(hash(h, content))))];
  const sig = who.sign(h, list ? set(...list) : content);
  const signer = seq(int(1), seq(who.issuer, who.serial), alg(HASH[h]), ...(list ? [der(0xa0, ...list)] : []), alg(KEY[who.type]), oct(sig), ...(unsigned ? [der(0xa1, unsigned)] : []));
  return seq(oid("1.2.840.113549.1.7.2"), der(0xa0, seq(int(1), set(alg(HASH[h])), info, der(0xa0, who.cert, ...bag), set(signer))));
}
