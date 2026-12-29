/* sign-core: what APK and EXE signatures have in common. Reads DER and certificates, hashes
   a file piece by piece, and checks one signature. No DOM, no libraries, no network.

   Every length, count, and offset comes from the file, so nothing here trusts one: a value
   that does not fit throws, and the caller says the signature could not be read.

   This file is the same in apk-viewer.us and exe-viewer.us; change them together. */
(function (root) {
  "use strict";
  var subtle = root.crypto && root.crypto.subtle;
  var MB = 1 << 20;

  function need(ok, message){ if (!ok) throw new Error(message); }
  function view(u){ return new DataView(u.buffer, u.byteOffset, u.byteLength); }
  function same(a, b){
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }
  function hex(u){ return Array.from(u, function (b){ return ("0" + b.toString(16)).slice(-2); }).join(""); }
  // One slice of the file. Never the whole of it: the caller caps `len`.
  function read(blob, off, len){
    need(off >= 0 && len >= 0 && off + len <= blob.size, "a part lies outside the file");
    return blob.slice(off, off + len).arrayBuffer().then(function (b){ return new Uint8Array(b); });
  }

  // Text from a file, made fit to show: no control characters, nothing that reverses the
  // reading order (U+202E and its kin make "gpj.exe" look like "exe.jpg"), and not endless.
  // A name made only of blanks, some of which don't count as spaces, comes back empty.
  function clean(s, max){
    s = String(s == null ? "" : s)
      .replace(/[\t\r\n\u2028\u2029]+/g, " ")
      // eslint-disable-next-line no-control-regex
      .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0\ufff0-\ufffb\u{e0000}-\u{e0fff}]|\u034f|\u17b4|\u17b5/gu, "")
      .trim();
    if (!/[^\s\p{Default_Ignorable_Code_Point}\u2800]/u.test(s)) return "";
    max = max || 300;
    return s.length > max ? s.slice(0, max).replace(/[\ud800-\udbff]$/, "") + "…" : s;
  }

  // ---------- DER ----------
  function tlv(b, p, end){
    need(p + 2 <= end, "the signature is cut short");
    var tag = b[p], q = p + 1, len = b[q++];
    if (len & 128){
      var n = len & 127;
      need(n > 0 && n <= 4 && q + n <= end, "the signature has a bad length");
      len = 0;
      while (n--) len = len * 256 + b[q++];
    }
    need(q + len <= end, "the signature is cut short");
    return { tag: tag, start: p, at: q, end: q + len, b: b };
  }
  function der(b){ return tlv(b, 0, b.length); }
  function kids(node){
    need(node, "part of the signature is missing");
    var out = [], p = node.at;
    while (p < node.end){
      need(out.length < 2000, "the signature has too many parts");
      var k = tlv(node.b, p, node.end);
      out.push(k); p = k.end;
    }
    return out;
  }
  function body(node){ need(node, "part of the signature is missing"); return node.b.subarray(node.at, node.end); }
  function whole(node){ need(node, "part of the signature is missing"); return node.b.subarray(node.start, node.end); }
  function oid(node){
    var b = body(node), out, x = 0;
    if (!b.length || b.length > 64) return "";
    out = [Math.min(2, Math.floor(b[0] / 40))]; out.push(b[0] - out[0] * 40);
    for (var i = 1; i < b.length; i++){
      x = x * 128 + (b[i] & 127);
      if (!(b[i] & 128)){ out.push(x); x = 0; }
    }
    return out.join(".");
  }
  var HASH = { "1.2.840.113549.2.5": "MD5", "1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.1": "SHA-256", "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512" };

  // ---------- Certificates: the few fields the page shows or needs ----------
  function text(node){
    var b = body(node), kind = "utf-8";
    if (node.tag === 0x1e) kind = "utf-16be";                       // BMPString
    else if (node.tag !== 0x0c){                                    // not UTF8String: ASCII, or Latin-1 in old ones
      try { return new TextDecoder("utf-8", { fatal: true }).decode(b.subarray(0, 4096)); }
      catch (e){ kind = "latin1"; }
    }
    return new TextDecoder(kind).decode(b.subarray(0, 4096));
  }
  function names(node){
    var out = {}, key = { "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU" };
    kids(node).forEach(function (set){
      kids(set).forEach(function (pair){
        var k = kids(pair), id = key[oid(k[0])];
        if (id && k[1] && !out[id]) out[id] = clean(text(k[1]), 200);
      });
    });
    return out;
  }
  async function certificate(raw){
    var all = kids(der(raw)), tbs = kids(all[0]), i = tbs[0] && tbs[0].tag === 0xa0 ? 1 : 0;
    need(tbs.length >= i + 6, "the certificate is cut short");
    var issuer = names(tbs[i + 2]), subject = names(tbs[i + 4]);
    return {
      name: subject.CN || subject.O || subject.OU || "",
      issuer: issuer.CN || issuer.O || issuer.OU || "",
      serial: body(tbs[i]), issuerRaw: whole(tbs[i + 2]), key: whole(tbs[i + 5]), subjectRaw: whole(tbs[i + 4]),
      signed: whole(all[0]), kind: all[1], signature: all[2], more: tbs.slice(i + 6),
      fingerprint: hex(new Uint8Array(await subtle.digest("SHA-256", raw)))
    };
  }

  // Browsers have no MD5, and Android apps from before about 2016 were signed with it.
  function md5(u){
    var h = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476], turn = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    var all = new Uint8Array((u.length + 72) & ~63), d = view(all), out = new Uint8Array(16), p, i;
    all.set(u); all[u.length] = 128;
    d.setUint32(all.length - 8, u.length * 8 % 4294967296, true); d.setUint32(all.length - 4, Math.floor(u.length / 536870912), true);
    for (p = 0; p < all.length; p += 64){
      var a = h[0], b = h[1], c = h[2], e = h[3];
      for (i = 0; i < 64; i++){
        var r = i >> 4, f = r === 0 ? b & c | ~b & e : r === 1 ? e & b | ~e & c : r === 2 ? b ^ c ^ e : c ^ (b | ~e);
        var g = [i, 5 * i + 1, 3 * i + 5, 7 * i][r] & 15, n = turn[r * 4 + i % 4];
        f = f + a + Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) + d.getInt32(p + g * 4, true) | 0;
        a = e; e = c; c = b; b = b + (f << n | f >>> 32 - n) | 0;
      }
      h[0] = h[0] + a | 0; h[1] = h[1] + b | 0; h[2] = h[2] + c | 0; h[3] = h[3] + e | 0;
    }
    for (i = 0; i < 4; i++) view(out).setInt32(i * 4, h[i], true);
    return out;
  }
  async function digest(name, u){ return name === "MD5" ? md5(u) : new Uint8Array(await subtle.digest(name, u)); }

  // ---------- Checking one signature ----------
  // true: made by this key. false: not made by it. null: this browser can't check this kind.
  var CURVE = { "1.2.840.10045.3.1.7": ["P-256", 32], "1.3.132.0.34": ["P-384", 48], "1.3.132.0.35": ["P-521", 66] };
  async function verify(key, hash, sig, data, pss){
    if (!hash) return null;
    var alg = kids(kids(der(key))[0]), type = oid(alg[0]), name, k, i, parts;
    if (type === "1.2.840.10040.4.1") return dsa(key, hash, sig, data);
    if (type === "1.2.840.113549.1.1.1" && hash === "MD5") return rsaMd5(key, sig, data);
    if (type === "1.2.840.113549.1.1.1"){
      name = pss ? { name: "RSA-PSS", hash: hash, saltLength: { "SHA-256": 32, "SHA-512": 64 }[hash] } : { name: "RSASSA-PKCS1-v1_5", hash: hash };
    } else if (type === "1.2.840.10045.2.1"){
      var curve = CURVE[oid(alg[1])];
      if (!curve) return null;
      name = { name: "ECDSA", namedCurve: curve[0], hash: hash };
      try { parts = kids(der(sig)); } catch (e){ return false; }
      if (parts.length !== 2) return false;
      var raw = new Uint8Array(curve[1] * 2);
      for (i = 0; i < 2; i++){
        var n = body(parts[i]);
        while (n.length > curve[1] && !n[0]) n = n.subarray(1);
        if (n.length > curve[1]) return false;
        raw.set(n, curve[1] * (i + 1) - n.length);
      }
      sig = raw;
    } else return null;
    try { k = await subtle.importKey("spki", key, name, false, ["verify"]); } catch (e){ return null; }
    return subtle.verify(name, k, sig, data);
  }
  function big(u){ return u.length ? BigInt("0x" + hex(u)) : 0n; }
  function power(b, e, m){
    var r = 1n;
    for (b %= m; e; e >>= 1n){ if (e & 1n) r = r * b % m; b = b * b % m; }
    return r;
  }
  function rsaMd5(key, sig, data){
    var nums = kids(der(body(kids(der(key))[1]).subarray(1))).map(body);
    if (nums.length !== 2 || nums[0].length > 1025 || nums[1].length > 8) return null;
    var n = big(nums[0]), size = Math.ceil(n.toString(2).length / 8);
    if (n < 2n || size < 64 || sig.length !== size) return false;
    // what the key must turn the signature back into: 00 01 FF … FF 00, "MD5", and the hash
    var want = new Uint8Array(size).fill(255), tail = [0, 0x30, 32, 0x30, 12, 6, 8, 42, 134, 72, 134, 247, 13, 2, 5, 5, 0, 4, 16];
    want.set([0, 1]); want.set(tail, size - 35); want.set(md5(data), size - 16);
    return power(big(sig), big(nums[1]), n) === big(want);
  }
  // Browsers have no DSA either.
  async function dsa(key, hash, sig, data){
    var top = kids(der(key)), set = kids(top[0])[1];
    if (!set || set.tag !== 0x30) return null;
    var pqg = kids(set).map(body), parts;
    if (pqg.length !== 3 || pqg[0].length > 513 || pqg[1].length > 33 || pqg[2].length > 513) return null;
    var p = big(pqg[0]), q = big(pqg[1]), g = big(pqg[2]), pub = body(der(body(top[1]).subarray(1)));
    if (p < 2n || q < 2n || pub.length > 513) return null;
    try { parts = kids(der(sig)).map(body); } catch (e){ return false; }
    if (parts.length !== 2 || parts[0].length > 33 || parts[1].length > 33) return false;
    var r = big(parts[0]), s = big(parts[1]);
    if (r <= 0n || r >= q || s <= 0n || s >= q) return false;
    var bytes = Math.ceil(q.toString(2).length / 8);
    var h = big((await digest(hash, data)).subarray(0, bytes)), w = power(s, q - 2n, q);
    return power(g, h * w % q, p) * power(big(pub), r * w % q, p) % p % q === r;
  }

  // ---------- PKCS #7: the envelope used by EXE files and by APK scheme v1 ----------
  var CONTENT_DIGEST = "1.2.840.113549.1.9.4", SIGNED = "1.2.840.113549.1.7.2";
  function pkcs7(raw){
    var top = kids(der(raw));
    need(oid(top[0]) === SIGNED, "the signature is of an unknown kind");
    var sd = kids(kids(top[1])[0]);
    var certs = sd.find(function (n){ return n.tag === 0xa0; }), signers = sd[sd.length - 1];
    need(sd.length >= 4 && signers.tag === 0x31, "the signature is of an unknown kind");
    certs = certs ? kids(certs) : []; signers = kids(signers);
    need(certs.length <= 50 && signers.length <= 10, "the signature has too many parts");
    return { content: kids(sd[2]), certs: certs.map(whole), signers: signers };
  }
  // How the maker of a certificate signed it, by the name of the hash.
  var ISSUED = { "1.2.840.113549.1.1.4": "MD5", "1.2.840.113549.1.1.5": "SHA-1", "1.2.840.113549.1.1.11": "SHA-256", "1.2.840.113549.1.1.12": "SHA-384", "1.2.840.113549.1.1.13": "SHA-512",
    "1.2.840.10045.4.1": "SHA-1", "1.2.840.10045.4.3.2": "SHA-256", "1.2.840.10045.4.3.3": "SHA-384", "1.2.840.10045.4.3.4": "SHA-512", "1.2.840.10040.4.3": "SHA-1", "2.16.840.1.101.3.4.3.2": "SHA-256" };
  // The number of a certificate's own key ("2.5.29.14"), or of its issuer's ("2.5.29.35"); null if it isn't there.
  function keyId(cert, id){
    try {
      var list = cert.more.find(function (n){ return n.tag === 0xa3; }), x = kids(kids(list)[0]).map(kids).find(function (k){ return oid(k[0]) === id; });
      x = der(body(x[x.length - 1]));
      return id === "2.5.29.14" ? body(x) : body(kids(x).find(function (n){ return n.tag === 0x80; }));
    } catch (e){ return null; }
  }
  // Was a certificate changed? The one it was made with is often in the same file, and its key
  // tells. False only if that one is there and says no, and null if it isn't there.
  async function intact(list, cert){
    var wanted = keyId(cert, "2.5.29.35"), broken = null;
    for (var c of list){
      var id = wanted && keyId(c, "2.5.29.14");
      if (!same(c.subjectRaw, cert.issuerRaw) || id && !same(id, wanted)) continue;   // a maker can have several keys under one name
      if (await verify(c.key, ISSUED[oid(kids(cert.kind)[0])], body(cert.signature).subarray(1), cert.signed) !== false) return true;
      broken = false;
    }
    return broken;
  }
  // `content` is what was signed. Returns { cert, ok, alone, unsigned }: ok as in verify(), and
  // alone if the certificate that vouches for this one isn't in the file.
  async function signer(p7, node, content){
    var si = kids(node), who = kids(si[1]), cert = null, list = [], i;
    for (i = 0; i < p7.certs.length; i++){
      try { var c = await certificate(p7.certs[i]); } catch (e){ continue; }   // not a certificate; the one that's needed may follow
      list.push(c);
      if (!cert && who[1] && same(c.serial, body(who[1])) && same(c.issuerRaw, whole(who[0]))) cert = c;
    }
    need(cert, "the signer's certificate is missing");
    var hash = HASH[oid(kids(si[2])[0])], n = 3, data = content, ok = true;
    if (si[3] && si[3].tag === 0xa0){
      n = 4;
      var mark = kids(si[3]).map(kids).find(function (a){ return oid(a[0]) === CONTENT_DIGEST; });
      need(mark, "the signature is of an unknown kind");
      data = whole(si[3]).slice(); data[0] = 0x31;                   // signed as a SET, stored as [0]
      ok = hash ? same(await digest(hash, content), body(kids(mark[1])[0])) : null;
    }
    var pss = oid(kids(si[n])[0]) === "1.2.840.113549.1.1.10";       // its salt length is a parameter; not read here
    if (ok) ok = pss ? null : await verify(cert.key, hash, body(si[n + 1]), data);
    var known = ok ? await intact(list, cert) : null;
    if (known === false) ok = false;                                 // the name on it isn't the one that was certified
    return { cert: cert, ok: ok, alone: known === null, unsigned: si.find(function (x){ return x.tag === 0xa1; }) };
  }

  // ---------- Hashing without holding the file in memory ----------
  // The browser's own digest() needs all the bytes at once, which a phone can't spare for a
  // 1 GB installer. SHA-1 and SHA-256 are done here a piece at a time.
  var K = new Int32Array(64), H256 = new Uint32Array(8);
  (function (){                                                      // cube and square roots of the primes, by definition
    for (var n = 2, i = 0; i < 64; n++){
      for (var d = 2, prime = true; d * d <= n; d++) if (n % d === 0){ prime = false; break; }
      if (!prime) continue;
      if (i < 8) H256[i] = (Math.sqrt(n) % 1) * 4294967296;
      K[i++] = (Math.cbrt(n) % 1) * 4294967296;
    }
  })();
  function hasher(name){
    var one = name === "SHA-1", h = one ? Uint32Array.of(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0) : H256.slice();
    var w = new Int32Array(one ? 80 : 64), tail = new Uint8Array(64), used = 0, total = 0;
    if (name !== "SHA-1" && name !== "SHA-256") return null;
    function sha1(d, p, end){
      var a = h[0] | 0, b = h[1] | 0, c = h[2] | 0, e = h[3] | 0, f = h[4] | 0, i, t, x;
      for (; p < end; p += 64){
        for (i = 0; i < 16; i++) w[i] = d.getInt32(p + i * 4);
        for (; i < 80; i++){ x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = x << 1 | x >>> 31; }
        var a0 = a, b0 = b, c0 = c, e0 = e, f0 = f;
        for (i = 0; i < 80; i++){
          t = (a << 5 | a >>> 27) + f + w[i] + (i < 20 ? (b & c | ~b & e) + 0x5a827999 : i < 40 ? (b ^ c ^ e) + 0x6ed9eba1 : i < 60 ? (b & c | b & e | c & e) - 0x70e44324 : (b ^ c ^ e) - 0x359d3e2a) | 0;
          f = e; e = c; c = b << 30 | b >>> 2; b = a; a = t;
        }
        a = a + a0 | 0; b = b + b0 | 0; c = c + c0 | 0; e = e + e0 | 0; f = f + f0 | 0;
      }
      h[0] = a; h[1] = b; h[2] = c; h[3] = e; h[4] = f;
    }
    function sha256(d, p, end){
      var a = h[0] | 0, b = h[1] | 0, c = h[2] | 0, e = h[3] | 0, f = h[4] | 0, g = h[5] | 0, j = h[6] | 0, k = h[7] | 0, i, x, y, t, u;
      for (; p < end; p += 64){
        for (i = 0; i < 16; i++) w[i] = d.getInt32(p + i * 4);
        for (; i < 64; i++){
          x = w[i - 15]; y = w[i - 2];
          w[i] = w[i - 16] + w[i - 7] + ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ x >>> 3) + ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ y >>> 10) | 0;
        }
        var a0 = a, b0 = b, c0 = c, e0 = e, f0 = f, g0 = g, j0 = j, k0 = k;
        for (i = 0; i < 64; i++){
          t = k + ((f >>> 6 | f << 26) ^ (f >>> 11 | f << 21) ^ (f >>> 25 | f << 7)) + (f & g ^ ~f & j) + K[i] + w[i] | 0;
          u = ((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + (a & b ^ a & c ^ b & c) | 0;
          k = j; j = g; g = f; f = e + t | 0; e = c; c = b; b = a; a = t + u | 0;
        }
        a = a + a0 | 0; b = b + b0 | 0; c = c + c0 | 0; e = e + e0 | 0; f = f + f0 | 0; g = g + g0 | 0; j = j + j0 | 0; k = k + k0 | 0;
      }
      h[0] = a; h[1] = b; h[2] = c; h[3] = e; h[4] = f; h[5] = g; h[6] = j; h[7] = k;
    }
    var blocks = one ? sha1 : sha256;
    return {
      add: function (u){
        var p = 0;
        total += u.length;
        if (used){
          p = Math.min(64 - used, u.length); tail.set(u.subarray(0, p), used); used += p;
          if (used < 64) return;
          blocks(view(tail), 0, 64); used = 0;
        }
        var full = p + ((u.length - p) & ~63);
        blocks(view(u), p, full);
        tail.set(u.subarray(full)); used = u.length - full;
      },
      end: function (){
        var last = new Uint8Array(used < 56 ? 64 : 128), d = view(last), out = new Uint8Array(h.length * 4), i;
        last.set(tail.subarray(0, used)); last[used] = 128;
        d.setUint32(last.length - 8, Math.floor(total / 536870912)); d.setUint32(last.length - 4, total * 8 % 4294967296);
        blocks(d, 0, last.length);
        for (i = 0; i < h.length; i++) view(out).setUint32(i * 4, h[i]);
        return out;
      }
    };
  }
  // Hashes the given [from, to] ranges of the file, once for every name asked for. Each piece
  // is a separate read, so the page stays alive in between. Missing from the answer: a kind
  // that can't be done in pieces.
  async function hashRanges(blob, ranges, wanted, progress){
    var out = {}, on = [], done = 0, total = 0;
    wanted.forEach(function (n){ var h = hasher(n); if (h) on.push([n, h]); });
    ranges.forEach(function (r){ need(r[0] <= r[1] && r[1] <= blob.size, "a part lies outside the file"); total += r[1] - r[0]; });
    if (!on.length) return out;
    for (var r of ranges){
      for (var p = r[0]; p < r[1]; p += MB){
        var u = await read(blob, p, Math.min(MB, r[1] - p));
        on.forEach(function (x){ x[1].add(u); });
        done += u.length;
        if (progress) progress(done / total);
      }
    }
    on.forEach(function (x){ out[x[0]] = x[1].end(); });
    return out;
  }

  // ---------- Icons: refuse a picture that unpacks to something enormous ----------
  function base64(u){
    var s = "";
    for (var i = 0; i < u.length; i += 8192) s += String.fromCharCode.apply(null, u.subarray(i, i + 8192));
    return btoa(s);
  }
  // { type, w, h } for PNG and WebP; null for anything else.
  function picture(u){
    if (u.length < 30) return null;
    var d = view(u), tag = String.fromCharCode(u[12], u[13], u[14], u[15]), n;
    if (d.getUint32(0) === 0x89504e47 && tag === "IHDR") return { type: "image/png", w: d.getUint32(16), h: d.getUint32(20) };
    if (d.getUint32(0) !== 0x52494646 || d.getUint32(8) !== 0x57454250) return null;
    if (tag === "VP8X") return { type: "image/webp", w: 1 + (d.getUint32(24, true) & 0xffffff), h: 1 + (d.getUint32(26, true) >>> 8) };
    if (tag === "VP8L"){ n = d.getUint32(21, true); return { type: "image/webp", w: 1 + (n & 0x3fff), h: 1 + (n >>> 14 & 0x3fff) }; }
    if (tag === "VP8 ") return { type: "image/webp", w: d.getUint16(26, true) & 0x3fff, h: d.getUint16(28, true) & 0x3fff };
    return null;
  }

  root.SIGNCORE = { need: need, view: view, same: same, hex: hex, read: read, clean: clean, tlv: tlv, der: der, kids: kids, body: body, whole: whole,
    oid: oid, HASH: HASH, certificate: certificate, verify: verify, md5: md5, digest: digest, pkcs7: pkcs7, signer: signer, hasher: hasher, hashRanges: hashRanges,
    base64: base64, picture: picture };
})(typeof window !== "undefined" ? window : globalThis);
