// Builds Windows programs from nothing, for the tests. No file here comes from anyone's real
// program, none has any code in it, and none is kept in the repo: each is made when needed.
import { writeFileSync } from "node:fs";
import { hash, pkcs7, seq, set, oid, oct, der, alg, HASH } from "./der.mjs";

const u16 = (...n) => { const b = Buffer.alloc(n.length * 2); n.forEach((x, i) => b.writeUInt16LE(x & 0xffff, i * 2)); return b; };
const u32 = (...n) => { const b = Buffer.alloc(n.length * 4); n.forEach((x, i) => b.writeUInt32LE(x >>> 0, i * 4)); return b; };
const cat = (...b) => Buffer.concat(b.map((x) => Buffer.from(x)));
const pad = (b, n) => cat(b, Buffer.alloc((n - b.length % n) % n));
const wide = (s) => Buffer.from(s + "\0", "utf16le");

// ---------- Resources ----------
// A version block, as Windows stores it. `languages` is { "040904b0": { ProductName: "…" } }.
// `before` puts blocks of other names in front: [[name, { ProductName: "…" }]].
export function version(languages, before = []) {
  const block = (key, value, kids = [], text = 1, units = value.length) => {
    let b = pad(cat(u16(0, units, text), wide(key)), 4);
    b = cat(b, value);
    for (const k of kids) b = cat(pad(b, 4), k);
    b.writeUInt16LE(b.length, 0);
    return b;
  };
  const tables = Object.entries(languages).map(([lang, says]) => block(lang, Buffer.alloc(0), Object.entries(says).map(([k, v]) => block(k, wide(v), [], 1, v.length + 1))));
  return block("VS_VERSION_INFO", cat(u32(0xfeef04bd, 0x10000), Buffer.alloc(44)), [...before.map(([key, says]) => block(key, Buffer.alloc(0), [block("040904b0", Buffer.alloc(0), Object.entries(says).map(([k, v]) => block(k, wide(v), [], 1, v.length + 1)))])), block("StringFileInfo", Buffer.alloc(0), tables)], 0);
}
// A solid square, the way icons hold it: a small header, rows of color, and a mask.
export function square(side, [r, g, b]) {
  const px = Buffer.alloc(side * side * 4);
  for (let i = 0; i < px.length; i += 4) px.set([b, g, r, 255], i);
  return cat(u32(40, side, side * 2), u16(1, 32), u32(0, px.length, 0, 0, 0, 0), px, Buffer.alloc(Math.ceil(side / 32) * 4 * side));
}
export const iconGroup = (list) => cat(u16(0, 1, list.length), ...list.map(([id, side, img]) => cat([side & 255, side & 255, 0, 0], u16(1, 32), u32(img.length), u16(id))));
export const asks = (level) => Buffer.from(`<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="${level}" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>`);
// res: { type: [[id, bytes]] } -> the three-level tree, then the data. In place of the bytes,
// [[language, bytes]] holds one thing in several languages.
function tree(res, base) {
  const types = Object.entries(res).map(([t, list]) => [Number(t), list]), several = (b) => Buffer.isBuffer(b) ? [[1033, b]] : b;
  const items = types.reduce((n, [, l]) => n + l.length, 0), count = types.reduce((n, [, l]) => n + l.reduce((m, [, b]) => m + several(b).length, 0), 0);
  const dir = (kids) => cat(u32(0, 0, 0), u16(0, kids.length), ...kids.map(([id, to]) => u32(id, to)));
  let sub = 16 + types.length * 8, leaf = sub + types.length * 16 + items * 8, info = leaf + items * 16 + count * 8, at = info + count * 16;
  const one = [], two = [], three = [], four = [], data = [];
  for (const [t, list] of types) {
    one.push([t, 0x80000000 + sub]); sub += 16 + list.length * 8;
    two.push(dir(list.map(([id, b]) => {
      const kids = several(b).map(([lang, one]) => {
        const x = pad(one, 8), here = info;
        four.push(u32(base + at, one.length, 0, 0)); data.push(x); at += x.length; info += 16;
        return [lang, here];
      }), here = leaf;
      three.push(dir(kids)); leaf += 16 + kids.length * 8;
      return [id, 0x80000000 + here];
    })));
  }
  return cat(dir(one), ...two, ...three, ...four, ...data);
}

// ---------- The program ----------
// `late` are parts loaded only when needed, in rows of the kind `row`. `bss` is a section that
// takes room in memory and has a size, but nothing in the file. `flat` lays the program out in
// small steps, each part at its own address, as some drivers are. `home` is the address it was
// built for, `moves` is [[page, [entries]]], what Windows changes when it can't have that one,
// `settings` is the part that holds a program's settings, and `room` the size of the resources.
export function exe({ late = [], row = 1, bss = 0, flat = false, bits = 64, machine = bits === 64 ? 0x8664 : 0x14c, dll = false, subsystem = 2, imports = ["KERNEL32.dll", "USER32.dll"], resources = null, net = null, home, moves, settings, room, overlay = Buffer.alloc(0) } = {}) {
  const plus = bits === 64, dirs = Array.from({ length: 16 }, () => [0, 0]), sections = [], headSize = 0x400, step = flat ? 16 : 512, page = flat ? 16 : 4096;
  const add = (name, make) => {
    const last = sections.at(-1), va = last ? last.va + Math.ceil(last.size / page) * page : flat ? headSize : 4096, from = last ? last.from + last.body.length : headSize;
    const body = pad(make(va), step);
    sections.push({ name, va, from, body, size: body.length, at: from });
    return va;
  };
  add(".text", (va) => {
    if (net == null) return Buffer.alloc(16, 0xcc);
    dirs[14] = [va, 72];
    return cat(u32(72), u16(2, 5), u32(0, 0, net), Buffer.alloc(52));
  });
  if (imports.length) add(".idata", (va) => {
    // one row for each file, then what it wants from that file (item 1), then its name
    const names = [];
    let at = 20 * (imports.length + 1);
    const rows = imports.map((n) => {
      const want = plus ? u32(1, 0x80000000, 0, 0) : u32(0x80000001, 0), b = cat(want, want, Buffer.from(n + "\0", "latin1"));
      const row = u32(va + at, 0, 0, va + at + want.length * 2, va + at + want.length);
      names.push(b); at += b.length;
      return row;
    });
    dirs[1] = [va, at];
    return cat(...rows, Buffer.alloc(20), ...names);
  });
  if (resources) add(".rsrc", (va) => { const b = Buffer.isBuffer(resources) ? resources : tree(resources, va); dirs[2] = [va, room ?? b.length]; return b; });
  if (late.length) add(".didat", (va) => {
    let at = 32 * (late.length + 1);
    const rows = late.map((n) => { const r = u32(row, va + at, 0, 0, 0, 0, 0, 0); at += n.length + 1; return r; });
    dirs[13] = [va, 32 * (late.length + 1)];
    return cat(...rows, Buffer.alloc(32), ...late.map((n) => n + "\0"));
  });
  if (moves) add(".reloc", (va) => { const b = Buffer.isBuffer(moves) ? moves : cat(...moves.map(([at, list]) => cat(u32(at, 8 + list.length * 2), u16(...list)))); dirs[5] = [va, b.length]; return b; });
  if (settings) add(".cfg", (va) => { dirs[10] = [va, settings.length]; return settings; });
  if (bss) { add(".bss", () => Buffer.alloc(0)); Object.assign(sections.at(-1), { size: bss, at: 0 }); }
  const size = sections.at(-1).va + Math.ceil(sections.at(-1).size / page) * page;
  const optional = cat(u16(plus ? 0x20b : 0x10b, 14), u32(512, 512, 0, 4096, 4096), plus ? u32(home ?? 0x40000000, 1) : u32(4096, home ?? 0x400000), u32(page, step), u16(6, 0, 0, 0, 6, 0), u32(0, size, headSize, 0), u16(subsystem, 0x8160),
    Buffer.alloc(plus ? 32 : 16), u32(0, 16), ...dirs.map((d) => u32(...d)));
  const head = cat("MZ", Buffer.alloc(22), u16(0x40), Buffer.alloc(34), u32(0x80), Buffer.alloc(64), "PE\0\0", u16(machine, sections.length), u32(0, 0, 0), u16(optional.length, dll ? 0x2022 : 0x22), optional,
    ...sections.map((s) => { const n = Buffer.alloc(8); n.write(s.name); return cat(n, u32(s.size, s.va, s.size, s.at, 0, 0), u16(0, 0), u32(0x40000040)); }));
  return cat(head, Buffer.alloc(headSize - head.length), ...sections.map((s) => s.body), overlay);
}

// ---------- Signing ----------
const places = (b) => { const pe = b.readUInt32LE(60), op = pe + 24; return { checksum: op + 64, entry: op + (b.readUInt16LE(op) === 0x20b ? 112 : 96) + 32 }; };
const INDIRECT = "1.3.6.1.4.1.311.2.1.4";
function envelope(b, who, h, unsigned, bag) {
  const { checksum, entry } = places(b), sum = hash(h, cat(b.subarray(0, checksum), b.subarray(checksum + 4, entry), b.subarray(entry + 8)));
  const says = cat(seq(oid("1.3.6.1.4.1.311.2.1.15"), seq(der(3, [0]), der(0xa0, der(0xa2, der(0x80))))), seq(alg(HASH[h]), oct(sum)));
  return pkcs7(who, h, says, { info: seq(oid(INDIRECT), der(0xa0, seq(says))), attrs: INDIRECT, unsigned, bag });
}
// `list` is [[who, hash name]]: the first signs, and each later one sits inside it. `extra` is
// data hidden after the signature, where signing doesn't look. So are `entry`, a second entry
// in the table, `beside`, unsigned data in the signature, and `bag`, data among the certificates.
// `into` moves the table to that place in the program, and what followed it comes after.
export function sign(program, list, { extra = Buffer.alloc(0), entry, beside = [], bag, into } = {}) {
  const b = pad(program, 8), rest = list.slice(1).map(([who, h]) => envelope(b, who, h));
  const p7 = pad(cat(envelope(b, ...list[0], rest.length || beside.length ? cat(...(rest.length ? [seq(oid("1.3.6.1.4.1.311.2.4.1"), set(...rest))] : []), ...beside) : null, bag), extra), 8);
  const table = cat(u32(p7.length + 8), u16(0x200, 2), p7, entry ? cat(u32(entry.length + 8), u16(0x200, 1), entry) : ""), at = into ?? b.length;
  const out = cat(b.subarray(0, at), table, b.subarray(at));
  u32(at, table.length).copy(out, places(b).entry);
  return out;
}

export const INFO = { ProductName: "Test Program", ProductVersion: "4.5.6", FileDescription: "A program for tests", CompanyName: "Example Maker", FileVersion: "4.5.6.0", LegalCopyright: "© 2026 Example Maker" };
export function resources({ info = { "040904b0": INFO }, level = "asInvoker", manifests = [[1, asks(level)]] } = {}) {
  const small = square(16, [200, 0, 0]), big = square(32, [29, 78, 216]);
  return { 3: [[1, small], [2, big]], 5: [[101, Buffer.alloc(24)]], 14: [[1, iconGroup([[1, 16, small], [2, 32, big]])]], 16: [[1, version(info)]], 24: manifests };
}

// `node test/build-exe.mjs` rewrites the one file page-view.mjs needs on disk. It holds the
// link that test looks for.
if (import.meta.main) {
  const info = { "040904b0": { ProductName: "Test Program", CompanyName: "https://partner.example/deal?for=jane-roe" } };
  writeFileSync(new URL("fixtures/page-view-sample.exe", import.meta.url), exe({ resources: { 16: [[1, version(info)]] } }));
}
