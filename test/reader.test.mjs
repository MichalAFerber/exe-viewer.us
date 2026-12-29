// Reads programs built by build-exe.mjs: what each one says, who signed it, and whether it
// changed. Then damaged and hostile files, which must end in an answer or one sentence.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { bmp, hash, person } from "./der.mjs";
import { INFO, asks, exe, iconGroup, resources, sign, square, version } from "./build-exe.mjs";

for (const f of ["sign-core.js", "exe-core.js"]) vm.runInThisContext(fs.readFileSync(new URL("../" + f, import.meta.url), "utf8"), { filename: f });
const { EXECORE } = globalThis;
const open = (b) => EXECORE.open(new Blob([b]));
const check = async (b) => EXECORE.signature(await open(b), () => {});
const rsa = person("Example Maker", { issuer: "Example CA" }), ec = person("Second Maker", { type: "ec", issuer: "Example CA" }), wide = person("Ünïcode Maker", { issuer: "Example CA", text: bmp });
const plain = exe({ resources: resources() }), signed = sign(plain, [[rsa, "sha256"]]);
const flip = (b, at) => { const c = Buffer.from(b); c[at] ^= 1; return c; };
// What the page would show: a state, or a sentence. An error with no sentence gets a general one.
async function calm(b) {
  let a;
  try { a = await open(b); } catch { return "refused"; }
  try { return (await EXECORE.signature(a, () => {})).state; } catch { return "unchecked"; }
}

test("reads 64-bit and 32-bit programs, libraries, and .NET", async () => {
  const cases = [
    [{}, "64-bit Intel/AMD", "Windows app"], [{ bits: 32 }, "32-bit Intel/AMD", "Windows app"], [{ machine: 0xaa64 }, "64-bit ARM", "Windows app"],
    [{ subsystem: 3 }, "64-bit Intel/AMD", "Windows command-line app"], [{ dll: true }, "64-bit Intel/AMD", "Windows library"],
    [{ bits: 32, net: 1 }, "any", "Windows app", true], [{ bits: 32, net: 3 }, "32-bit Intel/AMD", "Windows app", true], [{ bits: 32, net: 0x20003 }, "32-bit, on any", "Windows app", true],
  ];
  for (const [how, machine, kind, dotnet] of cases) {
    const a = await open(exe({ resources: resources(), ...how }));
    assert.deepEqual([a.machine, a.kind, !!a.dotnet], [machine, kind, !!dotnet], JSON.stringify(how));
    assert.deepEqual({ ...a.info }, INFO);
    assert.deepEqual(a.imports, ["KERNEL32.dll", "USER32.dll"]);
    assert.deepEqual(a.missing, []);
    assert.equal(a.size, plain.length);
    assert.deepEqual(a.contains, [[2, "icon images"], [1, "dialog"], [1, "icon"], [1, "version"], [1, "manifest"]]);
    assert.match(a.icon, /^data:image\//);
  }
});
test("administrator rights", async () => {
  for (const level of ["asInvoker", "highestAvailable", "requireAdministrator"]) assert.equal((await open(exe({ resources: resources({ level }) }))).admin, level);
  assert.equal((await open(exe())).admin, "");
});
test("a program that says nothing", async () => {
  const a = await open(exe({ imports: [] }));
  assert.deepEqual([Object.values(a.info).filter(Boolean), a.imports, a.contains, a.icon, a.missing], [[], [], [], "", []]);
});
test("prefers US English when there are several languages", async () => {
  const a = await open(exe({ resources: resources({ info: { "040704b0": { ProductName: "Prüfprogramm" }, "040904b0": INFO } }) }));
  assert.equal(a.info.ProductName, "Test Program");
});

test("signed and unchanged", async () => {
  const cases = [
    ["64-bit", signed, ["SHA-256"], ["Example Maker"]], ["32-bit", sign(exe({ bits: 32, resources: resources() }), [[rsa, "sha256"]]), ["SHA-256"], ["Example Maker"]],
    ["EC key", sign(plain, [[ec, "sha256"]]), ["SHA-256"], ["Second Maker"]], ["SHA-1", sign(plain, [[rsa, "sha1"]]), ["SHA-1"], ["Example Maker"]],
    ["signed twice", sign(plain, [[rsa, "sha1"], [rsa, "sha256"]]), ["SHA-1", "SHA-256"], ["Example Maker"]],
    ["signed by two", sign(plain, [[rsa, "sha1"], [wide, "sha256"]]), ["SHA-1", "SHA-256"], ["Example Maker", "Ünïcode Maker"]],
    ["an installer with a large load behind it", sign(exe({ overlay: Buffer.alloc(9000001, 7) }), [[rsa, "sha256"]]), ["SHA-256"], ["Example Maker"]],
  ];
  for (const [what, b, hashes, names] of cases) {
    const s = await check(b);
    assert.deepEqual([s.state, s.loose, s.hashes, s.signers.map((x) => x.name)], ["unchanged", false, hashes, names], what);
    assert.equal(s.signers[0].issuer, "Example CA");
  }
});
test("not signed", async () => assert.equal((await check(plain)).state, "unsigned"));
test("a hash this page can't compute is not called changed", async () => assert.equal(await calm(sign(plain, [[rsa, "sha384"]])), "unchecked"));

test("one changed byte shows as changed, wherever it is", async () => {
  const table = plain.length, pe = signed.readUInt32LE(60), skip = [pe + 24 + 64, pe + 24 + 112 + 32], seen = {};
  for (let i = 0; i < table; i += 11) {
    if ((i >= skip[0] && i < skip[0] + 4) || (i >= skip[1] && i < skip[1] + 8)) continue;       // the two fields signing leaves out
    const r = await calm(flip(signed, i));
    seen[r] = (seen[r] || 0) + 1;
    assert.ok(r === "changed" || r === "refused", i + ": " + r);
  }
  assert.ok(seen.changed > 700, JSON.stringify(seen));
  const big = sign(exe({ overlay: Buffer.alloc(9000001, 7) }), [[rsa, "sha256"]]);
  assert.equal((await check(flip(big, 7000000))).state, "changed", "in the load behind an installer");
  const twice = sign(plain, [[rsa, "sha1"], [rsa, "sha256"]]);
  assert.equal((await check(flip(twice, 1500))).state, "changed");
});
test("bytes added after the signature, or a signature cut off", async () => {
  assert.notEqual(await calm(Buffer.concat([signed, Buffer.from("more")])), "unchanged");
  assert.equal(await calm(signed.subarray(0, signed.length - 100)), "unchecked");
  assert.equal(await calm(signed.subarray(0, plain.length)), "unchecked");
});
test("data hidden behind the signature is mentioned", async () => {
  const s = await check(sign(plain, [[rsa, "sha256"]], { extra: Buffer.from("tag 12345") }));
  assert.deepEqual([s.state, s.loose], ["unchanged", true]);
});
test("a signature moved from another program, or by the wrong key", async () => {
  const other = exe({ resources: resources({ info: { "040904b0": { ...INFO, ProductName: "Best Program" } } }) });
  const moved = Buffer.concat([other, signed.subarray(plain.length)]), at = signed.readUInt32LE(60) + 24 + 112 + 32;
  signed.copy(moved, at, at, at + 8);
  assert.equal((await check(moved)).state, "changed");
  assert.equal((await check(sign(plain, [[{ ...rsa, sign: ec.sign }, "sha256"]]))).state, "changed");
  // the program and the hash written beside it both replaced, but not the signature
  const sum = (b) => hash("sha256", Buffer.concat([b.subarray(0, at - 80), b.subarray(at - 76, at), b.subarray(at + 8, plain.length)]));
  const forged = flip(signed, 1500), where = signed.indexOf(sum(signed));
  assert.ok(where > plain.length);
  sum(forged).copy(forged, where);
  assert.equal((await check(forged)).state, "changed");
});

test("text that tries to hide or hurt is cleaned", async () => {
  const a = await open(exe({ imports: ["a\u0001b<img src=x onerror=alert(1)>.dll"], resources: resources({ info: { "040904b0": { ProductName: "a\u200bb\u202egpj.exe\u0007<script>", CompanyName: "x".repeat(20000), LegalCopyright: "half \ud83d" } } }) }));
  const all = Object.values(a.info).join("") + a.imports.join("");
  assert.doesNotMatch(all, /[\p{Cc}\u200b-\u200f\u202a-\u202e\u2066-\u2069]/u);
  assert.ok(a.info.ProductName.includes("<script>"), "kept as plain text");
  assert.ok(a.info.CompanyName.length <= 1000);
  assert.equal(all.isWellFormed(), true, "half a letter");
});
test("not a program", async () => {
  const old = Buffer.alloc(200); old.write("MZ");
  for (const [what, b] of [["empty", ""], ["text", "hello ".repeat(99)], ["a DOS program", old], ["a ZIP", Buffer.from("504b0304" + "00".repeat(90), "hex")], ["cut short", plain.subarray(0, 200)]])
    await assert.rejects(open(b), (e) => /^[A-Z].*\.$/.test(e.say), what);
});
test("resource trees that loop, overlap, or lie", async () => {
  const u = (...n) => { const b = Buffer.alloc(n.length * 4); n.forEach((x, i) => b.writeUInt32LE(x >>> 0, i * 4)); return b; };
  const loop = Buffer.concat([u(0, 0, 0, 0x20000), u(3, 0x80000000), u(16, 0x80000000)]);   // both folders are the folder they are in
  const many = Buffer.concat([u(0, 0, 0, 0xffff0000), ...Array.from({ length: 4000 }, (_, i) => u(i, 0x80000000))]);
  const lie = Buffer.concat([u(0, 0, 0, 0x10000), u(16, 0x80000018), u(0, 0, 0, 0x10000), u(1, 0x80000030), u(0, 0, 0, 0x10000), u(1033, 72), u(0xfffffff0, 0xffffffff, 0, 0)]);
  const start = performance.now();
  for (const r of [loop, many, lie, Buffer.alloc(16, 255), Buffer.alloc(3)]) assert.equal((await open(exe({ resources: r }))).machine, "64-bit Intel/AMD");
  assert.ok(performance.now() - start < 2000);
});
test("icons that lie about their size", async () => {
  const icon = async (list, img) => (await open(exe({ resources: { 3: [[1, img]], 14: [[1, iconGroup(list)]] } }))).icon;
  const good = square(16, [1, 2, 3]), lie = Buffer.from(good), png = Buffer.from("89504e470d0a1a0a0000000d494844520000ea600000ea600806000000", "hex");
  lie.writeInt32LE(0x7fffffff, 4); lie.writeInt32LE(0x7fffffff, 8);
  assert.match(await icon([[1, 16, good]], good), /^data:image\//);
  await icon([[1, 16, lie]], lie);
  await icon([[9, 16, good]], good);
  assert.equal(await icon([[1, 16, png]], png), "", "a picture of 60,000 by 60,000 is not shown");
  assert.ok((await icon([[1, 16, lie]], lie)).length < 3e6);
});
test("a version block with bad lengths, and a manifest that is not text", async () => {
  const good = version({ "040904b0": INFO });
  for (let i = 0; i < good.length; i += 2) for (const n of [0, 1, 0xffff]) {
    const b = Buffer.from(good); b.writeUInt16LE(n, i);
    await open(exe({ resources: { 16: [[1, b]] } }));
  }
  await open(exe({ resources: { 24: [[1, Buffer.alloc(100000, 0xff)]], 16: [[1, asks("x")]] } }));
});
test("random damage never hangs, crashes, or passes as unchanged by accident", async () => {
  let seed = 7;
  const rnd = (n) => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) % n, seen = {}, slow = [];
  const files = [signed, exe({ bits: 32, net: 1, resources: resources() }), sign(exe({ bits: 32, resources: resources() }), [[rsa, "sha1"], [ec, "sha256"]])];
  for (let i = 0; i < 2000; i++) {
    let b = Buffer.from(files[i % 3]);
    // half of the damage goes in the headers, where the sizes and counts are
    for (let k = rnd(6) + 1; k; k--) { const at = rnd(rnd(2) ? 0x300 : b.length - 4); if (rnd(2)) b[at] = rnd(256); else b.writeUInt32LE([0, 0xffffffff, 0x7fffffff, 0x80000000, rnd(b.length)][rnd(5)], at); }
    if (rnd(8) === 0) b = b.subarray(0, rnd(b.length));
    const t = performance.now(), r = await calm(b);
    seen[r] = (seen[r] || 0) + 1;
    if (performance.now() - t > 1000) slow.push(i);
  }
  assert.deepEqual(slow, []);
  assert.ok(seen.refused && seen.changed && seen.unsigned, JSON.stringify(seen));
});

test("a name from a file is shown without the letters that can't be seen", () => {
  const { clean } = globalThis.SIGNCORE;
  assert.equal(clean("Fire\u00adfox\u{e0041}\u{e007f}\u202e\u200b\u3164"), "Firefox");
  assert.equal(clean("\u00ad\u{e0020}"), "");
  assert.equal(clean("Café 👩‍💻 写真"), "Café 👩‍💻 写真");
});
