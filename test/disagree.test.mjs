// Programs built so that Windows would read them one way and a careless reader another: to look
// unchanged, or to hide that they ask for administrator rights. Each must be called unchecked
// or unknown, or be read the way Windows reads it. Every test here failed on an earlier version.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { oct, oid, person, seq, set } from "./der.mjs";
import { asks, exe, resources, sign, version } from "./build-exe.mjs";

for (const f of ["sign-core.js", "exe-core.js"]) vm.runInThisContext(fs.readFileSync(new URL("../" + f, import.meta.url), "utf8"), { filename: f });
const { EXECORE } = globalThis;
const open = (b) => EXECORE.open(new Blob([b]));
const check = async (b) => EXECORE.signature(await open(b), () => {});
const who = person("Example Maker", { issuer: "Example CA" }), one = [[who, "sha256"]];
const program = exe({ resources: resources() });
const admin = async (...manifests) => (await open(exe({ resources: resources({ manifests: manifests.map((m, i) => Array.isArray(m) ? m : [i + 1, Buffer.from(m)]) }) }))).admin;
const wrap = (inside) => `<assembly xmlns="urn:schemas-microsoft-com:asm.v1"><trustInfo><security><requestedPrivileges>${inside}</requestedPrivileges></security></trustInfo></assembly>`;
const level = (x) => `<requestedExecutionLevel level="${x}"/>`, ADMIN = "requireAdministrator";

test("a signature table that isn't the last thing in the file", async () => {
  // Windows skips the table when it hashes the file, wherever the table is. Moved into the
  // middle, it could hold a different program under someone else's signature.
  const long = exe({ resources: resources(), overlay: Buffer.alloc(4096, 7) });
  assert.equal((await check(sign(long, one))).state, "unchanged");
  assert.equal((await check(sign(long, one, { into: program.length }))).state, "unchecked", "after the program, with data behind it");
  assert.equal((await check(sign(long, one, { into: 0x800 }))).state, "unchecked", "inside the program");
  // last in the file, but the program claims those bytes too
  const claims = Buffer.from(program), section = claims.indexOf(".rsrc");
  claims.writeUInt32LE(claims.readUInt32LE(section + 16) + 512, section + 16);
  assert.equal((await check(sign(claims, one))).state, "unchecked", "inside the last section");
});
test("administrator: a manifest that isn't plain, simple text", async () => {
  const real = wrap(level(ADMIN));
  for (const [what, m] of [["a comment", wrap(`<!-- ${level("asInvoker")} -->${level(ADMIN)}`)], ["a data block", wrap(`<x><![CDATA[${level("asInvoker")}]]></x>${level(ADMIN)}`)], ["an instruction", wrap(`<?x ${level("asInvoker")}?>${level(ADMIN)}`)],
    ["a letter as a number", wrap(level("require&#65;dministrator"))], ["and in hex", wrap(level("&#x72;equireAdministrator"))], ["a sign in quotes", wrap(`<requestedExecutionLevel a="/>" level='${ADMIN}'/>`)],
    ["a prefix", wrap(`<v3:requestedExecutionLevel xmlns:v3="urn:schemas-microsoft-com:asm.v3" level = "${ADMIN}" ></v3:requestedExecutionLevel>`)], ["UTF-16", Buffer.from("\ufeff" + real, "utf16le")], ["UTF-16 with no mark", Buffer.from(real, "utf16le")],
    ["UTF-16, the other way around", Buffer.from("\ufeff" + real, "utf16le").swap16()], ["a mark in front", "\ufeff" + real], ["a first line", `<?xml version="1.0" encoding="UTF-8"?>\r\n${real}\0\0`], ["other letters", wrap(level("REQUIREADMINISTRATOR"))]])
    assert.equal(await admin(m), ADMIN, what);
  assert.equal(await admin([1, asks(ADMIN)], [2, asks("asInvoker")]), ADMIN, "Windows uses number 1");
  assert.equal(await admin(wrap("<x/>")), "", "a manifest that doesn't say");
});
test("administrator: couldn't tell", async () => {
  for (const [what, ...m] of [["cut short", wrap(level("asInvoker")).slice(0, -5)], ["never ends", "<assembly>" + level("asInvoker")], ["ends in the wrong order", wrap(`<a><b></a></b>${level("asInvoker")}`)], ["a level nobody knows", wrap(level("asRoot"))], ["no level", wrap("<requestedExecutionLevel/>")],
    ["said twice", wrap(level("asInvoker") + level(ADMIN))], ["one attribute twice", wrap(`<requestedExecutionLevel level="asInvoker" level="${ADMIN}"/>`)], ["a document type", `<!DOCTYPE a [<!ENTITY b "c">]>${wrap(level("asInvoker"))}`],
    ["an unknown sign", wrap(level("asInvoker&x;"))], ["another alphabet", `<?xml version="1.0" encoding="utf-7"?>${wrap(level("asInvoker"))}`], ["an alphabet hidden from us", `<?xml version="1.0" a=">" encoding="utf-7"?>${wrap(level("asInvoker"))}`],
    ["bytes that aren't text", Buffer.from(wrap(level("asInvoker") + "\xff"), "latin1")], ["two number 1s that differ", [1, asks("asInvoker")], [1, asks(ADMIN)]], ["over 1 MB", wrap(level(ADMIN)) + " ".repeat(1 << 20)], ["no elements", "plain words"], ["none with number 1", [2, asks(ADMIN)]]])
    assert.equal(await admin(...m), "unknown", what);
  // too many resources to read: the page says so, and must not say "Doesn't ask for it"
  const many = resources({ level: ADMIN });
  many[5] = Array.from({ length: 21000 }, (_, i) => [i + 1, Buffer.alloc(8)]);
  const a = await open(exe({ resources: many }));
  assert.deepEqual([a.missing, a.admin], [["resources", "version"], "unknown"]);
  // the entry that leads to the manifest points past the end
  const b = exe({ resources: resources({ level: ADMIN }) }), tree = b.readUInt32LE(b.indexOf(".rsrc") + 20), manifests = tree + (b.readUInt32LE(tree + 16 + 4 * 8 + 4) & 0xffff);
  b.writeUInt32LE(0x8fffffff, manifests + 20);
  const c = await open(b);
  assert.deepEqual([c.missing.includes("resources"), c.admin], [true, "unknown"]);
});
test("a program Windows changes while it loads it", async () => {
  // sections: .text 0x1000, .idata 0x2000, .rsrc 0x3000, .reloc 0x4000
  const facts = async (o) => { const a = await open(exe({ bits: 32, resources: resources({ level: ADMIN }), ...o })); return [a.admin, a.missing.join(), a.imports.length, a.info.ProductName || "", !!a.icon]; };
  const good = [ADMIN, "", 2, "Test Program", true], gone = ["unknown", "imports,resources,version", 0, "", false], at = (n) => 0x3000 | n;
  assert.deepEqual(await facts({}), good);
  assert.deepEqual(await facts({ moves: [[0x1000, [at(4), at(8), 0, 0]]] }), good, "in its code, as in most programs");
  const names = exe({ bits: 32 }), name = 0x2000 + names.indexOf("USER32.dll") - names.readUInt32LE(names.indexOf(".idata") + 20);
  for (const [what, page, entry] of [["the header", 0, at(64)], ["the first row of files", 0x2000, at(12)], ["a file's name", 0x2000, at(name - 0x2000 + 2)], ["the byte in front of it, and three of it", 0x2000, at(name - 0x2001)],
    ["the resources", 0x3000, at(0x100)], ["across two pages", 0x2000, 0xa000 | 0xffa], ["another kind of change", 0x3000, 0x1100]]) assert.deepEqual(await facts({ moves: [[0x1000, [at(4), 0]], [page, [entry, 0]]] }), gone, what);
  for (const [what, moves] of [["a list cut short", Buffer.from([0, 16, 0, 0, 40, 0, 0, 0, 4, 48])], ["a block of no size", Buffer.alloc(12)], ["a page past the end", [[0xffffffff, [at(1), 0]]]]]) assert.deepEqual(await facts({ moves }), gone, what);
  for (const home of [0, 0x80000000, 0xfffe0000]) assert.deepEqual(await facts({ home }), gone, "built for " + home);
  assert.deepEqual(await facts({ home: 0x7fff0000 }), good);
  assert.equal((await open(exe({ home: 0, resources: resources({ level: ADMIN }) }))).admin, ADMIN, "64-bit programs may be built for 0");
  const late = await open(exe({ late: ["WS2_32.dll"], moves: [[0x3000, [at(4), 0]]] }));
  assert.deepEqual(late.missing, ["imports", "resources", "version"], "a list of files loaded later");
});
test("administrator: the level counts only where Windows looks for it", async () => {
  const deep = (names, space) => names.reduceRight((inner, n, i) => `<${n}${i ? "" : ` xmlns="${space}"`}>${inner}</${n}>`, level(ADMIN)), path = ["assembly", "trustInfo", "security", "requestedPrivileges"];
  for (const v of ["v1", "v2", "v3"]) assert.equal(await admin(deep(path, "urn:schemas-microsoft-com:asm." + v)), ADMIN, v);
  for (const [what, m] of [["no namespace", wrap(level(ADMIN)).replace(/ xmlns="[^"]+"/, "")], ["another namespace", wrap(`<x xmlns="urn:example:notes">${level(ADMIN)}</x>`)], ["an unknown version", deep(path, "urn:schemas-microsoft-com:asm.v4")],
    ["a namespace in the wrong case", deep(path, "URN:schemas-microsoft-com:asm.v1")], ["too shallow", deep(path.slice(0, 3), "urn:schemas-microsoft-com:asm.v1")], ["too deep", deep([...path, "x"], "urn:schemas-microsoft-com:asm.v1")],
    ["a wrong step", deep(["assembly", "trustInfo", "secureity", "requestedPrivileges"], "urn:schemas-microsoft-com:asm.v1")], ["a prefix nobody declared", wrap(`<v9:requestedExecutionLevel level="${ADMIN}"/>`)],
    ["another namespace above it", deep(path, "urn:schemas-microsoft-com:asm.v1").replace("<security>", '<security xmlns="urn:example:notes">')], ["other letters", wrap(`<RequestedExecutionLevel level="${ADMIN}"/>`)]]) assert.equal(await admin(m), "unknown", what);
});
test("a file's name with a sign the page wouldn't show, or a row Windows stops at", async () => {
  for (const c of ["\x81", "\x01", " ", "\x7f"]) assert.ok((await open(exe({ imports: ["KERNEL32" + c + ".dll", "USER32.dll"] }))).missing.includes("imports"), JSON.stringify(c));
  assert.ok((await open(exe({ late: ["WS2\xad_32.dll"] }))).missing.includes("late"), "one loaded later");
  const b = exe({ imports: ["KERNEL32.dll", "USER32.dll", "WS2_32.dll"] });
  b.writeUInt32LE(0, b.readUInt32LE(b.indexOf(".idata") + 20) + 20 + 16);
  const a = await open(b);
  assert.deepEqual([a.imports, a.missing], [["KERNEL32.dll"], ["imports"]]);
});
test("the version text comes from one block, in one language", async () => {
  const says = (n, more) => ({ ProductName: n, ...more }), named = async (...list) => { const a = await open(exe({ resources: { 16: [[1, ...list]] } })); return [a.info.ProductName, a.info.CompanyName, a.missing.join()]; };
  assert.deepEqual(await named(version({ "040904b0": says("Real") }, [["StringFileInf0", says("Fake")]])), ["Real", "", ""], "a block Windows doesn't know, in front");
  assert.deepEqual(await named(version({ "040904b0": says("Real") }, [["StringFileInfo", says("Real")]])), ["Real", "", ""], "Windows takes the first of two");
  assert.deepEqual(await named(version({ "040704b0": says("Echt", { CompanyName: "Fake" }), "040904b0": says("Real") })), ["Real", "", ""], "no mix of two languages");
  const [de, fr, en] = [["040704b0", "Echt"], ["040c04b0", "Vrai"], ["040904b0", "Real"]].map(([k, n]) => version({ [k]: says(n) }));
  assert.deepEqual(await named([[1031, de], [1033, en], [1036, fr]]), ["Real", "", ""], "U.S. English");
  assert.deepEqual(await named([[1031, de], [1036, fr]]), ["Echt", "", ""], "or else the first");
  assert.deepEqual(await named([[0, en], [0, en]]), ["Real", "", ""], "the same thing twice");
  assert.deepEqual((await named([[0, en], [0, de]]))[2], "version,resources", "two that differ, as in one of Microsoft's own files");
});
test("resources: only what is inside the size the header gives", async () => {
  const full = exe({ resources: resources({ level: ADMIN }) }), size = full.readUInt32LE(full.indexOf(".rsrc") + 16), see = async (room) => { const a = await open(exe({ resources: resources({ level: ADMIN }), room })); return [a.admin, a.info.ProductName || ""]; };
  assert.deepEqual(await see(size), [ADMIN, "Test Program"]);
  for (const room of [0, 15, 16, 100, 600, size - 512]) assert.equal((await see(room))[0], "unknown", "of " + room);
});
test("a program for ARM PCs that says it's for Intel and AMD", async () => {
  const set = (size, value) => { const b = Buffer.alloc(320); b.writeUInt32LE(size); b.writeBigUInt64LE(value, 200); return b; }, kind = async (o) => (await open(exe(o))).machine;
  assert.equal(await kind({ settings: set(320, 0x40001000n) }), "");
  assert.equal(await kind({ settings: set(320, 0n) }), "64-bit Intel/AMD");
  assert.equal(await kind({ settings: set(148, 0x40001000n) }), "64-bit Intel/AMD", "settings too old to have that line");
  assert.equal(await kind({ machine: 0xaa64, settings: set(320, 0x40001000n) }), "64-bit ARM", "one that says so itself");
});
test("a list of parts that never ends is not shown as complete", async () => {
  const b = exe({ imports: ["KERNEL32.dll", "own-part.dll"] }), at = b.readUInt32LE(b.indexOf(".idata") + 20);
  b.fill(0xff, at + 40, at + 60);                                   // over the blank row that ends it
  assert.ok((await open(b)).missing.includes("imports"));
  const many = await open(exe({ imports: Array.from({ length: 2500 }, (_, i) => "p" + i) }));
  assert.ok(many.imports.length < 2500 && many.missing.includes("imports"));
});
test("administrator: a manifest built to be slow", async () => {
  for (const [what, m] of [["elements", "<requestedExecutionLevel ".repeat(40000)], ["blanks", "<a" + " ".repeat(1e6)], ["comments", "<a>" + "<!--".repeat(250000)], ["signs", `<a b="${"&".repeat(1e6 - 9)}"/>`], ["zeros", "<a/>" + "\0".repeat(1e6 - 9) + "x"], ["depth", "<a>".repeat(330000)], ["one name", "<" + "a".repeat(1e6)], ["first line", "<?xml " + "encoding ".repeat(110000)]]) {
    const start = performance.now();
    assert.equal(await admin(m), "unknown", what);
    assert.ok(performance.now() - start < 1000, what + " took " + (performance.now() - start));
  }
});
test("data hidden beside the signature is mentioned", async () => {
  const time = seq(oid("1.3.6.1.4.1.311.3.3.1"), set(seq()));
  for (const [what, o, loose] of [["a second entry in the table", { entry: Buffer.alloc(800, 65) }, true], ["an unknown kind of note", { beside: [seq(oid("1.3.6.1.4.1.311.99.1"), set(oct(Buffer.alloc(800, 65))))] }, true],
    ["among the certificates", { bag: [seq(oct(Buffer.alloc(800, 65)))] }, true], ["not even a certificate's kind", { bag: [oct(Buffer.alloc(800, 65))] }, true], ["a date from a time service", { beside: [time] }, false], ["a real certificate", { bag: [person("Someone").cert] }, false]]) {
    const s = await check(sign(program, one, o));
    assert.deepEqual([s.state, s.loose], ["unchanged", loose], what);
  }
});
test("a name that looks blank is no name", async () => {
  const a = await open(exe({ resources: resources({ info: { "040904b0": { ProductName: "\u3164\u2800", FileDescription: "Test" } } }) }));
  assert.equal(a.info.ProductName, "");
});

// ---------- Only the form that real build tools write ----------
const ALL = ["imports", "resources", "version"];
// The place of a section's line in the header: its size in memory, address, size, and place are at +8, +12, +16, and +20.
const line = (b, name) => b.indexOf(name + "\0"), pe = (b) => b.readUInt32LE(60);
const lie = (f, o = {}) => { const b = exe({ resources: resources({ level: ADMIN }), ...o }); f(b, line(b, ".rsrc")); return b; };

test("sections that Windows wouldn't load the way they look", async () => {
  for (const [what, b] of [
    ["more in the file than fits in memory", lie((b, s) => b.writeUInt32LE(16, s + 8))],
    ["two at one address", lie((b, s) => b.writeUInt32LE(b.readUInt32LE(line(b, ".idata") + 12), s + 12))],
    ["not at a whole step", lie((b, s) => b.writeUInt32LE(b.readUInt32LE(s + 12) + 16, s + 12))],
    ["not at a whole block of the file", lie((b, s) => b.writeUInt32LE(b.readUInt32LE(s + 20) + 16, s + 20))],
    ["past the end of the file", lie((b, s) => { b.writeUInt32LE(1 << 24, s + 8); b.writeUInt32LE(1 << 24, s + 16); })],
    ["small steps, and parts that aren't at their own address", lie((b) => { b.writeUInt32LE(16, pe(b) + 24 + 32); b.writeUInt32LE(16, pe(b) + 24 + 36); })],
    ["blocks smaller than Windows allows", lie((b) => b.writeUInt32LE(16, pe(b) + 24 + 36))]]) {
    const a = await open(b);
    assert.deepEqual([a.admin, a.missing, a.imports, a.info], ["unknown", ALL, [], {}], what);
  }
});
test("a program laid out in small steps is read as Windows loads it", async () => {
  const a = await open(exe({ flat: true, resources: resources({ level: ADMIN }), imports: ["ntoskrnl.exe"], late: ["own.dll"] }));
  assert.deepEqual([a.admin, a.missing, a.imports, a.info.ProductName], [ADMIN, [], ["ntoskrnl.exe", "own.dll"], "Test Program"]);
});
test("a header too short for its own list", async () => {
  // Windows takes the list as long as it says, so it reads the resources' place out of the first section's line
  const b = sign(exe({ resources: resources() }), one), at = pe(b) + 24, size = b.readUInt16LE(at - 4), cut = size - 14 * 8;
  b.copyWithin(at + cut, at + size, at + size + 3 * 40); b.writeUInt16LE(cut, at - 4);
  const a = await open(b);
  assert.deepEqual([a.admin, a.missing], ["unknown", ALL]);
  await assert.rejects(EXECORE.signature(a, () => {}), "it can't be called unsigned");
});
test("a section with a size but nothing in the file", async () => {
  const s = await check(sign(exe({ resources: resources(), bss: 1 << 20 }), one));
  assert.equal(s.state, "unchanged");
});
test("resources in an order Windows wouldn't find them in", async () => {
  assert.equal(await admin([2, asks("asInvoker")], [1, asks(ADMIN)]), "unknown", "numbers out of order");
  const see = async (r) => { const a = await open(exe({ resources: r })); return [a.info.ProductName || "", a.missing]; }, other = { "040904b0": { ProductName: "Other" } };
  const ver = (list) => ({ ...resources(), 16: list });
  assert.deepEqual(await see(ver([[2, version(other)]])), ["", ["version"]], "no version block with number 1");
  assert.deepEqual(await see(ver([[1, version({ "040904b0": { ProductName: "Real" } })], [2, version(other)]])), ["Real", []], "number 1 wins");
  assert.deepEqual(await see(ver([[1, Buffer.from("not a version block")]])), ["", ["version"]], "one that can't be read");
});
test("administrator: a level named like something in this page's own code", async () => {
  for (const x of ["constructor", "toString", "__proto__", "valueOf"]) assert.equal(await admin(wrap(level(x))), "unknown", x);
});
test("parts loaded only when needed are listed too", async () => {
  assert.deepEqual((await open(exe({ late: ["own-part.dll", "kernel32.DLL"] }))).imports, ["KERNEL32.dll", "USER32.dll", "own-part.dll"]);
  const old = await open(exe({ late: ["own-part.dll"], row: 0 }));
  assert.deepEqual([old.imports, old.missing], [["KERNEL32.dll", "USER32.dll"], ["late"]], "a kind of row we don't read");
});
test("a lot of data beside the signature is mentioned, wherever it is", async () => {
  const big = Buffer.alloc(3 << 20, 65), time = seq(oid("1.3.6.1.4.1.311.3.3.1"), set(seq(oct(big))));
  const padded = person("Someone", { ids: [big, Buffer.from("x")] });
  for (const [what, o] of [["in a date from a time service", { beside: [time] }], ["in another certificate", { bag: [padded.cert] }]]) {
    const s = await check(sign(program, one, o));
    assert.deepEqual([s.state, s.loose], ["unchanged", true], what);
  }
});
test("the note that nobody in the file vouches for the name", async () => {
  const maker = person("Example CA"), ours = person("Example Maker", { issuer: maker }), see = async (who, bag) => { const s = await check(sign(program, [[who, "sha256"]], { bag })); return [s.state, s.alone]; };
  assert.deepEqual(await see(ours, [maker.cert]), ["unchanged", false]);
  assert.deepEqual(await see(ours), ["unchanged", true]);
  assert.deepEqual(await see(person("Example CA")), ["unchanged", false], "one that vouches for itself");
});
test("a certificate whose own maker says it was changed", async () => {
  const ca = person("Example CA"), id = (x) => Buffer.from(x.padEnd(20, "."));
  const see = async (who, ...bag) => (await check(sign(program, [[who, "sha256"]], { bag }))).state;
  const alter = (who) => { const cert = Buffer.from(who.cert); cert.write("Another Name!", cert.lastIndexOf("Example Maker")); return { ...who, cert }; };
  for (const type of ["rsa", "ec"]) {
    const maker = person("Example CA", { type }), ours = person("Example Maker", { issuer: maker });
    assert.equal(await see(ours, maker.cert), "unchanged", type);
    assert.equal(await see(alter(ours), maker.cert), "changed", "another name typed over it, " + type);
    assert.equal(await see(alter(ours)), "unchanged", "without its maker there is no telling");
  }
  assert.equal(await see(person("Example Maker", { issuer: { ...person("x"), subject: ca.subject } }), ca.cert), "changed", "one that only claims to be from that maker");
  // a maker can have two keys under one name
  const [a, b] = ["one", "two"].map((x) => person("Example CA", { ids: [id(x), id(x)] })), ours = person("Example Maker", { issuer: b, ids: [id("mine"), id("two")] });
  assert.equal(await see(ours, a.cert, b.cert), "unchanged");
  assert.equal(await see(ours, a.cert), "unchanged", "only the other one is there");
  assert.equal(await see(alter(ours), a.cert, b.cert), "changed");
});
