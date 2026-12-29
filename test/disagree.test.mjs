// Programs built so that Windows would read them one way and a careless reader another: to look
// unchanged, or to hide that they ask for administrator rights. Each must be called unchecked
// or unknown, or be read the way Windows reads it. Every test here failed on an earlier version.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { oct, oid, person, seq, set } from "./der.mjs";
import { asks, exe, resources, sign } from "./build-exe.mjs";

for (const f of ["sign-core.js", "exe-core.js"]) vm.runInThisContext(fs.readFileSync(new URL("../" + f, import.meta.url), "utf8"), { filename: f });
const { EXECORE } = globalThis;
const open = (b) => EXECORE.open(new Blob([b]));
const check = async (b) => EXECORE.signature(await open(b), () => {});
const who = person("Example Maker", { issuer: "Example CA" }), one = [[who, "sha256"]];
const program = exe({ resources: resources() });
const admin = async (...manifests) => (await open(exe({ resources: resources({ manifests: manifests.map((m, i) => Array.isArray(m) ? m : [i + 1, Buffer.from(m)]) }) }))).admin;
const wrap = (inside) => `<assembly xmlns="urn:schemas-microsoft-com:asm.v1"><trustInfo>${inside}</trustInfo></assembly>`;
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
    ["a prefix", wrap(`<v3:requestedExecutionLevel level = "${ADMIN}" ></v3:requestedExecutionLevel>`)], ["UTF-16", Buffer.from("\ufeff" + real, "utf16le")], ["UTF-16 with no mark", Buffer.from(real, "utf16le")],
    ["UTF-16, the other way around", Buffer.from("\ufeff" + real, "utf16le").swap16()], ["a mark in front", "\ufeff" + real], ["a first line", `<?xml version="1.0" encoding="UTF-8"?>\r\n${real}\0\0`], ["other letters", wrap(level("REQUIREADMINISTRATOR"))]])
    assert.equal(await admin(m), ADMIN, what);
  assert.equal(await admin([2, asks("asInvoker")], [1, asks(ADMIN)]), ADMIN, "Windows uses number 1");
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
  assert.deepEqual([a.missing, a.admin], [["resources"], "unknown"]);
  // the entry that leads to the manifest points past the end
  const b = exe({ resources: resources({ level: ADMIN }) }), tree = b.readUInt32LE(b.indexOf(".rsrc") + 20), manifests = tree + (b.readUInt32LE(tree + 16 + 4 * 8 + 4) & 0xffff);
  b.writeUInt32LE(0x8fffffff, manifests + 20);
  const c = await open(b);
  assert.deepEqual([c.missing, c.admin], [["resources"], "unknown"]);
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
