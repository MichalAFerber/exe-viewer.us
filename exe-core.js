/* exe-core: reads a Windows program (.exe or .dll) without running any of it. No DOM, no
   libraries, no network. sign-core.js must load first.

   The file is treated as hostile. It is read in slices, never whole; every size, count, and
   offset it claims is checked or capped; and the work one file can cause is counted, so a
   file built to loop is given up on.

   The rule behind the checks: a file can be built so that Windows and this page read it
   differently, to hide something from the page. So the sections and the resources are read
   only if they have the one form that real build tools write, measured on 178 real programs,
   and anything else is called unchecked or unknown. It is never guessed at, and never shown
   as complete. Before loosening a check, find the real program that needs it.

   EXECORE.open(file)              -> what the program says about itself
   EXECORE.signature(program, tick) -> who signed it, and whether it changed since */
(function (root) {
  "use strict";
  var C = root.SIGNCORE, need = C.need, view = C.view, read = C.read, clean = C.clean, same = C.same;
  var MB = 1 << 20;
  var CAP = { head: 65536, resources: 32 * MB, nodes: 20000, dlls: 2000, picture: 4 * MB, side: 1024, signature: 32 * MB, signatures: 10, manifest: MB, moves: 32 * MB,
    beside: 20480 };   // what sits beside a signature without being covered by it: twice what is usual, and more than any real program has

  // A sentence the visitor can read. Any other error gets a general one from the page.
  function refuse(sentence){ var e = new Error(sentence); e.say = sentence; throw e; }

  var MACHINE = { 0x14c: "32-bit Intel/AMD", 0x8664: "64-bit Intel/AMD", 0xaa64: "64-bit ARM", 0x1c0: "32-bit ARM", 0x1c2: "32-bit ARM", 0x1c4: "32-bit ARM", 0x200: "Itanium" };
  // Resource types, as [one, many].
  var KIND = { 1: ["cursor image", "cursor images"], 2: ["bitmap", "bitmaps"], 3: ["icon image", "icon images"], 4: ["menu", "menus"], 5: ["dialog", "dialogs"],
    6: ["text table", "text tables"], 9: ["shortcut table", "shortcut tables"], 10: ["data block", "data blocks"], 11: ["message table", "message tables"],
    12: ["cursor", "cursors"], 14: ["icon", "icons"], 16: ["version", "versions"], 24: ["manifest", "manifests"] };

  async function open(blob){
    var not = "This isn’t a Windows program, or the file was cut short.";
    if (blob.size < 64) refuse(not);
    if (blob.size >= 4294967296) refuse("This file is over 4 GB, which is more than this page can read.");
    var h = await read(blob, 0, Math.min(blob.size, CAP.head)), d = view(h);
    if (h[0] !== 0x4d || h[1] !== 0x5a) refuse(not);
    var pe = d.getUint32(60, true);
    if (pe + 24 > blob.size) refuse(d.getUint16(24, true) < 0x40 ? "This is a DOS program. This page reads only Windows programs." : not);
    // The header can sit anywhere in the file; read from there if it is past the first slice.
    var base = 0;
    if (pe + 8192 > h.length && h.length < blob.size){ base = pe; h = await read(blob, base, Math.min(blob.size - base, CAP.head)); d = view(h); }
    var at = pe - base, magic = d.getUint16(at, true);
    if (magic === 0x454e || magic === 0x454c || magic === 0x584c) refuse("This is a 16-bit Windows or OS/2 program. This page reads only 32-bit and 64-bit ones.");
    if (d.getUint32(at, true) !== 0x4550) refuse(d.getUint16(24, true) < 0x40 && !base ? "This is a DOS program. This page reads only Windows programs." : not);
    var count = d.getUint16(at + 6, true), optional = at + 24, optSize = d.getUint16(at + 20, true), kind = at + 26 <= h.length ? d.getUint16(optional, true) : 0;
    if (kind !== 0x10b && kind !== 0x20b) refuse(not);
    var dirs = optional + (kind === 0x20b ? 112 : 96), first = optional + optSize;
    if (dirs > h.length || first + count * 40 > h.length || count > 96) refuse("This program’s header is damaged, so this page can’t read it.");
    var n = d.getUint32(dirs - 4, true), sections = [], bodyEnd = d.getUint32(optional + 60, true), i;
    var unit = d.getUint32(optional + 32, true), step = d.getUint32(optional + 36, true), flat = unit < 4096, last = 0;
    var short = n > 16 || dirs + n * 8 > first, odd = short || !unit || !step || (flat ? unit !== step : step < 512);   // short: the header has no room for its own list
    // A 32-bit program can't stay at an address like these. Windows would move it, and change it on the way.
    var home = kind === 0x10b ? d.getUint32(optional + 28, true) : 1;
    if (!home || home > 0x7fffffff) odd = true;
    for (i = 0; i < count; i++){
      // Windows gives a section its size in memory, rounded up, whatever the file holds. With
      // small steps it takes the file as it is, so each part has to be at its own address.
      var s = first + i * 40, x = { at: d.getUint32(s + 12, true), raw: d.getUint32(s + 16, true), from: d.getUint32(s + 20, true) };
      x.size = Math.ceil((d.getUint32(s + 8, true) || x.raw) / unit) * unit;
      if (!x.from) x.raw = 0;                                        // it has a size, and nothing in the file
      if (x.at < last || x.at % unit || x.raw > x.size || x.from + x.raw > blob.size || x.raw && (flat ? x.from !== x.at : x.from & 511)) odd = true;
      last = x.at + x.size;
      if (x.raw) bodyEnd = Math.max(bodyEnd, x.from + x.raw);
      sections.push(x);
    }
    function dir(k){ return k < n && !short ? { at: d.getUint32(dirs + k * 8, true), size: d.getUint32(dirs + k * 8 + 4, true) } : { at: 0, size: 0 }; }
    // An address in the running program -> a place in the file, and how much of the file follows it there.
    function find(address){
      var x = sections.find(function (s){ return address >= s.at && address < s.at + s.raw; });
      return x ? { from: x.from + address - x.at, left: x.raw - (address - x.at) } : null;
    }
    async function load(address, len){
      var f = find(address);
      need(f, "an address points outside the file");
      return read(blob, f.from, Math.min(len, f.left));
    }

    var out = { blob: blob, size: blob.size, machine: MACHINE[d.getUint16(at + 4, true)] || "", kind: "Windows program", icon: "", info: {}, admin: "", imports: [], contains: [], missing: [],
      checksum: base + optional + 64, entry: base + dirs + 32, table: short ? null : dir(4), bodyEnd: bodyEnd };
    var sub = d.getUint16(optional + 68, true), wide = kind === 0x20b;
    if (d.getUint16(at + 22, true) & 0x2000) out.kind = "Windows library";
    else if (sub === 1) out.kind = "Windows driver";
    else if (sub === 2) out.kind = "Windows app";
    else if (sub === 3) out.kind = "Windows command-line app";
    else if (sub >= 10 && sub <= 13) out.kind = "Startup program (UEFI)";

    // `used` is every place in the loaded program that a fact on the page comes from.
    var used = [[0, sections.length ? sections[0].at : 0]], ALL = ["imports", "resources", "version"];
    if (odd){ out.admin = "unknown"; out.missing = ALL; if (dir(14).at) out.dotnet = true; return out; }

    // .NET keeps its own note of which PCs it runs on; the header alone says "32-bit" for most.
    if (dir(14).at){
      out.dotnet = true;
      try {
        var net = view(await load(dir(14).at, 24)), flags = net.getUint32(16, true);
        // 2 alone means "32-bit only"; with 0x20000 it means "any PC, as a 32-bit program"
        if (flags & 1 && !wide && (!(flags & 2) || flags & 0x20000)) out.machine = flags & 2 ? "32-bit, on any" : "any";
      } catch (e){ /* the header's answer stands */ }
    }
    // A program for ARM PCs can say 64-bit Intel/AMD in its header, so that programs for those
    // can use it. What gives it away is an address in its settings.
    if (wide && dir(10).at && d.getUint16(at + 4, true) === 0x8664) try {
      var set = view(await load(dir(10).at, 208));
      if (set.getUint32(0, true) >= 208 && (set.getUint32(200, true) || set.getUint32(204, true))) out.machine = "";
    } catch (e){ /* the header's answer stands */ }
    if (dir(1).at) try { await imports(dir(1).at, 20, 12); } catch (e){ out.missing.push("imports"); }
    // Parts a program loads only when it needs them are listed apart from the rest.
    if (dir(13).at) try { await imports(dir(13).at, 32, 4); } catch (e){ if (out.missing.indexOf("imports") < 0) out.missing.push("late"); }
    if (dir(2).at) try { await resources(dir(2).at, dir(2).size); } catch (e){ out.missing.push("resources"); out.admin = "unknown"; if (!("ProductName" in out.info)) out.missing.push("version"); }
    if (dir(5).at && dir(5).size) try { await still(dir(5)); }
    catch (e){ Object.assign(out, { admin: "unknown", missing: ALL, imports: [], contains: [], info: {}, icon: "" }); }
    return out;

    // Windows may load a program at another address than the one it was built for, and then
    // changes every place on this list. If one of them is part of what this page read, the
    // running program doesn't say what the file says. Real tools never do that.
    async function still(r){
      need(r.size <= CAP.moves, "too many places");
      var u = await load(r.at, r.size), v = view(u), p = 0, own = sections.find(function (s){ return dir(2).at >= s.at && dir(2).at < s.at + s.size; });
      if (own) used.push([own.at, own.at + own.size]);
      need(u.length === r.size, "the list is cut short");
      while (p < u.length){
        need(p + 8 <= u.length, "the list is cut short");
        var page = v.getUint32(p, true), end = p + v.getUint32(p + 4, true);
        need(end >= p + 8 && end <= u.length && page < 0xffffe000, "a bad list");
        var near = used.filter(function (x){ return x[0] < page + 4104 && x[1] > page; });
        if (near.length) for (var q = p + 8; q + 2 <= end; q += 2){
          var e = v.getUint16(q, true), from = page + (e & 4095), to = from + (e >> 12 === 3 ? 4 : 8);
          need(!(e >> 12) || !near.some(function (x){ return from < x[1] && to > x[0]; }), "Windows would change it");
        }
        p = end;
      }
    }

    // A list of rows, each with the address of a file's name at `at`, up to a row without one.
    async function imports(address, row, at){
      var list = await load(address, CAP.dlls * row), v = view(list), names = out.imports;
      for (var p = 0; p + row <= list.length; p += row){
        var a = v.getUint32(p + at, true);
        if (!a){ used.push([address, address + p + row]); return; }
        need(row === 32 || v.getUint32(p + 16, true), "Windows stops at a row like this");
        need(row === 20 || v.getUint32(p, true) === 1, "an old kind of row, with another kind of address");
        var u = await load(a, 256), end = u.indexOf(0), name = clean(new TextDecoder("latin1").decode(u.subarray(0, end)), 100);
        need(end >= 0, "a name that never ends");
        need(!u.subarray(0, end).some(function (b){ return b < 0x21 || b > 0x7e; }), "a name with a sign this page wouldn't show");
        used.push([a, a + end + 1]);
        if (name && !names.some(function (x){ return x.toLowerCase() === name.toLowerCase(); })) names.push(name);
      }
      throw new Error("the list never ended, so this is only part of it");
    }

    // Resources: a tree three levels deep (type, name, language). The depth is fixed here, so
    // a tree that points back at itself ends, and the node count bounds how wide it can get.
    // Windows looks numbers up by halves, so in a row that isn't sorted it can miss one we see.
    async function resources(address, size){
      need(size >= 16, "too small to hold anything");                // Windows may find nothing here, or may not look at the size
      var f = find(address);
      need(f, "an address points outside the file");
      var u = await read(blob, f.from, Math.min(f.left, size, CAP.resources)), v = view(u), byType = new Map(), nodes = 0, odd = false, twins = [], i;
      function walk(p, level, path){
        if (p + 16 > u.length){ odd = true; return; }
        var named = v.getUint16(p + 12, true), total = named + v.getUint16(p + 14, true), before = -1;
        if (p + 16 + total * 8 > u.length){ odd = true; total = u.length - p - 16 >> 3; }
        for (var k = 0; k < total; k++){
          need(++nodes < CAP.nodes, "too many resources");
          var id = v.getUint32(p + 16 + k * 8, true), to = v.getUint32(p + 20 + k * 8, true), here = path.concat(id);
          if (id >>> 31 !== +(k < named) || k >= named && (id < before || id > 65535)) odd = true;
          var twin = k >= named && id === before;                    // fine if both are the same, which is checked below
          if (twin && level < 2) odd = true;
          before = k < named ? -1 : id;
          if (to >>> 31){ if (level < 2) walk(to & 0x7fffffff, level + 1, here); else odd = true; }
          else if (level === 2 && to + 16 <= u.length){
            if (!byType.has(here[0])) byType.set(here[0], []);
            var mine = byType.get(here[0]), item = { id: here[1], lang: id, at: v.getUint32(to, true), size: v.getUint32(to + 4, true) };
            if (twin && mine.length) twins.push([mine[mine.length - 1], item]);
            mine.push(item);
          } else odd = true;
        }
      }
      function data(r, cap){ return r && r.size && r.size <= cap && r.at >= address && r.at + r.size <= address + size ? load(r.at, r.size).then(function (b){ return b.length === r.size ? b : null; }).catch(function (){ return null; }) : null; }
      function group(id){ return byType.get(id) || []; }
      walk(0, 0, []);
      for (i = 0; i < twins.length && !odd; i++){
        var one = i < 20 && await data(twins[i][0], MB), two = one && await data(twins[i][1], MB);
        if (!two || !same(one, two)) odd = true;
      }

      var other = 0;
      byType.forEach(function (list, id){ if (KIND[id]) out.contains.push([list.length, KIND[id][list.length === 1 ? 0 : 1]]); else other += list.length; });
      out.contains.sort(function (a, b){ return b[0] - a[0]; });
      if (other) out.contains.push([other, "other"]);

      // Windows goes by the version block with the number 1, in the language of the PC. This page
      // takes U.S. English, or else the first.
      var blocks = group(16).filter(function (r){ return r.id === 1; }), ver = group(16).length && await data(blocks.find(function (r){ return r.lang === 1033; }) || blocks[0], MB);
      if (ver) try { out.info = version(ver); } catch (e){ ver = null; }
      if (group(16).length && !ver || odd) out.missing.push("version");
      // Windows goes by the manifest with the number 1. If there are several, they must agree.
      var ones = group(24).filter(function (r){ return r.id === 1; }), levels = new Set();
      if (ones.length > 20 || !ones.length && group(24).length && out.kind !== "Windows library") levels.add("unknown");
      for (i = 0; i < ones.length && i < 20; i++){
        var man = await data(ones[i], CAP.manifest);
        try { levels.add(man ? asks(man) : "unknown"); } catch (e){ levels.add("unknown"); }   // not proper XML
      }
      if (levels.size) out.admin = levels.size > 1 ? "unknown" : levels.values().next().value;
      if (odd){ out.admin = "unknown"; out.missing.push("resources"); }
      var set = await data(group(14)[0], 65536), best = null;
      if (!set || set.length < 20) return;
      var g = view(set);
      for (i = 0; i < Math.min(g.getUint16(4, true), 64) && 6 + i * 14 + 14 <= set.length; i++){
        var e = 6 + i * 14, w = set[e] || 256, bits = g.getUint16(e + 6, true);
        if (!best || w > best.w || w === best.w && bits > best.bits) best = { w: w, bits: bits, e: e, id: g.getUint16(e + 12, true) };
      }
      var img = best && await data(group(3).find(function (r){ return r.id === best.id; }), CAP.picture);
      if (!img || img.length < 40) return;
      var pic = C.picture(img), top = view(img);
      if (pic){ if (pic.w <= CAP.side && pic.h <= CAP.side) out.icon = "data:" + pic.type + ";base64," + C.base64(img); return; }
      if (top.getUint32(0, true) !== 40 || top.getUint32(4, true) > CAP.side || top.getUint32(8, true) > 2 * CAP.side) return;
      var ico = new Uint8Array(22 + img.length);                     // a one-picture .ico file around it
      ico.set([0, 0, 1, 0, 1, 0]); ico.set(set.subarray(best.e, best.e + 8), 6);
      view(ico).setUint32(14, img.length, true); view(ico).setUint32(18, 22, true); ico.set(img, 22);
      out.icon = "data:image/x-icon;base64," + C.base64(ico);
    }
  }

  // What a manifest asks for: "requireAdministrator", "highestAvailable", "asInvoker", ""
  // if it doesn't say, or "unknown". This reads XML the strict way and in one pass; anything
  // it isn't sure about throws.
  var LEVEL = new Map([["requireadministrator", "requireAdministrator"], ["highestavailable", "highestAvailable"], ["asinvoker", "asInvoker"]]);
  // Windows looks for the level at one place only, and in Microsoft's own namespaces.
  var PLACE = ["assembly", "trustInfo", "security", "requestedPrivileges", "requestedExecutionLevel"], OURS = /^urn:schemas-microsoft-com:asm\.v[123]$/;
  function asks(u){
    var kind = u[0] === 0xff && u[1] === 0xfe || u[0] === 0x3c && !u[1] ? "utf-16le" : u[0] === 0xfe && u[1] === 0xff || !u[0] && u[1] === 0x3c ? "utf-16be" : "utf-8";
    var s = new TextDecoder(kind, { fatal: true }).decode(u), p = 0, open = [], root = false, found = null, m;
    function take(re){ re.lastIndex = p; var x = re.exec(s); if (x) p = re.lastIndex; return x; }
    function past(end, from){ var i = s.indexOf(end, from); need(i >= 0, "cut short"); p = i + end.length; return s.slice(from, i); }
    function plain(v){
      return v.replace(/&([^;&]{0,12});?/g, function (all, name){
        var n = /^#(?:x([0-9a-f]+)|(\d+))$/i.exec(name), c = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" }[name];
        need(all.slice(-1) === ";" && (c || n), "an unknown sign");
        return c || String.fromCodePoint(n[1] ? parseInt(n[1], 16) : +n[2]);
      });
    }
    var end = s.length;
    while (end && !s.charCodeAt(end - 1)) end--;
    s = s.slice(0, end);
    m = take(/<\?xml\s[^>]*?\?>/y);
    need(m || !/^<\?xml\s/.test(s), "a bad first line");
    var code = m && /\sencoding\s*=\s*["']([^"']*)["']/.exec(m[0]);
    need(!code || (kind === "utf-8" ? /^(utf-?8|us-ascii|ascii)$/i.test(code[1]) || /^(iso-8859-\d+|windows-125\d)$/i.test(code[1]) : /^(utf-16|unicode|ucs-2)/i.test(code[1])), "an unknown alphabet");
    while (p < s.length){
      if (s[p] !== "<"){
        var next = s.indexOf("<", p), between = s.slice(p, next < 0 ? s.length : next);
        need(open.length || !between.trim(), "text outside");
        p += between.length;
      } else if (s.startsWith("<!--", p)) past("-->", p + 4);
      else if (s.startsWith("<![CDATA[", p)){ need(open.length, "text outside"); past("]]>", p + 9); }
      else if (s.startsWith("<?", p)) past("?>", p + 2);
      else if ((m = take(/<\/([^\s<>/="'&!?]+)\s*>/y))) need((open.pop() || {}).tag === m[1], "ends in the wrong place");
      else {
        m = take(/<([^\s<>/="'&!?]+)/y);
        need(m, "not an element");
        var tag = m[1], has = new Map(), a;
        need(open.length || !root, "two roots"); root = true;
        while ((a = take(/\s+([^\s<>/="'&!?]+)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/y))){
          need(!has.has(a[1]), "said twice");
          has.set(a[1], plain(a[2] == null ? a[3] : a[2]));
        }
        m = take(/\s*(\/?)>/y);
        need(m, "not an element");
        need(open.length < 100, "too deep");
        var up = open[open.length - 1], spaces = Object.create(up ? up.spaces : null), parts = tag.split(":"), name = parts.pop();
        has.forEach(function (v, k){ if (k === "xmlns" || k.startsWith("xmlns:")) spaces["@" + k.slice(6)] = v; });
        var place = (!up || up.place) && parts.length < 2 && name === PLACE[open.length] && OURS.test(spaces["@" + (parts[0] || "")] || "");
        if (name.toLowerCase() === "requestedexecutionlevel"){
          var level = place && LEVEL.get((has.get("level") || "").trim().toLowerCase()) || "unknown";
          found = found && found !== level ? "unknown" : level;
        }
        if (!m[1]) open.push({ tag: tag, spaces: spaces, place: place });
      }
    }
    need(root && !open.length, "never ends");
    return found || "";
  }

  // The version block: nested records of [length, value length, type, name, value, records].
  // Text can be there in several languages; U.S. English is used if present, or else the first.
  function version(u){
    var d = view(u), tables = [], count = 0, text = false;
    function str(p, end){ var q = p; while (q + 1 < end && (u[q] || u[q + 1])) q += 2; return [new TextDecoder("utf-16le").decode(u.subarray(p, Math.min(q, p + 8192))), q + 2]; }
    (function record(p, end, depth, into){
      if (p + 8 > end || ++count > 2000) return end;
      var len = d.getUint16(p, true), size = d.getUint16(p + 2, true);
      if (len < 8) return end;
      end = Math.min(end, p + len);
      var key = str(p + 6, end), q = key[1] + 3 & ~3;
      if (depth === 3){ if (size && !(key[0] in into)) into[key[0]] = clean(str(q, end)[0]); return end; }
      if (depth === 0) need(key[0] === "VS_VERSION_INFO", "not a version block");
      if (depth === 0) q = q + size + 3 & ~3;
      if (depth === 1){ if (text || key[0] !== "StringFileInfo") return end; text = true; }
      if (depth === 2) tables.push(into = { "": key[0] });
      while (q < end) q = Math.max(q + 4, record(q, end, depth + 1, into) + 3 & ~3);
      return end;
    })(0, u.length, 0, {});
    var pick = {}, says = tables.find(function (t){ return /^0409/i.test(t[""]); }) || tables[0] || {};
    ["ProductName", "ProductVersion", "FileDescription", "CompanyName", "FileVersion", "LegalCopyright"].forEach(function (k){ pick[k] = says[k] || ""; });
    return pick;
  }

  // ---------- Signature ----------
  // The signature sits in a table at the end. It covers every byte of the file except three
  // places: the checksum, the header entry that says where the table is, and the table. So the
  // table must be the last thing in the file, or part of the program could hide in it.
  var INDIRECT = "1.3.6.1.4.1.311.2.1.4", NESTED = "1.3.6.1.4.1.311.2.4.1";
  // What usually sits beside a signature, unsigned: another signature, and the date from a time service.
  var BESIDE = [NESTED, "1.3.6.1.4.1.311.3.3.1", "1.2.840.113549.1.9.6"];
  async function signature(p, tick){
    var out = { state: "unsigned", signers: [], hashes: [], loose: false, alone: false }, t = p.table, blob = p.blob;
    need(t, "the header has no room for the entry");
    if (!t.at && !t.size) return out;
    need(t.at >= p.entry + 8 && t.size >= 8 && t.size <= CAP.signature && t.at + t.size <= blob.size, "the signature is cut off");
    var raw = await read(blob, t.at, t.size), d = view(raw), q = 0, all = [], checks = [], covered = 0;
    if (t.at < p.bodyEnd || t.at + t.size !== blob.size) checks.push(null);
    while (q + 8 <= raw.length){
      var len = d.getUint32(q, true);
      if (len < 8){ if (loose(raw.subarray(q))) out.loose = true; break; }
      need(q + len <= raw.length, "the signature is cut off");
      if (d.getUint16(q + 4, true) === 0x200 && d.getUint16(q + 6, true) === 2){
        var node = C.tlv(raw, q + 8, q + len);
        if (loose(raw.subarray(node.end, q + len))) out.loose = true;
        gather(C.whole(node), 0);
      } else out.loose = true;
      q += len + 7 & ~7;
    }
    need(all.length, "the signature is of an unknown kind");
    if (raw.length - covered > CAP.beside * all.length) out.loose = true;

    var kinds = Array.from(new Set(all.map(function (s){ return s.hash; }).filter(Boolean)));
    var sums = await C.hashRanges(blob, [[0, p.checksum], [p.checksum + 4, p.entry], [p.entry + 8, t.at], [t.at + t.size, blob.size]], kinds, tick);
    for (var s of all){
      for (var c of s.p7.certs) try { await C.certificate(c); } catch (e){ out.loose = true; }   // something else, kept among the certificates
      var who = await C.signer(s.p7, s.p7.signers[0], s.signed);
      if (!out.signers.some(function (x){ return x.name === who.cert.name && x.issuer === who.cert.issuer; })) out.signers.push({ name: who.cert.name, issuer: who.cert.issuer });
      if (s.hash) out.hashes.push(s.hash);
      if (who.alone) out.alone = true;
      if (who.ok === false || sums[s.hash] && !same(sums[s.hash], s.sum)) checks.push(false);
      else checks.push(who.ok && sums[s.hash] ? true : null);
    }
    out.state = checks.indexOf(false) >= 0 ? "changed" : checks.indexOf(null) >= 0 ? "unchecked" : "unchanged";
    return out;

    // A second signature can sit inside the first one, in a part the first doesn't cover.
    function gather(bytes, depth){
      need(all.length < CAP.signatures, "too many signatures");
      var p7 = C.pkcs7(bytes);
      need(C.oid(p7.content[0]) === INDIRECT && p7.signers.length === 1, "the signature is of an unknown kind");
      var content = C.kids(p7.content[1])[0], digest = C.kids(C.kids(content)[1]);
      covered += C.whole(p7.content[1]).length;
      all.push({ p7: p7, signed: C.body(content), hash: C.HASH[C.oid(C.kids(digest[0])[0])], sum: C.body(digest[1]) });
      var extra = C.kids(p7.signers[0]).find(function (n){ return n.tag === 0xa1; });
      need(!extra || depth < 3, "too many signatures");
      if (extra) C.kids(extra).forEach(function (a){
        var k = C.kids(a);
        if (BESIDE.indexOf(C.oid(k[0])) < 0) out.loose = true;
        if (C.oid(k[0]) === NESTED) C.kids(k[1]).forEach(function (n){ gather(C.whole(n), depth + 1); });
      });
    }
  }
  function loose(u){ return u.some(function (b){ return b !== 0; }); }

  root.EXECORE = { open: open, signature: signature };
})(typeof window !== "undefined" ? window : globalThis);
