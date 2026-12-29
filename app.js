(function(){
  "use strict";
  var doc = document, root = doc.documentElement, body = doc.body;
  function id(x){ return doc.getElementById(x); }
  function el(tag, cls, text){ var e = doc.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

  var empty     = id("empty");
  var exampleRow= id("exampleRow");
  var dataView  = id("dataView");
  var fileInput = id("fileInput");
  var overlay   = id("dropOverlay");
  var toastEl   = id("toast");
  var docTitle  = id("docTitle");
  var hoverZone = id("hoverZone");
  var bgPicker  = id("bgPicker");
  var themeColor= id("themeColor");
  var footerEl  = id("footer");
  var topbar    = doc.querySelector(".topbar");
  var brandIcon = id("brandIcon");

  var favLink = doc.querySelector('link[rel="icon"]');
  if (brandIcon && favLink) brandIcon.src = favLink.href;

  var BASE_TITLE = "EXE Viewer";

  var currentName = "", turn = 0;
  var toastTimer = null;

  // Accepted file types (this viewer only).
  var ACCEPT_EXT = { exe:1, dll:1 };

  // ---------- Family router data (§6.10) — shared across the whole family ----------
      /* FV-MAP-START — generated from family-map.json (canonical); deep-equality enforced by the harness */
    var FAMILY = {
      apk:      { domain:"apk-viewer.us"       , label:"APK Viewer"       , kind:"an Android app" },
      audio:    { domain:"audio-viewer.us"     , label:"Audio Viewer"     , kind:"an audio file" },
      cert:     { domain:"cert-viewer.us"      , label:"Cert Viewer"      , kind:"a certificate" },
      data:     { domain:"data-viewer.us"      , label:"Data Viewer"      , kind:"a data file" },
      dmg:      { domain:"dmg-viewer.us"       , label:"DMG Viewer"       , kind:"a Mac disk image" },
      docx:     { domain:"docx-viewer.us"      , label:"DOCX Viewer"      , kind:"a Word document" },
      eml:      { domain:"eml-viewer.us"       , label:"EML Viewer"       , kind:"an email file" },
      epub:     { domain:"epub-viewer.us"      , label:"EPUB Viewer"      , kind:"an e-book" },
      exe:      { domain:"exe-viewer.us"       , label:"EXE Viewer"       , kind:"a Windows program" },
      html:     { domain:"html-viewer.us"      , label:"HTML Viewer"      , kind:"a web or source-code file" },
      image:    { domain:"image-viewer.us"     , label:"Image Viewer"     , kind:"an image" },
      log:      { domain:"log-viewer.us"       , label:"Log Viewer"       , kind:"a log file" },
      markdown: { domain:"markdown-viewer.us"  , label:"Markdown Viewer"  , kind:"a Markdown or text file" },
      pdf:      { domain:"pdf-viewer.us"       , label:"PDF Viewer"       , kind:"a PDF" },
      pptx:     { domain:"pptx-viewer.us"      , label:"PPTX Viewer"      , kind:"a presentation" },
      pub:      { domain:"pub-viewer.us"       , label:"PUB Viewer"       , kind:"a Publisher file" },
      sheets:   { domain:"sheets-viewer.us"    , label:"Sheets Viewer"    , kind:"a spreadsheet" },
      video:    { domain:"video-viewer.us"     , label:"Video Viewer"     , kind:"a video" }
    };
    var FAMILY_HUB = "file-viewer.us";
    var FAMILY_NAMES = {"robots.txt":"html"};
    var FAMILY_MAP = {
      // apk
      apk:"apk",
      // dmg
      dmg:"dmg",
      // exe
      exe:"exe", dll:"exe",
      // sheets
      "123":"sheets", xlsx:"sheets", xlsm:"sheets", xlsb:"sheets", xls:"sheets", xlt:"sheets", xltx:"sheets", xltm:"sheets",
      xlam:"sheets", ods:"sheets", fods:"sheets", dif:"sheets", prn:"sheets", dbf:"sheets", numbers:"sheets", xlml:"sheets",
      wk1:"sheets", wk3:"sheets", wks:"sheets", et:"sheets", uos:"sheets",
      // cert
      pem:"cert", crt:"cert", cer:"cert", der:"cert", csr:"cert", cert:"cert", p7b:"cert", p12:"cert",
      pfx:"cert",
      // data
      json:"data", jsonc:"data", json5:"data", jsonld:"data", ndjson:"data", yaml:"data", yml:"data", toml:"data",
      csv:"data", tsv:"data", xml:"data", rss:"data", atom:"data", graphql:"data", gql:"data",
      // docx
      docx:"docx", docm:"docx", dotx:"docx", dotm:"docx", doc:"docx", dot:"docx", rtf:"docx", odt:"docx",
      // eml
      eml:"eml", mbox:"eml", emlx:"eml", msg:"eml",
      // epub
      epub:"epub",
      // html
      html:"html", htm:"html", xhtml:"html", xht:"html", shtml:"html", shtm:"html", stm:"html", hta:"html",
      mhtml:"html", mht:"html", css:"html", scss:"html", sass:"html", less:"html", styl:"html", pcss:"html",
      postcss:"html", js:"html", mjs:"html", cjs:"html", jsx:"html", ts:"html", mts:"html", cts:"html",
      tsx:"html", coffee:"html", htaccess:"html", htpasswd:"html", env:"html", ini:"html", conf:"html", webmanifest:"html",
      map:"html", php:"html", phtml:"html", asp:"html", aspx:"html", ascx:"html", cshtml:"html", vbhtml:"html",
      jsp:"html", jspx:"html", cfm:"html", erb:"html", rhtml:"html", ejs:"html", hbs:"html", handlebars:"html",
      mustache:"html", njk:"html", liquid:"html", jinja:"html", j2:"html", twig:"html", pug:"html", jade:"html",
      haml:"html", slim:"html", vue:"html", svelte:"html", astro:"html",
      // image
      png:"image", jpg:"image", jpeg:"image", jpe:"image", jfif:"image", gif:"image", webp:"image", avif:"image",
      svg:"image", svgz:"image", bmp:"image", dib:"image", ico:"image", cur:"image", tif:"image", tiff:"image",
      tga:"image", targa:"image", icb:"image", vda:"image", vst:"image", qoi:"image", pcx:"image", ppm:"image",
      pgm:"image", pbm:"image", pnm:"image", pam:"image", ff:"image", dds:"image", heic:"image", heif:"image",
      jxl:"image", psd:"image",
      // log
      log:"log", out:"log", err:"log", trace:"log", syslog:"log",
      // markdown
      md:"markdown", markdown:"markdown", mdx:"markdown", txt:"markdown", rst:"markdown", adoc:"markdown",
      // pdf
      pdf:"pdf",
      // pptx
      pptx:"pptx", pptm:"pptx", ppsx:"pptx", ppsm:"pptx", potx:"pptx", potm:"pptx", ppt:"pptx",
      // pub
      pub:"pub",
      // audio
      mp3:"audio", wav:"audio", flac:"audio", m4a:"audio", aac:"audio", ogg:"audio", oga:"audio", opus:"audio",
      weba:"audio", mka:"audio", aif:"audio", aiff:"audio", wma:"audio", mid:"audio", midi:"audio",
      // video
      webm:"video", mp4:"video", m4v:"video", ogv:"video", mov:"video", mkv:"video", avi:"video", wmv:"video"
    };
    /* FV-MAP-END */
  var FAMILY_ORIGINS = Object.keys(FAMILY).map(function (k) { return "https://" + FAMILY[k].domain; })
    .concat("https://" + FAMILY_HUB);
  var DOMAIN = "exe-viewer.us";
  var clean = SIGNCORE.clean;
  // The name of a file or in a link. A stranger can choose it, so it is cleaned and kept short.
  function short(name){ return clean(name, 100); }

  function extOf(name){ var m = /\.([a-z0-9_]+)$/i.exec(name || ""); return m ? m[1].toLowerCase() : ""; }
  function isAccepted(name){
    if (!name) return true;
    var base = String(name).toLowerCase().split("/").pop().split("\\").pop();
    return ACCEPT_EXT[extOf(base)] === 1;
  }
  function toast(msg){
    toastEl.textContent = msg; toastEl.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function(){ toastEl.classList.remove("show"); }, 2200);
  }

  // ---------- Building blocks. File text goes in by textContent only, never as HTML ----------
  function kv(label, value, mono){
    if (value == null || value === "") return null;
    var row = el("div", "cv-row");
    var cell = el("span", "cv-v" + (mono ? " mono" : ""));
    String(value).split(/(?<=[a-z][./])/i).forEach(function(part, i){ if (i) cell.appendChild(el("wbr")); cell.append(part); });   // break a long name after a dot first
    row.append(el("span", "cv-k", label), cell);
    return row;
  }
  function section(title){
    var s = el("section", "cert-sec");
    s.appendChild(el("h2", "cert-sec-h", title));
    for (var i = 1; i < arguments.length; i++) if (arguments[i]) s.appendChild(arguments[i]);
    return s;
  }
  function note(text){ return text ? el("p", "fx-note", text) : null; }
  function chips(items){
    var box = el("div", "cert-chips");
    items.forEach(function(t){ box.appendChild(el("span", "cert-chip", t)); });
    return items.length ? box : null;
  }
  function size(n){
    return n < 1000 ? n + " bytes" : n < 1e6 ? Math.round(n / 1000) + " KB" : n < 1e9 ? (n / 1e6).toFixed(1) + " MB" : (n / 1e9).toFixed(1) + " GB";
  }

  // The part of a version that looks like one: "1.4.2" from "Release 1.4.2 (beta)". The rest is
  // whatever the maker typed, and next to the badge it could pass for this page's own words.
  function version(text){
    var m = /^(?:(?:release|version|ver\.?|v\.?)\s*)?(\d{1,10}(?:\.\d{1,10}){0,5}(?:[-.]?(?:alpha|beta|rc|dev|pre|[a-z])\.?\d{0,4})?)(?!\.?\w)/i.exec((text || "").replace(/\s*,\s*/g, "."));
    return m ? "Version " + m[1] + " · " : "";
  }

  // ---------- The badge ----------
  // Gray, never green: a match proves the file is unchanged, and says nothing about whether
  // it is safe or who really made it. Red only for a file that was changed after signing.
  var BADGE = {
    checking: "Checking the signature…", unchanged: "Unchanged since signed", changed: "Changed after signing",
    unsigned: "Not signed", unchecked: "Signature not checked"
  };
  function setBadge(state, part){
    var b = id("badge");
    b.className = "cert-badge " + (state === "changed" ? "bad" : "na");
    b.textContent = BADGE[state] + (part ? " " + part : "");
  }

  // ---------- The page for one file ----------
  function summary(facts, line){
    var box = el("div", "cert-summary"), head = el("div", "fx-top"), words = el("div", "fx-words");
    if (facts.icon){ var img = el("img"); img.alt = ""; img.src = facts.icon; img.addEventListener("error", function(){ img.remove(); }); head.appendChild(img); }
    words.append(el("h1", "cert-cn", facts.title), el("div", "cert-subline", line));
    head.appendChild(words);
    var badge = el("span", "cert-badge na"); badge.id = "badge"; badge.setAttribute("role", "status");
    box.append(head, badge);
    return box;
  }

  // Files that come with Windows. A program can also use files of its own or of its maker's,
  // and those must not be called parts of Windows.
  var WINDOWS = new Set(("aclui activeds advapi32 advpack authz avicap32 avifil32 avrt bcrypt bcryptprimitives bluetoothapis bthprops.cpl cabinet cfgmgr32 cldapi clusapi combase comctl32 comdlg32 "
    + "coremessaging credui crypt32 cryptbase cryptnet cryptui cryptxml d2d1 d3d10 d3d10_1 d3d11 d3d12 d3d8 d3d9 d3dcompiler_47 davclnt dbgeng dbghelp dciman32 dcomp ddraw dhcpcsvc dhcpcsvc6 dinput "
    + "dinput8 dnsapi dsound dsrole dssec dsuiext dwmapi dwrite dxgi dxva2 elscore esent evr fltlib fltmgr.sys fontsub fwpuclnt gdi32 gdi32full gdiplus glu32 gpedit hal hid hlink httpapi icmp ieframe imagehlp imgutil "
    + "imm32 inetcomm iphlpapi iprop kernel32 kernelbase ksuser ktmw32 loadperf lz32 magnification mapi32 mf mfcore mfplat mfreadwrite mlang mmdevapi mpr mprapi msacm32 mscms mscoree msctf msdelta msdmo msdrm mshtml msi "
    + "msimg32 msls31 msports msrating mstask msvcp60 msvcrt msvfw32 mswsock mtxdm mtxex ncrypt ndfapi ndis.sys netapi32 netio.sys newdev ninput normaliz ntdll ntdllp ntdsapi ntlanman ntoskrnl.exe ntshrui odbc32 odbccp32 "
    + "ole32 oleacc oleaut32 olecli32 oledlg olepro32 olesvr32 opengl32 p2p pathcch pdh powrprof propsys prntvpt profapi psapi quartz query rasapi32 rasdlg resutils rpcns4 rpcrt4 rstrtmgr rtm rtutils samcli "
    + "samlib scarddlg schannel secur32 security sensapi setupapi sfc sfc_os shcore shdocvw shell32 shfolder shlwapi slc snmpapi sspicli sti sxs t2embed tapi32 tbs tdh traffic txfw32 ualapi ucrtbase uiautomationcore "
    + "unicows url urlmon user32 userenv usp10 uxtheme vdmdbg version virtdisk vssapi wcmapi wdsclientapi webservices wer wevtapi wimgapi win32k.sys win32u windowscodecs winbio wincorlib windows.storage winhttp wininet winmm "
    + "winscard winspool.drv winsqlite3 winsta wintrust winusb wkscli wlanapi wldap32 wmi wmiutils wmvcore wofutil wow32 ws2_32 wscapi wsdapi wsnmp32 wsock32 wtsapi32 x3daudio1_7 xinput1_3 xinput1_4 xinput9_1_0 xmllite xolehlp xpsprint").split(" "));
  function inWindows(name){
    name = name.toLowerCase();
    return WINDOWS.has(name.replace(/\.dll$/, "")) || /^(api|ext)-ms-[a-z0-9-]+(\.dll)?$/.test(name);
  }
  function machine(f){
    if (/UEFI/.test(f.kind)) return f.machine ? f.machine + " PCs" : "";
    var on = f.machine === "any" ? "Any Windows PC" : f.machine === "32-bit, on any" ? "Any Windows PC, as a 32-bit program" : f.machine ? f.machine + " Windows" : "A kind of PC this page doesn’t know";
    return on + (f.dotnet ? " (.NET)" : "");
  }
  function render(f){
    var info = f.info, grid = el("div", "cert-grid"), signed = section("Signed by"), damaged = "Part of this is damaged or built in an unusual way, so this page can’t read it.";
    function lost(part){ return f.missing.indexOf(part) >= 0; }
    f.title = info.ProductName || info.FileDescription || short(currentName) || "Windows program";
    signed.id = "signedBy"; signed.appendChild(note("Checking…"));
    dataView.textContent = "";
    dataView.append(summary(f, version(info.ProductVersion || info.FileVersion) + f.kind), grid);
    grid.appendChild(signed);
    var says = [kv("Description", info.FileDescription), kv("Company", info.CompanyName), kv("File version", info.FileVersion), kv("Copyright", info.LegalCopyright)].filter(Boolean);
    grid.append(
      section.apply(null, ["What the file says about itself"].concat(says, note(lost("version") ? damaged : says.length ? "Whoever built the file typed this. Nobody checks it." : "Nothing. Whoever built the file left this blank."))),
      section("How it runs",
        kv("Made for", machine(f)),
        kv("Administrator", f.admin === "requireAdministrator" ? "Asks for it" : f.admin === "highestAvailable" ? "Asks for it if your account has it" : f.admin === "unknown" ? "Couldn’t tell" : f.admin === "asInvoker" ? "Doesn’t ask for it"
          : "The file doesn’t say" + (/^32-bit/.test(f.machine) && /app$/.test(f.kind) ? ". Windows may still ask if it looks like an installer." : "")),
        kv("File size", size(f.size))));
    var own = f.imports.filter(function(n){ return !inWindows(n); }), more = lost("imports") ? damaged : lost("late") ? "This program can load more parts later. This page can’t read that list." : "";
    if (f.imports.length > own.length || more) grid.appendChild(section("Windows parts it uses", chips(f.imports.filter(inWindows)), note(more)));
    if (own.length) grid.appendChild(section("Other parts it uses", chips(own)));
    if (f.contains.length || lost("resources")) grid.appendChild(section("Contains", chips(f.contains.map(function(c){ return c[0].toLocaleString("en-US") + " " + c[1]; })), note(lost("resources") ? damaged : "")));
  }
  var NOTE = {
    unchanged: "Anyone can make a certificate with any name. This page can’t tell whether the publisher is who it says it is, whether Windows trusts this certificate, or whether it was canceled. To check on a PC: right-click the file, then Properties, then Digital Signatures. A signature says who signed a file, not what it does.",
    changed: "This file was changed after it was signed. Don’t run it. Get a new copy from its maker.",
    unsigned: "Nobody signed this file, so it doesn’t show who made it. Many good programs aren’t signed.",
    unchecked: "This page couldn’t check the signature. It may be cut off, damaged, in the wrong place, or of a kind this page doesn’t know."
  };
  function renderSignature(sig){
    var box = section("Signed by");
    box.id = "signedBy";
    sig.signers.forEach(function(s){ box.append(kv("Publisher", s.name || "No name given"), kv("Certificate from", s.issuer || "No name given")); });
    if (sig.hashes && sig.hashes.length > 1) box.appendChild(kv("Signatures", sig.hashes.length + " (" + sig.hashes.join(", ") + ")"));
    box.appendChild(note(NOTE[sig.state]));
    if (sig.alone && sig.state === "unchanged") box.appendChild(note("The file doesn’t include the certificate that vouches for this name, so this page couldn’t check the name."));
    if (sig.loose && sig.state === "unchanged") box.appendChild(note("The signature doesn’t cover all of this file. Some makers use the rest to count downloads."));
    id("signedBy").replaceWith(box);
  }

  // The example. We made it up: there is no such program, maker, or file, and nothing to download.
  var EXAMPLE = {
    facts: {
      icon: "data:image/svg+xml," + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><path d="M14 24h36l-4 32H18z" fill="#94a3b8"/><ellipse cx="32" cy="24" rx="18" ry="7" fill="#e2e8f0"/><ellipse cx="32" cy="24" rx="14" ry="5" fill="#db2777"/><path d="M40 24c0 9 6 6 6 14a4 4 0 0 1-8 0c0-5 2-7 2-14z" fill="#db2777"/><path d="M16 24C16 2 48 2 48 24" fill="none" stroke="#64748b" stroke-width="3"/></svg>'),
      size: 2412544, machine: "64-bit Intel/AMD", kind: "Windows app", admin: "asInvoker",
      info: { ProductName: "Paint Mixer", ProductVersion: "2.1", FileDescription: "Mix and match paint colors", CompanyName: "Example Paint Company", FileVersion: "2.1.0.0", LegalCopyright: "Copyright © 2026 Example Paint Company" },
      imports: ["KERNEL32.dll", "USER32.dll", "GDI32.dll", "COMCTL32.dll"], contains: [[6, "icon images"], [3, "dialogs"], [1, "icon"], [1, "version"], [1, "manifest"]], missing: []
    },
    signature: { state: "unchanged", hashes: ["SHA-256"], loose: false, signers: [{ name: "Example Paint Company", issuer: "Example Certificate Company" }] }
  };

  // Shows a page as text, one fact to a line, for the Copy button.
  function asText(){
    var out = [];
    dataView.querySelectorAll(".cert-cn, .cert-subline, .cert-badge, .fx-example, .cert-sec-h, .cv-row, .fx-ask, .cert-chips, .fx-list li, .fx-note").forEach(function(n){
      if (n.matches(".cert-sec-h")) out.push("");
      out.push(n.matches(".cv-row, .fx-ask") ? n.firstChild.textContent + ": " + n.lastChild.textContent
        : n.matches(".cert-chips") ? Array.from(n.children, function(c){ return c.textContent; }).join(", ") : n.textContent);
    });
    return out.join("\n");
  }

  // Put the loaded file's name in the address (#name=), so a bookmarked or shared link says
  // what was being viewed. It goes after the "#" because a browser never sends that part to
  // the server. The name becomes a stranger's words again the moment it is read back (see the
  // on-load block near the bottom of this script), and that path must stay textContent-only.
  function syncLinkName(name){
    history.replaceState(null, "", location.pathname + location.search + (name ? "#name=" + encodeURIComponent(short(name)) : ""));
  }

  function startView(name){
    currentName = name;
    empty.hidden = true; exampleRow.hidden = true;
    docTitle.textContent = short(name) || BASE_TITLE;
    doc.title = short(name) ? short(name) + " — " + BASE_TITLE : BASE_TITLE;
    body.classList.add("viewing");
    dataView.hidden = false; dataView.textContent = ""; dataView.scrollTop = 0;
    dataView.focus({ preventScroll: true });
    revealHeader();
  }
  function notice(title, message){
    var box = el("div", "cert-notice");
    box.append(el("h1", "cert-notice-title", title), el("p", "", message));
    dataView.textContent = ""; dataView.appendChild(box);
  }
  // This page unpacks and checks files with parts of the browser that arrived in 2023.
  function canRead(){
    try { new DecompressionStream("deflate-raw"); return !!window.crypto.subtle; } catch (e){ return false; }
  }
  async function show(file){
    var mine = ++turn, facts, sig, last = 0;                          // a newer file, or Clear, makes this one stale
    syncLinkName(file.name);
    startView(file.name || "");
    if (!canRead()){ notice("This browser is too old", "It can’t unpack this kind of file. Update it, or try another browser."); return; }
    try { facts = await EXECORE.open(file); }
    catch (e){
      if (mine === turn) notice("Can’t show this file", e.say || (e.name === "NotReadableError" ? "The file was moved or changed. Choose it again." : "Part of this file is damaged, so this page can’t read it."));
      return;
    }
    if (mine !== turn) return;
    render(facts); setBadge("checking");
    try {
      sig = await EXECORE.signature(facts, function(part){
        if (mine !== turn) throw new Error("stale");
        var now = Math.floor(part * 10) * 10;
        if (facts.size > 5e7 && now > last && now < 100){ last = now; setBadge("checking", now + "%"); }
      });
    } catch (e){ sig = { state: "unchecked", signers: [] }; }
    if (mine !== turn) return;
    setBadge(sig.state); renderSignature(sig);
  }
  function showExample(){
    turn++;
    syncLinkName("");
    startView("Example");
    render(EXAMPLE.facts); setBadge(EXAMPLE.signature.state); renderSignature(EXAMPLE.signature);
    dataView.prepend(el("p", "fx-example", "This is a made-up example. There is no such program."));
  }
  function readFile(file){
    if (!file) return;
    if (!isAccepted(file.name)){ if (!familyRoute(file)) toast("“" + short(file.name) + "” isn’t an EXE or DLL file"); return; }
    show(file);
  }
  function clearAll(){
    var viewing = body.classList.contains("viewing");
    turn++; currentName = "";
    syncLinkName("");
    dataView.hidden = true; dataView.textContent = "";
    empty.hidden = false; exampleRow.hidden = false;
    docTitle.textContent = BASE_TITLE; doc.title = BASE_TITLE;
    body.classList.remove("viewing", "hdr-hidden");
    clearTimeout(hdrIdleTimer);
    if (viewing) empty.focus({ preventScroll: true });
  }

  function openDialog(){ fileInput.click(); }

  fileInput.addEventListener("change", function(e){ var f = e.target.files && e.target.files[0]; if (f) readFile(f); fileInput.value = ""; });
  id("btnCopy").addEventListener("click", function(){
    if (dataView.hidden){ toast("Nothing to copy yet"); return; }
    var t = asText();
    if (navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(t).then(function(){ toast("Details copied"); }, function(){ fallbackCopy(t); }); }
    else fallbackCopy(t);
  });
  function fallbackCopy(text){
    var ta = doc.createElement("textarea"); ta.value = text; ta.setAttribute("readonly","");
    ta.style.position = "fixed"; ta.style.opacity = "0"; doc.body.appendChild(ta); ta.select();
    try { doc.execCommand("copy"); toast("Details copied"); } catch (err){ toast("Copy not supported"); }
    doc.body.removeChild(ta);
  }
  id("btnClear").addEventListener("click", clearAll);
  id("btnExample").addEventListener("click", showExample);
  empty.addEventListener("click", openDialog);
  empty.addEventListener("keydown", function(e){ if (e.key === "Enter" || e.key === " "){ e.preventDefault(); openDialog(); } });

  // ---------- Header: auto-hides after 3s (collapses to a handle) while a file is open; ----------
  // ---------- hover, touch, scroll-up, or the Tab key brings it back. ------------
  var HDR_IDLE_MS = 3000, HDR_THRESH = 6, hdrIdleTimer = null;
  var lastPos = { win:0, data:0 };
  function showHeader(){ body.classList.remove("hdr-hidden"); }
  function hideHeader(){ if (body.classList.contains("viewing")) body.classList.add("hdr-hidden"); }
  function armIdleHide(){ clearTimeout(hdrIdleTimer); hdrIdleTimer = setTimeout(function(){ if (!topbar.contains(doc.activeElement) || !doc.activeElement.matches(":focus-visible")) hideHeader(); }, HDR_IDLE_MS); }
  function revealHeader(){ showHeader(); armIdleHide(); }
  function onScroll(k, pos){
    if (!body.classList.contains("viewing")) return;
    var d = pos - lastPos[k]; lastPos[k] = pos;
    if (d > HDR_THRESH){ hideHeader(); }
    else if (d < -HDR_THRESH){ revealHeader(); }
  }
  window.addEventListener("scroll", function(){ onScroll("win", window.pageYOffset || root.scrollTop || 0); }, { passive:true });
  dataView.addEventListener("scroll", function(){ onScroll("data", dataView.scrollTop); }, { passive:true });
  hoverZone.addEventListener("mouseenter", revealHeader);
  hoverZone.addEventListener("click", revealHeader);
  hoverZone.addEventListener("touchstart", function(){ revealHeader(); }, { passive:true });
  topbar.addEventListener("mouseenter", function(){ showHeader(); clearTimeout(hdrIdleTimer); });
  topbar.addEventListener("mouseleave", function(){ armIdleHide(); });
  // Keyboard: a focused button must not sit in a hidden header.
  topbar.addEventListener("focusin", function(){ showHeader(); clearTimeout(hdrIdleTimer); });
  topbar.addEventListener("focusout", function(){ if (body.classList.contains("viewing")) armIdleHide(); });
  function measureHeader(){ root.style.setProperty("--hdr-h", (topbar ? topbar.offsetHeight : 56) + "px"); }
  measureHeader(); window.addEventListener("resize", measureHeader);
  id("btnHideFooter").addEventListener("click", function(){ if (footerEl) footerEl.hidden = true; });

  // ---------- Hamburger flyout nav ----------
  var btnMenu = id("btnMenu"), navBackdrop = id("navBackdrop");
  function setNav(open){
    var was = body.classList.contains("nav-open");
    body.classList.toggle("nav-open", open); btnMenu.setAttribute("aria-expanded", open ? "true" : "false");
    id("main").inert = open; topbar.inert = open; footerEl.inert = open; doc.querySelector(".skip").inert = open; id("navPanel").inert = !open;       // Tab stays in the open menu, and out of a closed one
    if (open) id("navPanel").querySelector("a").focus(); else if (was) btnMenu.focus();
  }
  btnMenu.addEventListener("click", function(){ setNav(!body.classList.contains("nav-open")); });
  navBackdrop.addEventListener("click", function(){ setNav(false); });
  doc.addEventListener("keydown", function(e){
    if (!id("routeCard").hidden){                    // family-router card is modal (§6.10)
      if (e.key === "Escape"){ hideRouteCard(); return; }
      if (e.key === "Tab"){                          // Tab/Shift+Tab cycle the two buttons
        e.preventDefault();
        var go = id("routeGo"), no = id("routeDismiss");
        (doc.activeElement === go || go.disabled ? no : go).focus();
      }
      return;
    }
    if (e.key === "Escape") setNav(false);
  });

  // ---------- Background color (remembered) ----------
  function setCookie(name, val){ doc.cookie = name + "=" + encodeURIComponent(val) + "; max-age=31536000; path=/; SameSite=Lax"; }
  function getCookie(name){ var m = doc.cookie.match("(?:^|; )" + name.replace(/([.*+?^${}()|[\]\\])/g, "\\$1") + "=([^;]*)"); return m ? decodeURIComponent(m[1]) : null; }
  function hexToRgb(h){ h = h.replace("#",""); if (h.length===3) h = h.charAt(0)+h.charAt(0)+h.charAt(1)+h.charAt(1)+h.charAt(2)+h.charAt(2); var n = parseInt(h,16); return { r:(n>>16)&255, g:(n>>8)&255, b:n&255 }; }
  function srgb(c){ c/=255; return c<=0.03928 ? c/12.92 : Math.pow((c+0.055)/1.055, 2.4); }
  function luminance(rgb){ return 0.2126*srgb(rgb.r) + 0.7152*srgb(rgb.g) + 0.0722*srgb(rgb.b); }
  function mix(a, b, t){ return "rgb(" + Math.round(a.r+(b.r-a.r)*t) + "," + Math.round(a.g+(b.g-a.g)*t) + "," + Math.round(a.b+(b.b-a.b)*t) + ")"; }
  function rgbStr(c){ return "rgb(" + c.r + "," + c.g + "," + c.b + ")"; }
  function applyColor(hex){
    if (!/^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(hex)) hex = "#ffffff";
    var bg = hexToRgb(hex);
    var lightText = luminance(bg) <= 0.179;
    var text = lightText ? { r:240, g:243, b:246 } : { r:31, g:35, b:40 };
    var accentHex = lightText ? "#8b93ff" : "#4f46e5";
    var ac = hexToRgb(accentHex), s = root.style;
    s.setProperty("--bg", hex); s.setProperty("--surface", hex);
    s.setProperty("--text", rgbStr(text));
    s.setProperty("--muted", mix(bg, text, 0.62)); s.setProperty("--border", mix(bg, text, 0.24));
    s.setProperty("--border-soft", mix(bg, text, 0.13));
    s.setProperty("--hover", mix(bg, text, 0.10)); s.setProperty("--accent", accentHex);
    s.setProperty("--accent-contrast", lightText ? "#0d1117" : "#ffffff");
    s.setProperty("--overlay", "rgba(" + ac.r + "," + ac.g + "," + ac.b + ",0.12)");
    s.setProperty("--shadow", lightText ? "rgba(0,0,0,0.6)" : "rgba(0,0,0,0.12)");
    s.setProperty("--header-bg", "rgba(" + bg.r + "," + bg.g + "," + bg.b + ",0.9)");
    s.colorScheme = lightText ? "dark" : "light";
    themeColor.setAttribute("content", hex);
  }
  function isHex6(v){ return /^#([0-9a-f]{6})$/i.test(v || ""); }
  function saveColor(val){ setCookie("mykk-bg", val); try { localStorage.setItem("mykk-bg", val); } catch (e) { /* private mode; the cookie above is the fallback */ } }
  function loadColor(){ var v = getCookie("mykk-bg"); if (!isHex6(v)) { try { v = localStorage.getItem("mykk-bg"); } catch (e) { v = null; } } return isHex6(v) ? v : ((window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches) ? "#0d1117" : "#ffffff"); }
  var saved = loadColor(); bgPicker.value = saved; applyColor(saved);
  bgPicker.addEventListener("input", function(){ applyColor(bgPicker.value); saveColor(bgPicker.value); syncThemeToggle(); });
  var themeToggle=document.getElementById("themeToggle"),themeIconSun=document.getElementById("themeIconSun"),themeIconMoon=document.getElementById("themeIconMoon");
  function isDarkBg(){ try { return luminance(hexToRgb(bgPicker.value)) <= 0.179; } catch(e){ return false; } }
  function syncThemeToggle(){ if(!themeToggle) return; var dark=isDarkBg(); themeToggle.setAttribute("aria-pressed", dark?"true":"false"); themeToggle.setAttribute("aria-label", dark?"Switch to light theme":"Switch to dark theme"); if(themeIconSun){ if(dark) themeIconSun.setAttribute("hidden",""); else themeIconSun.removeAttribute("hidden"); } if(themeIconMoon){ if(dark) themeIconMoon.removeAttribute("hidden"); else themeIconMoon.setAttribute("hidden",""); } }
  if(themeToggle){ themeToggle.addEventListener("click", function(){ var next=isDarkBg()?"#ffffff":"#0d1117"; bgPicker.value=next; applyColor(next); saveColor(next); syncThemeToggle(); }); }
  syncThemeToggle();

  // ---------- Family router (§6.10): offer card, sender, and hand-off receiver ----------
  var routeFile = null, routeKey = "", routePrevFocus = null, handoff = null;
  function cancelHandoff(){                    // tear down a pending hand-off (sender below)
    if (!handoff) return;
    window.removeEventListener("message", handoff.onMsg);
    clearTimeout(handoff.timer);
    handoff = null;
  }
  function showRouteCard(file, key){
    cancelHandoff();                           // a new offer aborts any pending hand-off
    if (id("routeCard").hidden) routePrevFocus = doc.activeElement;  // don't capture our own button
    routeFile = file; routeKey = key;
    var t = FAMILY[key];
    // FSI…PDI bidi-isolate the untrusted name so U+202E-style overrides
    // can't visually reorder the sentence.
    id("routeMsg").textContent = "“\u2068" + short(file.name) + "\u2069” looks like " + t.kind + " — it belongs to " + t.label + ".";
    id("routeGo").textContent = "Open " + t.domain + " ↗";
    id("routeSub").textContent = "Your file stays on this device — nothing is uploaded.";
    id("routeGo").disabled = false;
    id("routeBackdrop").hidden = false; id("routeCard").hidden = false;
    id("routeGo").focus();
  }
  function hideRouteCard(){
    cancelHandoff();                           // dismissal aborts a pending hand-off
    id("routeBackdrop").hidden = true; id("routeCard").hidden = true;
    routeFile = null; routeKey = "";
    if (routePrevFocus && routePrevFocus.focus) routePrevFocus.focus();
  }
  function familyRoute(file){
    var n = String(file && file.name || "").toLowerCase();
    var key = FAMILY_NAMES[n];
    if (!key){
      var i = n.lastIndexOf(".");
      var ext = i >= 0 ? n.slice(i + 1) : "";
      key = FAMILY_MAP[ext];
    }
    if (!key || FAMILY[key].domain === DOMAIN) return false;  // unknown type, or our own → caller keeps its toast
    showRouteCard(file, key);
    return true;
  }
  id("routeGo").addEventListener("click", function(){
    if (!routeFile || id("routeGo").disabled) return;               // no double-fire
    cancelHandoff();
    var t = FAMILY[routeKey], origin = "https://" + t.domain, file = routeFile;
    var w = window.open(origin + "/#fvh=" + encodeURIComponent(short(file.name)));
    if (!w){ id("routeSub").textContent = "Couldn’t open the tab — allow pop-ups for this site and try again."; return; }
    id("routeGo").disabled = true;
    var h = {};
    h.onMsg = function(e){
      if (e.source !== w || e.origin !== origin || !e.data) return;
      if (e.data.type === "fv-ready") w.postMessage({ type:"fv-file", file:file }, origin);
      else if (e.data.type === "fv-ack"){ hideRouteCard(); toast("Sent to " + t.label); }  // hideRouteCard tears the handshake down
    };
    h.timer = setTimeout(function(){
      if (handoff !== h) return;
      cancelHandoff();
      id("routeSub").textContent = "Tab opened — drop the file there.";   // Level-1 fallback
    }, 10000);
    handoff = h;
    window.addEventListener("message", h.onMsg);
  });
  id("routeDismiss").addEventListener("click", hideRouteCard);
  id("routeBackdrop").addEventListener("click", hideRouteCard);

  // Receiver — a sibling family tab hands a File across via postMessage (§6.10).
  window.addEventListener("message", function(e){
    if (FAMILY_ORIGINS.indexOf(e.origin) === -1) return;      // family origins only
    var d = e.data;
    if (d && d.type === "fv-file" && d.file instanceof File){ // clone re-creates a real File in this realm
      readFile(d.file);
      e.source.postMessage({ type:"fv-ack" }, e.origin);      // ack = received and handed to the loader
    }
  });
  function fromLink(key){                                      // ⚠️ stranger-controlled — textContent only
    var m = new RegExp("[#&]" + key + "=([^&]*)").exec(location.hash);
    try { return m && short(decodeURIComponent(m[1])); } catch (_) { return ""; }  // a malformed %-escape must not abort the receiver
  }
  var fvhName = fromLink("fvh");
  if (fvhName != null){
    history.replaceState(null, "", location.pathname + location.search);  // always clear, opener or not
    if (window.opener){
      try { window.opener.postMessage({ type:"fv-ready" }, "*"); } catch(_){ /* opener may be cross-origin */ }
      window.opener = null;    // sever the reverse-navigation channel once the ping is out
      var fvhSub = doc.querySelector(".empty-sub");           // "Receiving …" while the hand-off is pending
      if (fvhSub && fvhName){
        var fvhSubPrev = fvhSub.textContent;
        fvhSub.textContent = "Receiving a file…";                // not its name, which is a stranger's words
        setTimeout(function(){ fvhSub.textContent = fvhSubPrev; }, 10000);
      }
    }
  }

  // A bookmarked or shared link can carry the name of the file last viewed
  // (#name=, set by syncLinkName above). The empty page says only that there
  // was a file: the name is whatever a stranger typed, so it is never shown.
  // Skipped when an #fvh hand-off is already customizing the same element.
  if (fvhName == null && !currentName){
    if (fromLink("name")){
      var lastSub = doc.querySelector(".empty-sub");
      if (lastSub){
        lastSub.textContent = "This link was shared for a file. The file isn’t in the link, so open your own copy.";
      }
    }
  }

  // ---------- Drag & drop / paste ----------
  var dragDepth = 0;
  function showOverlay(s){ overlay.classList.toggle("show", s); }
  window.addEventListener("dragenter", function(e){
    if (e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], "Files") === -1) return;
    e.preventDefault(); dragDepth++; showOverlay(true);
  });
  window.addEventListener("dragover", function(e){ e.preventDefault(); if (e.dataTransfer) e.dataTransfer.dropEffect = "copy"; });
  window.addEventListener("dragleave", function(e){ e.preventDefault(); dragDepth--; if (dragDepth <= 0){ dragDepth = 0; showOverlay(false); } });
  window.addEventListener("drop", function(e){
    e.preventDefault(); dragDepth = 0; showOverlay(false);
    var dt = e.dataTransfer; if (!dt) return;
    if (dt.files && dt.files.length) readFile(dt.files[0]);
  });
  window.addEventListener("paste", function(e){
    var cd = e.clipboardData || window.clipboardData; if (!cd) return;
    if (cd.files && cd.files.length){ e.preventDefault(); readFile(cd.files[0]); }
  });

  // Footer year. Set here because the CSP blocks inline scripts.
  doc.getElementById("footer-year").textContent = new Date().getFullYear();
})();
