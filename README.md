# EXE Viewer

Drag & drop a Windows program (`.exe` or `.dll`) and see **who signed it, whether it changed
since, and what it says about itself**. It's a **viewer**: it reads the file and never runs
it. No accounts and no uploads. Everything runs locally in your browser.

**Live:** <https://exe-viewer.us/>

![License](https://img.shields.io/badge/license-MIT-blue)

> **Class A (open source).** Part of the **[File Viewer](https://file-viewer.us/) family**:
> APK, Audio, Cert, Data, DMG, DOCX, EML, ePUB, EXE, HTML, Image, Log, Markdown, PDF, PPTX,
> PUB, Sheets, and Video each have their own viewer.

## Features

- **Signature check**: Authenticode with SHA-1 and SHA-256, second signatures included. A
  gray badge means the file is unchanged since it was signed. A red one means it was changed
  after signing.
- **Signer**: the publisher and the company that issued the certificate.
- **What the file says**: description, company, version, and copyright.
- **How it runs**: the kind of PC it's made for, .NET, and whether it asks for administrator
  rights.
- **Parts**: the Windows files it uses, those it loads later included, and the icons, dialogs, and other parts inside.
- **Built-in example**, made up for the page. There's no sample file to download.
- **No build and no dependencies.** It works offline, even from `file://`.
- **Private page counts**: self-hosted, cookieless [Plausible](https://plausible.io/). It never
  gets a file or a file name.

## Supported file types

`.exe` `.dll`

## Quick start

Download this repository (**Code → Download ZIP**), unzip it, and double-click `index.html`.
Keep the other files beside it. Or serve the folder:

```sh
python3 -m http.server 8080   # then open http://localhost:8080
```

## How it works

[`exe-core.js`](exe-core.js) reads the PE headers, the import table, the resource tree, and
the version block, then checks the signature. [`sign-core.js`](sign-core.js) holds the
certificate and signature code, and is the same file in
[apk-viewer.us](https://github.com/MichalAFerber/apk-viewer.us) and
[dmg-viewer.us](https://github.com/MichalAFerber/dmg-viewer.us).
SHA-1 and SHA-256 are computed a piece at a time, so a large file is never held in memory. The
page puts text from a file on the screen only as text, and the content security policy in
[`_headers`](_headers) allows connections only to the page counter.

Every size, count, and depth in a file is checked against a limit before it's used. A file that
goes past one gets a sentence that says it can't be shown.

A file can be built so that Windows reads it one way and a page like this another, to hide
something. So the page reads the sections and the resources only if they have the form that real
build tools write, measured on 241 real programs, and says it can't read any other.
Windows may also change a program while it loads it. If that would touch anything the page shows, the
page says it couldn't tell.
[`test/disagree.test.mjs`](test/disagree.test.mjs) holds the tricks we know of.

The address keeps the name of the file you opened, after a `#`, where browsers don't send it to
any server. Someone who opens such a link is told that it was shared for a file, and not the name.

## What it can't tell you

These pages read honest files right and refuse odd ones, but someone who works at it may still find
a way to fool them.

- A signature says who signed a file and that it's unchanged. It doesn't say what the program
  does.
- Anyone can make a certificate with any name in it. If the certificate it was made with is in the
  file too, the page checks the one against the other, and a name typed over later shows as
  changed. If it isn't there, the page says that it couldn't check the name.
- A browser can't ask Windows whether it trusts a certificate, or whether the certificate was
  canceled. The page says how to check on a PC.
- A program for ARM PCs that works with Intel/AMD code (ARM64EC) says in its header that it's for
  Intel/AMD. The page calls it a kind of PC it doesn't know. One that says ARM
  shows as ARM.
- One file of Microsoft's own, `System.Numerics.Vectors.dll` from the WebView2 package, holds two
  different version blocks under one number and language. The page can't tell which one Windows uses.
- What Windows does was judged from its documentation and from other programs that read these files,
  not on a Windows PC.
- Signatures that use SHA-384 or SHA-512 for the file itself, and Windows files signed through a
  separate catalog, can't be checked here. The first says so, and the second shows as not signed.

## Tests

```sh
npm ci
npm run lint
npm test    # reader and signature tests, then headless Chromium under the real headers
```

The test files are built from nothing by [`test/build-exe.mjs`](test/build-exe.mjs), signed
with keys made on the spot. No one else's program is in this repository.

## Deploy

A push to `main` deploys to the Cloudflare Pages project `exe-viewer-us` through
[`deploy.yml`](.github/workflows/deploy.yml). Pull requests get a preview.

## Credits

| What | By | License |
| --- | --- | --- |
| [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) (headings) | The JetBrains Mono Project Authors | SIL OFL 1.1 |
| Some menu icons, from [vscode-icons](https://github.com/vscode-icons/vscode-icons) | Roberto Huertas and contributors | CC BY-SA 4.0 |
| [Plausible](https://plausible.io/) tracker script (tests only) | Plausible Insights OÜ | MIT |

The rest of the menu icons are in [NOTICE.md](NOTICE.md).

## Standards

Built to the TGWAB Dev Standards **v7.2.0** (internal).

## Deviations

- Buttons in the header are 40 px, not 44 px, to match the other viewers.
- `security.txt` gives the address the other viewers give, not `security@techguywithabeard.com`.

## License

[MIT](LICENSE) © 2026 Michal Ferber, aka **TechGuyWithABeard**.
