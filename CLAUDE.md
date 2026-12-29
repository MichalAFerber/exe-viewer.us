# CLAUDE.md

EXE Viewer (exe-viewer.us) is a class A static site: one page, no build step. The README says what it
does. Standards are in `../tgwab-standards/DEV-STANDARDS.md`.

## Commands

- `npm run lint`
- `node --test "test/*.test.*"`: reader, signature, and hostile-file tests
- `node test/harness.mjs`: headless Chromium under the headers in `_headers`. Set `PORT` when
  another viewer's harness is running.

## Rules for this repo

- The page reads files and never runs them. Never say a file is safe. A signature says who
  signed it and that it's unchanged.
- Treat every file as hostile. Check each size, count, and offset before using it, and add a
  limit to `CAP` for anything new. Text from a file goes in by `textContent` only.
- A file that can't be read gets one honest sentence.
- Read sections and resources only in the form that real build tools write, and call any other
  unreadable. Never add a special case for one trick. Loosen a rule only for a real program that
  needs it, after measuring what else then gets in.
- When a file is odd in any way that Windows might read differently from us, say the page can't read
  it, couldn't check it, or couldn't tell. Never show part of a list, or a gray badge, as if it
  were complete. No limit in `CAP` may quietly drop something. Add each new trick to
  `test/disagree.test.mjs`.
- "Changed" is an accusation. Show it only when a hash or signature fails to match, when signed
  data says something was taken out, or when Windows would refuse the file for the same reason.
  Anything the page can't work out is "couldn't check."
- A file's name goes in the address only after the `#`, so it never reaches a server. A name from
  a file goes through `short()` in `app.js`. A name from a link is never shown.
- `connect-src` allows only the page counter. The harness fails if a request carries file data.
- Scripts load by relative path as plain `<script>` tags, so the page works from `file://`. That
  rules out modules and Web Workers.
- Test files are built by `test/build-exe.mjs`. Never commit someone else's program.
- `sign-core.js` and `test/der.mjs` are the same files in apk-viewer.us, dmg-viewer.us, and
  exe-viewer.us. `page-view.js` and `test/page-view.mjs` are the same in every viewer. Change them
  together.
- The menu and the `FAMILY` lists in `app.js` are shared by every viewer.
