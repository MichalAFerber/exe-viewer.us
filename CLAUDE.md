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
- "Changed" is an accusation. Show it only when a hash or signature fails to match. Anything the
  page can't work out is "couldn't check."
- `connect-src` allows only the page counter. The harness fails if a request carries file data.
- Scripts load by relative path as plain `<script>` tags, so the page works from `file://`. That
  rules out modules and Web Workers.
- Test files are built by `test/build-exe.mjs`. Never commit someone else's program.
- `sign-core.js` and `test/der.mjs` are the same files in apk-viewer.us and exe-viewer.us.
  `page-view.js` and `test/page-view.mjs` are the same in every viewer. Change them together.
- The menu and the `FAMILY` lists in `app.js` are shared by every viewer.
