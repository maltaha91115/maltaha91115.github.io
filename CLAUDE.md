# أتيليه لوجي (Atelier Logy)

Shop app for the owner's brother's clothing and dress-rental shop. All money is in Egyptian pounds only (no dollars, no exchange rates).
The person you talk to is usually the brother's sibling (GitHub `ahmed-elbaz84`, a collaborator here), not a developer. Reply in Egyptian Arabic, in plain language.

- Read `HANDOVER.md` first.
- Single file app: `index.html` (+ `sw.js`, `manifest.webmanifest`, images). There is no build step. Served by GitHub Pages from `main` at https://maltaha91115.github.io
- Bump `CACHE` in `sw.js` on every change so phones and laptops pick up the new version.
- The shop's data is encrypted on each device with the shop key. Whoever maintains the code must never be able to read the shop's numbers: keep it that way. Never add code that sends data anywhere except the shop's own Firebase.
- Never change the shape of stored records without a migration: real shop data lives in Firestore `recs` and in each device's localStorage (`atelier_logy_*`).
- Test with the Firebase emulator (`?emu`) and Playwright at laptop and phone size. Never create accounts on the real Firebase while testing.
