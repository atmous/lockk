# lockk

Short-code encrypted notes with a management UI.

- Notes are encrypted in the browser (AES-256-GCM, per-note key).
- The share link is `/<code>#<key>` — the key rides in the URL fragment,
  which browsers never send to the server.
- The management UI is unlocked with a password; titles and note keys are
  stored wrapped under a key derived from that password (PBKDF2). The
  server keeps ciphertext and a password verifier only. Derivation uses
  a per-instance salt; changing the password revokes all existing sessions.
- No auto-expiry: notes live until deleted in the admin UI. View counts shown there.

Deploy: Cloudflare Pages (advanced mode `_worker.js`), bind D1 as `DB`
with tables `settings(k,v)` and
`notes(code,data,meta,burn,views,created,expires)`.
Initial password is 123456 (no username); first login forces a change.
