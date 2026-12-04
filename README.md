# fishcription
Objective
Zbudować aplikację typu Discord z szyfrowaniem end-to-end przy użyciu kluczy PGP i innych mechanizmów — hybryda: bot Discord jako transport + desktopowy klient Electron.
Requirements
Klient: Electron (desktop).
Architektura: hybryda bot Discord + klient; Discord jest transportem, krypto po stronie klienta.
Backend z botem: lokalnie (dev).
Użytkownik nie ma tokenu bota — należy poprowadzić go przez konfigurację Discord Developer Portal.
MVP: szyfrowane wiadomości E2E; PGP per wiadomość (bez kluczy kanału).
UI w dwóch językach: polski i angielski (i18n).
Bez DM-ów w MVP.
Klucz prywatny nigdy nie opuszcza urządzenia; backend widzi tylko klucze publiczne i ciphertext.
Bez self-botów (zgodność z ToS) — wysyłka przez webhooki kanału.
Decisions
Wybrano hybrydę bot + klient Electron zamiast własnego komunikatora lub samego bota.
Backend lokalny (dev) — Docker Compose / npm na tym komputerze, bot łączy się z Discordem lokalnie.
Kryptografia MVP: OpenPGP Curve25519 (Ed25519 + CV25519), każda wiadomość szyfrowana do kluczy publicznych wszystkich członków kanału i podpisana kluczem nadawcy.
Format wiadomości: 🔒v1.<base64(armored PGP)>; kontekst (guild, kanał, nadawca, timestamp) w podpisanym payloadzie (ochrona przed replayem).
Limit 2000 znaków: ≤ ~1,8 KB inline, większe jako plik .cipher w fazie 6.
Zaufanie kluczy: TOFU + ekran fingerprintów; zmiana klucza = ostrzeżenie i blokada do potwierdzenia.
Brak klucza u odbiorcy: domyślnie blokada z listą osób; opcja wysyłki tylko do posiadających klucze.
Wysyłka przez webhook kanału (nazwa/avatar użytkownika); backend tworzy webhooki, token bota tylko na backendzie.
Klucz prywatny w procesie main Electrona, chroniony hasłem (OpenPGP S2K AES-256) + safeStorage/DPAPI.
Cache klienta: SQLite tylko z ciphertextem; plaintext wyłącznie w pamięci.
i18n przez i18next, pliki pl.json / en.json, detekcja języka systemu.
Stack: monorepo npm workspaces; backend Fastify + discord.js v14 + better-sqlite3 + zod + ws + jose; klient Electron + React 18 + Vite + Tailwind + TanStack Query + openpgp v6; testy Vitest + Playwright; pakowanie electron-builder (NSIS).
Work State
Completed
Zebranie wymagań i decyzji projektowych.
Przygotowanie pełnego planu architektury, kryptografii, API, UI, faz realizacji i kryteriów akceptacji.
Sprawdzenie środowiska: katalog projektu pusty, Node v22.22.0, npm 10.9.4 (działa przez npm.cmd; npm blokowany przez PowerShell Execution Policy), Python 3.13.11, git niedostępny w PATH.
Active
(none) — oczekiwanie na przełączenie agenta w tryb wykonawczy.
Blocked
Implementacja wstrzymana, ponieważ asystent działa w trybie planowania i nie może tworzyć plików.
Next Move
Przełączyć agenta na tryb wykonawczy (np. implementator).
Faza 1: scaffold monorepo (npm workspaces), TypeScript, lint, test runner, .env.example, .gitignore.
Faza 2: packages/crypto — keygen, szyfrowanie/deszyfrowanie, podpisy, fingerprint, format koperty + testy wektorowe.
Faza 3: backend — OAuth2 + PKCE, rejestr kluczy, API serwerów/kanałów, bot, webhooki, WS; przeprowadzić użytkownika przez konfigurację Discord Developer Portal.
Faza 4: Electron shell — OAuth, keyring, IPC, i18n.
Faza 5: UI czatu + pełna pętla szyfruj → wyślij → odbierz → odszyfruj.
Faza 6: hardening (ostrzeżenia o zmianie klucza, replay, limity, szyfrowane załączniki, redakcja logów).
Faza 7: pakowanie (electron-builder/NSIS), dokumentacja, tryb demo z dwoma kontami.
Relevant Files
C:\Users\Filip Antas\Documents\Projekt domyślny: pusty katalog roboczy — tu powstanie projekt.
(none — żadne pliki nie zostały jeszcze utworzone)
Important Context
Docelowa struktura: apps/server/, apps/desktop/, packages/crypto/, packages/shared/, docs/THREAT-MODEL.md, docs/PROTOCOL.md, docs/SETUP-DISCORD.md.
API backendu: POST /auth/discord/start, GET /auth/discord/callback, GET /me, GET /guilds, GET /guilds/:id/channels, GET /channels/:id/messages?before=, POST /channels/:id/messages, GET /guilds/:id/keys, PUT /me/key, GET /ws.
Bot: /cipher help, /cipher fingerprint, /cipher verify @user <fp>; whitelist serwerów, limity rozmiaru, kasowanie zepsutych payloadów.
Uprawnienia bota: View Channels, Send Messages, Read Message History, Manage Webhooks, Attach Files, Manage Messages.
Intenty uprzywilejowane do włączenia w portalu: Server Members + Message Content.
Redirect OAuth: http://127.0.0.1:8787/auth/discord/callback; backend na porcie 8787.
Do testów E2E potrzebne dwa konta Discord (drugi profil Electrona przez osobny --user-data-dir lub drugi komputer w LAN).
Znane ograniczenia: E2E chroni treść, nie metadane; PGP per wiadomość rośnie z liczbą odbiorców (V2: klucze kanału); backend może porzucić wiadomość, ale nie podrobić nadawcy; brak escrow kluczy — wymagany backup.
Kryteria akceptacji MVP: dwa konta wymieniają zaszyfrowane wiadomości, osoby trzecie widzą tylko 🔒v1..., podmiana ciphertextu/nadawcy wykryta przez podpis, ostrzeżenie przy zmianie klucza, restart odblokowuje klucz hasłem, UI przełączalne PL/EN.
Otwarte pytanie do użytkownika (nie wymaga odpowiedzi przed startem): czy zmienić nazwę projektu, port, lub od razu dodać szyfrowane załączniki.
