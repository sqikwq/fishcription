# AGENTS.md

## Zasady pracy z repozytorium

- Repozytorium: `git@github.com:sqikwq/fishcription.git` (branch `main`).
- Po każdej zmianie w projekcie wykonaj commit i push do `origin/main`.
- Commit messages: zwięzłe, w trybie rozkazującym, np. `feat(crypto): add envelope format`.
- Nie commituj sekretów: plików `.env`, kluczy prywatnych PGP, tokenów bota, `*.db`.

## Konwencje projektu

- Monorepo npm workspaces: `apps/server`, `apps/desktop`, `packages/crypto`, `packages/shared`.
- TypeScript, Fastify + discord.js (backend), Electron + React 18 + Vite (klient).
- i18n: `pl.json` / `en.json` (i18next).
- Testy: Vitest (unit), Playwright (E2E).
