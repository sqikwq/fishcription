# AGENTS.md

## Start nowej sesji

- Najpierw przeczytaj `docs/STATE.md` — aktualny stan projektu, architektura, weryfikacja, znane ograniczenia i następne kroki.

## Zasady pracy z repozytorium

- Repozytorium: `git@github.com:sqikwq/fishcription.git` (branch `main`).
- Po każdej zmianie w projekcie wykonaj commit i push do `origin/main`.
- Commit messages: zwięzłe, w trybie rozkazującym, np. `feat(crypto): add envelope format`.
- Nie commituj sekretów: plików `.env`, kluczy prywatnych PGP, tokenów bota, `*.db`.

## Konwencje projektu

- Rust 2021 (Rust 1.88), pakiet `fishcryption`, binarka `fish` (`src/main.rs` + `src/lib.rs`).
- Formatowanie: `cargo fmt`; lint: `cargo clippy --all-targets -- -D warnings` (musi przechodzić bez ostrzeżeń).
- Testy: `cargo test` — unit testy w modułach, integracyjne w `tests/` (assert_cmd + tempfile). Testy CLI izolują środowisko przez `FISH_CONFIG_DIR`, `FISH_STATE_DIR`, `FISH_CLIPBOARD_FILE` (bez ustawiania globalnego env).
- Ścieżki konfiguracji: `$FISH_CONFIG_DIR` → `$XDG_CONFIG_HOME/fish` → `~/.config/fish`; pliki `config.toml`, `identity.sec.asc`, `identity.pub.asc`, `contacts.toml`.
- Ścieżki stanu: `$FISH_STATE_DIR` → `$XDG_STATE_HOME/fish` → `~/.local/state/fish`; pliki `outbox.json`, `inbox.json`, `seen.json`.
- Schowek: abstrakcja `Clipboard`; `FISH_CLIPBOARD_FILE` wymusza backend plikowy (testy, środowiska bez X11/Wayland), inaczej `arboard`.
- Nie commitować sekretów ani `target/` — patrz `.gitignore` (`*.sec.asc`, `*.key`, `.env`, `*.cipher`, `*.log`).
