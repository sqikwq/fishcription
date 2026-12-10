# Stan projektu — fishcryption (handoff)

> Dokument dla nowej sesji bez pamięci kontekstu. Ostatnia aktualizacja: 2026-12-10.
> Stan kodu: `5976359` + ten commit dokumentacyjny. Branch: `main`, remote: `git@github.com:sqikwq/fishcription.git`.

## 1. Cel produktu

CLI `fish` (Linux, Rust) do szyfrowania/odszyfrowywania wiadomości PGP, które mają trafiać do Discorda jako ciphertext:

- szyfrogram **zawsze ≤ `message.max_chars`** (domyślnie 2000 znaków); dłuższe wiadomości dzielone na części,
- po zaszyfrowaniu **automatyczne kopiowanie do schowka**,
- podpis **domyślnie włączony**, automatycznie wyłączany, gdy powoduje przekroczenie limitu lub więcej części,
- `clipboard.clear_after_secs` domyślnie `0` (nigdy), konfigurowalne i zapamiętywane,
- **M0 = bez integracji z Discordem** (tylko schowek). Bot/transport Discord to M1.

Decyzje: Rust (jeden binarny plik), rPGP 0.22 (MSRV 1.88), Ed25519 + Curve25519, AES-256, kompresja ZIP, base64 standard (nie URL-safe — `_` psuje kursywę w Markdownie Discorda).

## 2. Szybki start

```bash
cd /home/house/fishcryption
cargo build                 # binarka: target/debug/fish
cargo test                  # 103 testy
cargo fmt --check && cargo clippy --all-targets -- -D warnings

export FISH_PASSPHRASE=test               # bez promptu (testy/CI)
export FISH_CLIPBOARD_FILE=/tmp/clip      # backend plikowy (brak X11/Wayland)
export FISH_CONFIG_DIR=/tmp/fish-cfg      # izolacja konfiguracji
export FISH_STATE_DIR=/tmp/fish-state

fish init --name alice
fish key export --public > alice.asc
fish contacts add bob bob.asc             # armored działa też inline w argumencie
fish encrypt -t bob "hello"               # wypisuje token, kopiuje 1. część
fish decrypt --print "<token>"            # dokładne bajty + kopiowanie
```

Pełne przykłady: `docs/USAGE.md`. Protokół koperty: `docs/PROTOCOL.md`.

## 3. Architektura

```
src/
  main.rs            cienki wrapper (exit code z error::exit_code)
  lib.rs             eksport modułów (testy integracyjne używają API)
  cli.rs             clap: wszystkie komendy i flagi
  config.rs          Config (TOML, dot-path get/set, typowanie po istniejącej wartości)
  paths.rs           FISH_* → XDG_* → ~; write_private_file (0600, tmp+rename)
  error.rs           Error (thiserror) + exit_code (obecnie zawsze 1 poza --help)
  clipboard/         trait Clipboard; file.rs (FISH_CLIPBOARD_FILE), arboard_backend.rs
  crypto/
    identity.rs      keygen/load/save, fingerprint, armored export
    passphrase.rs    FISH_PASSPHRASE albo rpassword (prompt + confirm)
    contacts.rs      contacts.toml, TOFU, fingerprint pinning, odrzucanie kluczy prywatnych
    envelope.rs      fish1/fish1m, split, parse, reassemble, walidacja długości
    message.rs       encrypt_raw/encrypt_auto/encrypt_forced, decrypt + weryfikacja podpisów
    capacity.rs      estymacja pojemności (binary search, margines 16, sufit 8192)
  commands/          init, keys, contacts, encrypt, decrypt, next, capacity, watch,
                     clear_clipboard, config, doctor, common (kolejki stanu, locki, schowek)
tests/               cli_config, cli_keys, cli_encrypt, cli_capacity,
                     cli_clear_clipboard, crypto_roundtrip, envelope, clipboard_file
```

## 4. Format koperty (zaimplementowany)

- Pojedyncza: `fish1.<base64(binary PGP)>` — base64 standard z paddingiem, bez nowych linii.
- Dzielona: `fish1m.<id>.<i>/<n>.<total>.<chunk>`
  - `id` = 8 lowercase hex z SHA-256 całego ciphertextu,
  - `i` 1-based, `n` liczba części,
  - `total` = długość pełnego base64 w znakach (wielokrotność 4),
  - `chunk` = fragment **jednego** base64 (nie base64 kolejnych fragmentów).
- Kanoniczny układ: `L = ceil(total / n)`; części `1..n-1` mają dokładnie `L`, ostatnia `1..=L`.
  Dzięki temu obcięta część jest odrzucana natychmiast (`corrupted envelope: part 2/4 has ... expected ...`).
- `reassemble` waliduje: ten sam `id`, komplet `1..=n`, unikalne indeksy, zgodność `total`, sumę długości.
- Minimum `max_chars`: prefiks + 32 znaki treści (`MessageTooSmall`).

## 5. Polityka podpisu (zaimplementowana)

1. Zbuduj wariant podpisany (jeśli dozwolony) i niepodpisany.
2. Podpisany wygrywa, gdy mieści się w jednej wiadomości.
3. Inaczej niepodpisany, gdy mieści się w jednej (podpis „dropped to fit”).
4. Inaczej mniejsza liczba części; **remis → podpisany**.
5. `allow_split=false` + potrzeba podziału → `MessageTooLarge`.
6. `split.mode=always` stosuje tę samą zasadę (`encrypt_forced`), ale zawsze produkuje ≥ 2 części;
   `--no-split` ma priorytet nad `always`.

## 6. Semantyka komend

| Komenda | Zachowanie |
|---|---|
| `init` | keygen + zapis kluczy 0600 + `identity.name`; `--force` nadpisuje |
| `key show/export` | armored; sekret zawsze zaszyfrowany hasłem, ostrzeżenie na stderr, bez fałszywego promptu |
| `contacts add` | armored inline lub plik; 40-hex fingerprint aktualizuje istniejący wpis (auto-trust); duplikat nazwy bez `--force` = błąd; zmiana klucza → `trusted=false` |
| `encrypt` | tekst z arg/stdin; odbiorca `-t` lub jedyny kontakt; auto-podpis; `--max`, `--no-split`, `--no-copy`; tokeny na stdout, podsumowanie na stderr; pierwsza część do schowka, reszta w `outbox.json` |
| `next` | wypisuje + kopiuje kolejną część z `outbox.json`, po ostatniej usuwa plik |
| `decrypt` | arg → schowek → stdin; zbiera części w `inbox.json` (jedna wiadomość naraz); `--print` nie zmienia bajtów i nie wyłącza kopiowania; auto-clear przez `_clear-clipboard` |
| `capacity` | estymacja dla odbiorcy; `--sign/--no-sign`; sufit → „at least 8192” |
| `watch` | nasłuch schowka, `seen.json` (także dla nieudanych treści), `--once`, reaping procesów auto-clear |
| `_clear-clipboard` | `sleep --secs`, czyści tylko gdy SHA-256 schowka == hash; `--hash -` czyta hash ze stdin |

Weryfikacja podpisu rozróżnia: **brak podpisu**, **nieznany klucz** (`--allow-unknown-signer`), **podpis niepoprawny** (`InvalidSignature`, nigdy nie maskowany przez `--allow-unknown-signer`; `watch` nie wypuszcza wtedy plaintextu). `trusted=true` tylko przy `verified=true`.

## 7. Konfiguracja i stan

`config.toml` (domyślne):

```toml
[identity]
name = ""
[security]
sign_by_default = true
require_known_signer = true
[clipboard]
copy_after_encrypt = true
copy_after_decrypt = true
clear_after_secs = 0
[message]
max_chars = 2000
[split]
mode = "auto"   # auto | never | always
```

Ścieżki: `$FISH_CONFIG_DIR` → `$XDG_CONFIG_HOME/fish` → `~/.config/fish`; stan: `$FISH_STATE_DIR` → `$XDG_STATE_HOME/fish` → `~/.local/state/fish`.
Pliki: `config.toml`, `identity.sec.asc`, `identity.pub.asc`, `contacts.toml`, `outbox.json`, `inbox.json`, `seen.json` — wszystkie 0600, zapis atomowy (tmp+rename), blokady `fs2` na inbox/outbox.

## 8. Weryfikacja (dowody)

- `cargo fmt --check` — OK; `cargo clippy --all-targets -- -D warnings` — czysto.
- `cargo test` — **103 testy, 0 failed** (41 lib + 62 integracyjne), dwa przebiegi bez flaky.
- Smoke end-to-end: roundtrip PL/emoji bajt-w-bajt; 5000 B → 4 części ≤ 2000; scalanie w odwrotnej kolejności; obcięta część → exit 1 i brak wpisu w inboxie; `next` wydaje różne części; uprawnienia 600; `capacity` 1337 znaków przy limicie 2000.
- Brak sekretów/`target/` w gicie; `README.md` nietknięty.

## 9. Znane ograniczenia i ryzyka

1. **Schowek `arboard` nietestowany end-to-end** — środowisko bez `DISPLAY`/`WAYLAND_DISPLAY`; testy używają `FISH_CLIPBOARD_FILE`.
2. **`inbox.json` = jedna oczekująca wiadomość** — część innego `id` zastępuje kolekcję.
3. **`capacity` to estymacja** (kompresja, zmienna długość MPI; margines 16, sufit 8192).
4. **`--sign` może zostać zdjęty** na rzecz mniejszej liczby części — zgodne z wymaganiem, ale warto doprecyzować w `--help`.
5. **Auto-clear**: proces potomny odporny na zmianę schowka (hash), ale brak gwarancji przy zabiciu procesu.
6. **Blokady `flock` są doradcze** — chronią procesy `fish`, nie zewnętrzne edytory plików.
7. **M0 bez Discorda** — brak `send`/`discord watch`; transport to ręczne wklejanie ciphertextu.

## 10. Następne kroki (M1+)

1. **Transport Discord** (ciphertext only): token bota w env/keyring, `fish send @user`, `fish discord watch`; bot nigdy nie widzi plaintextu; fallback do schowka przy braku wspólnego serwera (błąd 50278).
2. **Pakowanie**: `cargo install --path .`, release build, `.deb`/AUR, uzupełnienie `README` (użytkownik zabronił modyfikować obecny `README.md` — najpierw zapytać).
3. **UX**: potwierdzenie `--sign` w helpie, ewentualny `--no-print` dla `watch`, wiele oczekujących wiadomości w inboxie.
4. **Bezpieczeństwo**: opcjonalny replay-protection (timestamp w podpisanym plaintextcie), pinning fingerprintów przy każdej weryfikacji, testy property-based limitu znaków.

## 11. Zasady pracy (z `AGENTS.md`)

- Po każdej zmianie commit + `git push origin main`; messages w trybie rozkazującym (`feat(...)`, `fix(...)`, `docs(...)`).
- Nie commitować sekretów: `.env`, `*.sec.asc`, `*.key`, `*.db`, `target/`.
- Testy CLI izolują env przez `FISH_CONFIG_DIR`, `FISH_STATE_DIR`, `FISH_CLIPBOARD_FILE`; hasło przez `FISH_PASSPHRASE`.
- `cargo fmt` i `clippy -D warnings` muszą być czyste przed commitem.
