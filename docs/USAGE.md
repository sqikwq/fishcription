# Użycie `fish`

Krótki przewodnik po codziennych komendach. Pełny format koperty i polityka
podpisu: [`PROTOCOL.md`](PROTOCOL.md).

## Pierwsze kroki

```sh
fish init --name alice          # tworzy parę kluczy i config.toml
fish key export --public        # klucz publiczny do wysłania rozmówcy
```

Rozmówca dodaje Twój klucz, a Ty dodajesz jego:

```sh
fish contacts add bob bob.asc   # plik, tekst armored lub fingerprint
fish contacts trust bob         # po zweryfikowaniu fingerprintu
```

## Szyfrowanie i odszyfrowanie

```sh
# tekst jako argument; wynik na stdout, pierwszy token w schowku
fish encrypt -t bob "spotkajmy się o 18:00"

# tekst ze stdin (jeden końcowy \n jest usuwany)
echo "tajne" | fish encrypt -t bob

# bez podpisu / wymuszony podpis
fish encrypt --no-sign -t bob "bez podpisu"
fish encrypt --sign -t bob "zawsze podpisane"

# bez kopiowania do schowka (np. do przekierowania)
fish encrypt -t bob --no-copy "tylko stdout" > wiadomosc.txt

# odszyfrowanie ze schowka (domyślnie), stdin lub argumentu
fish decrypt --print "fish1...."
fish decrypt                     # bierze treść ze schowka
```

Każdy token jest czystym tekstem w osobnej linii, gotowym do wklejenia do
Discorda. Nie dekorujemy go i nie łamiemy linii wewnątrz tokenu. `--print`
wypisuje plaintext bajt w bajt (bez dodawania `\n`) i nie wyłącza kopiowania.

## Długie wiadomości i `fish next`

Gdy wiadomość przekracza limit (`message.max_chars`, domyślnie 2000 znaków),
`encrypt` dzieli ją na części `fish1m.<id>.<i>/<n>.<total>.<chunk>`, gdzie
`<total>` to długość pełnego base64 (pozwala wykryć obcięte części). Pierwsza
część trafia do schowka, a pozostałe do kolejki `outbox.json`:

```sh
fish encrypt -t bob "$(cat dlugi_tekst.txt)"   # N linii na stdout
fish next                                      # kolejna część do schowka
fish next                                      # ...aż kolejka będzie pusta
```

Nowe `encrypt` z wieloma częściami nadpisuje poprzednią kolejkę. `fish next`
bez oczekujących części kończy się kodem 0 i komunikatem `no queued parts`.

Odbieranie części działa w obie strony: każdy odebrany fragment jest dokładany
do `inbox.json`, a po skompletowaniu `1..=n` wiadomość jest automatycznie
scalana i odszyfrowywana:

```sh
fish decrypt "fish1m.abcd1234.2/3...."   # stored part 2/3 (have 1/3)
fish decrypt "fish1m.abcd1234.1/3...."
fish decrypt "fish1m.abcd1234.3/3...."   # komplet -> plaintext
```

`split.mode` w `config.toml` przyjmuje `auto` (domyślnie), `never` i `always`.
`always` wymusza format wieloczęściowy nawet dla krótkich wiadomości i wybiera
wariant (podpisany/niepodpisany) o mniejszej liczbie części (remis zachowuje
podpis); `fish encrypt --no-split` wyłącza dzielenie dla pojedynczego wywołania.

## Limit i pojemność

```sh
fish capacity -t bob              # ile znaków zmieści się w jednej wiadomości
fish capacity -t bob --no-sign    # podpis zajmuje miejsce, więc jest go więcej
fish encrypt -t bob --max 500 "krótszy limit"
```

`--max` musi wynosić co najmniej 64 znaki. Gdy wiadomość zmieściłaby się ponad
sufit sondy (8192 znaki), wynik ma postać `Max plaintext: at least 8192 ...`.
Pomiar wariantu podpisanego wymaga hasła: bez terminala ustaw
`FISH_PASSPHRASE` albo użyj `--no-sign`.

## Podpisy i zaufanie

- Domyślnie wiadomości są podpisywane (`security.sign_by_default = true`).
- `security.require_known_signer = true` odrzuca wiadomości bez podpisu.
- Podpis nieznanego klucza powoduje błąd; `fish decrypt --allow-unknown-signer`
  pozwala go przyjąć (z ostrzeżeniem).
- Podpis znanego, ale jeszcze niezaufanego kontaktu daje tylko ostrzeżenie.
- `fish decrypt --no-verify` pomija całą weryfikację podpisu.

## Schowek i automatyczne czyszczenie

Domyślnie `encrypt` kopiuje pierwszy token, a `decrypt` — plaintext. Sterują tym
`clipboard.copy_after_encrypt`, `clipboard.copy_after_decrypt` oraz flagi
`--no-copy`/`--print`. Gdy `clipboard.clear_after_secs > 0`, po skopiowaniu
plaintextu uruchamiany jest odłączony proces `fish _clear-clipboard`, który po
zadanym czasie czyści schowek tylko wtedy, gdy wciąż zawiera ten sam tekst.

`fish watch` obserwuje schowek i odszyfrowuje nowe koperty:

```sh
fish watch --once                 # jedna iteracja
fish watch --interval-ms 500      # pętla (Ctrl+C kończy)
```

## Środowiska bez pulpitu

`FISH_CLIPBOARD_FILE` wskazuje plik używany zamiast systemowego schowka. To
wygodne w testach, na serwerach i w kontenerach bez X11/Wayland:

```sh
FISH_CLIPBOARD_FILE=/tmp/fish-clipboard fish encrypt -t bob "hello"
```

Pozostałe zmienne: `FISH_CONFIG_DIR`, `FISH_STATE_DIR` (izolacja konfiguracji i
stanu) oraz `FISH_PASSPHRASE` (hasło bez interaktywnego promptu).
