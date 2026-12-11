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
# --sign jest domyślne; podpis jest automatycznie odrzucany, jeśli
# przekroczyłby limit znaków albo wymagał więcej części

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

- Domyślnie wiadomości są podpisywane (`security.sign_by_default = true`);
  podpis jest zdejmowany automatycznie, gdy przekroczyłby limit znaków albo
  wymagał więcej części.
- `security.require_known_signer = true` odrzuca wiadomości bez podpisu.
- Podpis nieznanego klucza jest odrzucany niezależnie od tej opcji;
  `fish decrypt --allow-unknown-signer` pozwala go przyjąć (z ostrzeżeniem).
  `fish watch --allow-unknown-signer` i `fish discord watch
  --allow-unknown-signer` robią to samo w trybie nasłuchu.
- Odrzucony podpis (brak podpisu przy wymaganej polityce albo nieznany klucz)
  oznacza, że `watch`/`discord watch` **nie wypisuje i nie kopiuje** plaintextu,
  tylko wypisuje ostrzeżenie (dla nieznanego klucza z fingerprintem i podpowiedzią
  o fladze). Nasłuch działa dalej, a `discord watch` nie cofa kursora.
- Podpis znanego, ale jeszcze niezaufanego kontaktu daje tylko ostrzeżenie i
  wiadomość jest dostarczana.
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
fish watch --once --no-print      # tylko schowek, bez stdout
fish watch --allow-unknown-signer # przyjmij podpis nieznanego klucza
```

Domyślnie `watch` wypisuje plaintext. `--no-print` wyłącza tylko stdout —
plaintext nadal trafia do schowka (zgodnie z `clipboard.copy_after_decrypt`).
`--allow-unknown-signer` poluzowuje wyłącznie przypadek nieznanego klucza;
podpis niepoprawny nigdy nie jest akceptowany.

## Discord: token i tożsamość bota

`fish send` i `fish discord watch` korzystają z bota Discord przez REST (bez
gateway/websocket).

```sh
fish discord token set             # czyta token ze stdin (bez echa w terminalu)
fish discord token set --token ... # alternatywa; token trafia do historii/ps
fish discord whoami                # id, username i global_name bota
fish discord token clear           # usuwa zapisany token (env zostaje)
```

Token jest brany najpierw z `FISH_DISCORD_TOKEN`, a potem z
`$FISH_CONFIG_DIR/discord.token` (uprawnienia 0600). Bot musi mieć scope `bot`
z możliwością wysyłania wiadomości prywatnych. REST polling nie wymaga Message
Content Intent (ten dotyczy wyłącznie gateway).

## Wysyłanie przez Discord: `fish send`

```sh
fish send bob "spotkajmy się o 18:00"
fish send @bob "$(cat dlugi_tekst.txt)" --max 200
fish send bob "bez kopii" --no-copy
```

`send` przyjmuje te same flagi co `encrypt` (`--max`, `--no-split`, `--no-copy`,
`--sign`/`--no-sign`) i stosuje tę samą politykę podpisu i dzielenia. Na Discorda
trafiają wyłącznie tokeny `fish1.`/`fish1m.` — plaintext nigdy nie opuszcza
maszyny. Każda część jest wysyłana osobno z opóźnieniem
`discord.send_delay_ms` (domyślnie 350 ms), a stdout dostaje linie
`part i/n message_id=... channel_id=...`.

Gdy Discord odmówi DM (kod 50278 — brak wspólnego serwera, kod 50007 — nie można
wysłać wiadomości), `send` nie przerywa: wypisuje tokeny, kopiuje pierwszą
część do schowka (zgodnie z `clipboard.copy_after_encrypt` i `--no-copy`) i
kolejkuje resztę w `outbox.json` (odbiór przez `fish next`). `--strict` wyłącza
fallback i kończy się błędem. Inne błędy API (401/403/404 oraz 429 po
wyczerpaniu retry) zawsze kończą się błędem.

## Nasłuch DM: `fish discord watch`

```sh
fish discord watch --once         # jeden przebieg
fish discord watch                # pętla co discord.poll_interval_secs
fish discord watch --interval 2 --print
fish discord watch --backfill     # przetwórz też historię sprzed pierwszego uruchomienia
fish discord watch --allow-unknown-signer
```

`watch` odpytuje kanały DM przez REST (`dm_channels` + `messages_after`) i
zapisuje kursor w `$FISH_STATE_DIR/discord.json` (0600).

Przy pierwszym uruchomieniu dla kanału bez kursora `watch` **nie przetwarza**
historii: pobiera tylko najnowszą wiadomość, ustawia na niej kursor i wypisuje
na stderr `seeded <channel_id> at <message_id> (use --backfill to process
history)`. Dzięki temu stara korespondencja nie trafia do schowka bez wiedzy
użytkownika. Aby świadomie odebrać historię (do 50 wiadomości, z paginacją),
użyj `--backfill`.

`watch` pomija własne wiadomości bota, duplikaty i wiadomości bez tokenów.
Odszyfrowany plaintext trafia do schowka (`clipboard.copy_after_decrypt`, z
auto-clear), a na stdout tylko z `--print`. Metadane (kanał, autor, fingerprint,
verified/trusted) idą na stderr. Wiadomość z niepoprawnym podpisem nie jest
nigdy pokazywana ani kopiowana. Brak podpisu przy
`security.require_known_signer = true` oraz podpis nieznanego klucza również
nie są dostarczane; ostrzeżenie o nieznanym kluczu zawiera fingerprint
i podpowiedź o `--allow-unknown-signer`. Odrzucenie nie przerywa pętli i nie
cofa kursora. Jednocześnie może działać tylko jeden proces `watch`
na katalog stanu (blokada pliku).

## Środowiska bez pulpitu

`FISH_CLIPBOARD_FILE` wskazuje plik używany zamiast systemowego schowka. To
wygodne w testach, na serwerach i w kontenerach bez X11/Wayland:

```sh
FISH_CLIPBOARD_FILE=/tmp/fish-clipboard fish encrypt -t bob "hello"
```

Pozostałe zmienne: `FISH_CONFIG_DIR`, `FISH_STATE_DIR` (izolacja konfiguracji i
stanu) oraz `FISH_PASSPHRASE` (hasło bez interaktywnego promptu).
