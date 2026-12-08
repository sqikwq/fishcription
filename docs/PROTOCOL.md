# Protokół koperty `fish1`

Dokument opisuje format wymiany ciphertextu przez kanał tekstowy (Discord) oraz
politykę podpisywania i weryfikacji wiadomości. Implementacja: `src/crypto/`.

## Koperta

Ciphertext jest binarną wiadomością OpenPGP (SEIPD v1, AES-256, kompresja ZIP),
zakodowaną w standardowym base64 (alfabet `A–Z a–z 0–9 + /`, z paddingiem `=`).
Kodowanie nie używa wariantu URL-safe i nie wstawia znaków nowej linii wewnątrz
tokenu.

### Jedna wiadomość

```
fish1.<base64(ciphertext)>
```

Prefiks: `fish1.`

### Wiadomość dzielona

```
fish1m.<id>.<i>/<n>.<chunk>
```

- `id` — pierwsze 8 znaków lowercase hex z SHA-256 całego ciphertextu (4 bajty).
- `i` — numer części, 1-based.
- `n` — łączna liczba części.
- `chunk` — kolejny fragment base64 całego ciphertextu (bez ponownego
  kodowania poszczególnych fragmentów).

Prefiks: `fish1m.`

### Dzielenie

1. Ciphertext kodowany jest raz, do jednego ciągu base64.
2. Jeśli `len("fish1.") + len(base64) <= max_chars`, powstaje jedna wiadomość.
3. W przeciwnym razie szukana jest stabilna liczba części `n`: długość prefiksu
   zależy od liczby cyfr `n` (a dla bezpieczeństwa także od liczby cyfr `i`,
   przyjmowanej jako `n`), więc liczba części jest wyliczana iteracyjnie aż
   długość prefiksu i pojemność fragmentu będą spójne.
4. Pojemność fragmentu: `max_chars - len(prefix)` znaków base64. Wszystkie
   części są równe lub krótsze niż `max_chars`.
5. Jeśli `max_chars` nie pozwala na prefiks i co najmniej 32 znaki treści,
   zwracany jest błąd `MessageTooSmall` z minimalnym sensownym limitem.

### Parsowanie i scalanie

Parser znajduje pierwsze wystąpienie `fish1.` lub `fish1m.` w dowolnym tekście
(np. we wklejonej wypowiedzi z Discorda) i czyta token do pierwszego białego
znaku lub znaku spoza alfabetu koperty.

Scalanie (`reassemble`) wymaga:

- wszystkich części tego samego `id`,
- spójnej wartości `n`,
- unikalnych indeksów `1..=n`,
- poprawnego base64 całości.

Kolejność wejściowa nie ma znaczenia. Duplikaty, braki i mieszanie różnych
wiadomości są odrzucane.

## Szyfrowanie

- Klucz sesyjny: AES-256, kontener SEIPD v1.
- Kompresja: ZIP.
- Literal data: tryb binarny. Tryb UTF-8 w rPGP wymusza końce linii CRLF i
  modyfikowałby treść, dlatego binarny jest używany świadomie; przy odszyfrowaniu
  treść musi być poprawnym UTF-8.
- Odbiorca: pierwszy podklucz z możliwością szyfrowania (`encryption caps`).
  Klucz bez takiego podklucza jest odrzucany przy imporcie i przy szyfrowaniu.
- Podpis: Ed25519 (klucz główny tożsamości), hash SHA-256, podpis binarny.

## Polityka podpisu

Szyfrowanie przygotowuje wariant podpisany (jeśli podpisywanie jest dozwolone)
oraz wariant niepodpisany, a następnie wybiera:

1. wariant podpisany, jeśli mieści się w jednej wiadomości (`<= max_chars`),
2. w przeciwnym razie wariant niepodpisany, jeśli mieści się w jednej,
3. w przeciwnym razie wariant o mniejszej liczbie części; przy remisie wygrywa
   wariant podpisany.

Jeśli dzielenie jest wyłączone (`allow_split = false`), a wybrany wariant
wymaga więcej niż jednej wiadomości, zwracany jest błąd `MessageTooLarge`.
Dzięki temu podpis jest domyślnie włączony, ale automatycznie wyłączany, gdy
powoduje przekroczenie limitu lub większą liczbę części.

## Weryfikacja

Po odszyfrowaniu i dekompresji cała treść jest czytana do końca (weryfikacja
podpisu wymaga pełnego strumienia), a następnie podpisy są sprawdzane względem:

- klucza publicznego lokalnej tożsamości,
- kluczy publicznych wszystkich kontaktów (klucz główny i podklucze).

Stan zwracany do warstwy CLI:

- `verified = true` — podpis jest kryptograficznie poprawny, a klucz jest znany
  (tożsamość lub kontakt),
- `signer` — fingerprint wystawcy; `contact_name` i `trusted` są wypełniane,
  gdy klucz należy do znanego kontaktu,
- podpis niepoprawny lub klucz nieznany — `verified = false`, ale fingerprint
  wystawcy jest nadal raportowany,
- brak podpisu — `signer = None`, `verified = false`.

Polityka `security.require_known_signer` nie jest egzekwowana w rdzeniu
kryptograficznym; decyzję podejmuje warstwa CLI (etap 3).

## Zaufanie do kluczy

Nowe i zastąpione klucze kontaktów mają `trusted = false` (TOFU). Zaufanie
nadaje wyłącznie `fish contacts trust`, opcjonalnie z przypiętym fingerprintem;
porównanie ignoruje spacje, myślniki i wielkość liter. Zmiana fingerprintu przy
`contacts add --force` wypisuje ostrzeżenie i zeruje zaufanie.

## Limity

- Domyślny limit: 2000 znaków na jedną wiadomość (`message.max_chars`).
- Minimalny sensowny limit dzielenia: prefiks + 32 znaki treści.
- Pojemność (`fish capacity`) jest szacowana przez realne szyfrowanie tekstu
  o niskiej kompresowalności i wyszukiwanie binarne; to przybliżenie, nie
  gwarancja, ze względu na kompresję.
