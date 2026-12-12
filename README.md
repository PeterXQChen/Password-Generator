# Password-Generator

Static, dependency-free password generator. Everything is generated in the
browser from `crypto.getRandomValues()`; there are no network calls at runtime.

## Outputs

| Row | Source | Length |
| --- | --- | --- |
| Alphanumeric Ambiguous | `0-9 A-Z a-z {}[]()/\'"\`~,;:.<>` | `?length` |
| Alphanumeric Symbols | `0-9 A-Z a-z !@#$%^&*()_-+=` | `?length` |
| Alphanumeric | `0-9 A-Z a-z` | `?length` |
| Passphrase | EFF word list, `-` separated | 3-8 words |
| Hex 32 / 64 / 128 | cryptographic random bytes | fixed |

## Passphrase word list

`words.js` holds the EFF short word list for random passphrases
(<https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases>,
CC-BY-3.0 — attribution retained in the file header and shown in the UI), taken
verbatim from npm `diceware-wordlist-en-eff@1.0.1` apart from the 4 hyphenated
entries (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`), which are ambiguous to
type. 7,772 words, so each draw carries 12.924 bits; the bit counts in the UI
are derived from the array length at runtime and floored, never hardcoded.
Words are picked with rejection sampling over the pooled CSPRNG words, so no
word is favoured by a modulo bias.

## URL and storage contract

* `?length=N` (8-256, default 18) and `?words=N` (3-8, default 6); out-of-range
  or non-numeric values fall back to the defaults. Query string wins over
  `localStorage`.
* Both values persist as `password-generator:length` and
  `password-generator:words`, and are echoed back into the URL with
  `history.replaceState()`, so a page can be shared without extra history
  entries.
* `Space` regenerates everything, `R` regenerates the parameter-driven rows
  (the three character sets plus the passphrase) and leaves the fixed hex values.

## Files

* `index.html` — markup, plus the inline pre-paint theme picker.
* `styles.css` — themes as `data-theme` custom-property sets.
* `app.js` — generation, entropy labels, clipboard.
* `words.js` — the passphrase word list (generated; see its header comment).

## Hosting

There is no build step and no server-side code: the directory can be served by
any static file server. `crypto.getRandomValues()` and the Clipboard API both
require a secure context, so serve it over HTTPS (or from `localhost`).

## Credits

The passphrase word list in `words.js` is the EFF short word list for random
passphrases, licensed CC-BY-3.0. The rest of the project is provided under the
terms of the MIT licence (see `LICENSE`).