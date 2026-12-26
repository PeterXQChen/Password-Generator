# Password-Generator

Static, dependency-free password generator: seven values in one card, every one
of them drawn from `crypto.getRandomValues()`. No build step, no dependencies,
no server-side code, and no network call at runtime — nothing you generate ever
leaves the browser.

Every draw uses rejection sampling rather than a plain modulo, so no character,
byte or word is more likely than its neighbours. Random 32-bit words come from a
pooled buffer, which keeps a 256-character password at one CSPRNG call instead
of 256. Hex conversion and entropy labels are precomputed, redundant DOM writes
are skipped, and output animations are batched into one animation frame per
update. Startup also updates the share URL only once.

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

## Controls and shortcuts

* The length slider and the number box are two views of one value; typing is
  synced live once the entry is valid, and re-clamped on blur, so a half-typed
  number is never rewritten mid-keystroke.
* The word-count buttons (3-8) drive the passphrase row only. Clicking the
  active count still redraws the phrase.
* `Space` regenerates everything, `R` regenerates the parameter-driven rows
  (the three character sets plus the passphrase) and leaves the fixed hex
  values. Both are ignored while an input, textarea, select or button has focus,
  so normal typing and `Tab`/`Enter` keep working.
* Copy buttons use the async Clipboard API in a secure context and fall back to
  a hidden textarea plus `execCommand('copy')` otherwise, so copying never fails
  silently on plain HTTP or an older browser. A toast reports the character
  count, or how to copy manually if the browser refused.
* Every row shows its strength, e.g. `18 chars · ~107 bits`. Hex rows report
  their fixed byte count; the passphrase row reports the character count it
  actually drew, and its bit total is floored so the label never overstates.

## URL and storage contract

* `?length=N` (8-256, default 18) and `?words=N` (3-8, default 6); out-of-range
  or non-numeric values fall back to the defaults. Query string wins over
  `localStorage`.
* Both values persist as `password-generator:length` and
  `password-generator:words`, and are echoed back into the URL with
  `history.replaceState()`, so a page can be shared without extra history
  entries.
* The theme choice persists as `password-generator:theme`. All three keys fail
  quietly when storage is blocked (private mode), the page just uses defaults.

## Themes

* Nine swatches — amber, light, ocean, grape, terra, mint, rose, slate, sand.
  Each one is a `html[data-theme='…']` block of custom properties in
  `styles.css`; components read the variables and never hardcode a colour.
* Until a swatch is clicked the page follows `prefers-color-scheme` (light →
  `light`, anything else → `amber`) and keeps following it when the OS changes.
  A click pins that theme for good.
* A short inline script in `<head>` applies the same rule before the first
  paint, so a reload never flashes the wrong theme.

## Icons

`favicon.svg` for SVG-capable browsers, `favicon.ico` as the alternate (16, 32
and 48 px entries, each a PNG payload), and `apple-touch-icon.png` at 180×180.
The mark is the same keyhole glyph in all three.

## Accessibility

Generated values are `<output>` elements exposed as read-only textboxes with
labels and `tabindex`, so they can be focused and copied by keyboard. Swatches
and word-count buttons report `aria-pressed`, decorative SVGs are
`aria-hidden`, and `prefers-reduced-motion: reduce` drops the animations.

## Files

* `index.html` — markup, plus the inline pre-paint theme picker.
* `styles.css` — themes as `html[data-theme]` custom-property sets.
* `app.js` — generation, entropy labels, clipboard, themes.
* `words.js` — the passphrase word list (generated; see its header comment).
* `favicon.svg`, `favicon.ico`, `apple-touch-icon.png` — icons.
* `LICENSE` — MIT for the code; `words.js` carries its own CC-BY-3.0 notice.

## Running it locally

Any static file server works, for example:

```sh
cd pw.peterchen.com
python3 -m http.server 8000   # or: npx serve
```

Then open <http://localhost:8000>. `localhost` counts as a secure context, so
both `crypto.getRandomValues()` and the Clipboard API work there; over a plain
LAN IP the generator still works and copying uses the fallback path.

## Serving it in production

The site at <https://pw.peterchen.com> is just this directory behind nginx.
Three settings matter, and all are per-vhost so other sites on the box are
unaffected:

```nginx
http2 on;

gzip on;
gzip_vary on;
gzip_min_length 1024;
gzip_comp_level 6;
gzip_types text/plain text/css application/javascript application/json image/svg+xml;

location ~* \.(?:js|css|svg|webp|png|jpe?g|ico|woff2?)$ {
    add_header X-Frame-Options "SAMEORIGIN";
    add_header X-Content-Type-Options "nosniff";
    add_header Cache-Control "public, max-age=86400, must-revalidate";
    access_log off;
    try_files $uri =404;
}
```

* HTTP/2 lets the four assets multiplex over one connection instead of four
  round trips.
* `words.js` is 67 KB raw and 26 KB deflated; without `gzip_types` nginx
  compresses `text/html` only and it goes over the wire plain.
* The files are not hash-versioned, so the cache header asks for revalidation
  rather than `immutable`: repeat visits cost a 304 and no body, and an edit is
  live immediately. `add_header` does not inherit into a `location`, which is
  why the security headers are repeated inside the block.

## Credits

The passphrase word list in `words.js` is the EFF short word list for random
passphrases, licensed CC-BY-3.0. The rest of the project is provided under the
terms of the MIT licence (see `LICENSE`).