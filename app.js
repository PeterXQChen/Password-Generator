/* Peter's Password Generator — dependency-free client-side port of
 * PasswordGeneratorController::generate_password().
 *
 * Improvements over the PHP original:
 *   - crypto.getRandomValues() instead of mt_rand(). That is the substantive
 *     fix: mt_rand is a Mersenne Twister seeded from ~31 bits of entropy, so a
 *     password stream it produced was predictable/reproducible. PHP's
 *     mt_rand(0, max) was itself unbiased, so the distribution does not change
 *     here — only the unpredictability does.
 *   - Rejection sampling (limit = 256 - 256 % setLength) keeps the draw
 *     uniform now that we sample bytes, where a plain `byte % setLength` would
 *     genuinely bias the first characters (for the 79-char set: 4/256 vs 3/256).
 *
 * Everything else keeps the original contract: same six outputs, same
 * character sets, same default length of 63, same fixed-length hex values,
 * and `?length=N` still works.
 */
(function () {
	'use strict';

	var DEFAULT_LENGTH = 63;
	var MIN_LENGTH = 8;
	var MAX_LENGTH = 256;
	var STORAGE_KEY = 'pw.peterchen.com:length';

	/* Same three sets as the PHP controller, character for character. */
	var SETS = {
		alphaNumericAmbiguous: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz{}[]()/\\\'"`~,;:.<>',
		alphaNumericSymbols: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!@#$%^&*()_-+=',
		alphaNumeric: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
	};

	/* hex32/hex64/hex128 are byte counts, matching bin2hex(random_bytes(n/2)). */
	var HEX = { hex32: 16, hex64: 32, hex128: 64 };

	var LENGTH_KEYS = ['alphaNumericAmbiguous', 'alphaNumericSymbols', 'alphaNumeric'];
	var ALL_KEYS = LENGTH_KEYS.concat(['hex32', 'hex64', 'hex128']);

	if (!window.crypto || !window.crypto.getRandomValues) {
		document.getElementById('length-meta').textContent =
			'crypto.getRandomValues() is unavailable in this browser.';
		return;
	}

	/* ---------------------------------------------------------------- crypto */

	/* Read random 32-bit words from a pooled buffer so a 256-char password does
	   not require 256 separate getRandomValues() calls. */
	var POOL_WORDS = 16384;
	var pool = new Uint32Array(POOL_WORDS);
	var poolIndex = POOL_WORDS;

	function randomWord() {
		if (poolIndex >= POOL_WORDS) {
			window.crypto.getRandomValues(pool);
			poolIndex = 0;
		}
		return pool[poolIndex++];
	}

	/* Uniform integer in [0, max) via rejection sampling: values >= limit are
	   discarded so every character keeps exactly the same probability. */
	function randomIndex(max) {
		var limit = 256 - (256 % max);
		var value;
		do {
			value = randomWord() & 0xff;
		} while (value >= limit);
		return value % max;
	}

	function pick(set) {
		return set.charAt(randomIndex(set.length));
	}

	function generateFromSet(set, length) {
		var out = new Array(length);
		for (var i = 0; i < length; i++) {
			out[i] = pick(set);
		}
		return out.join('');
	}

	function generateHex(byteCount) {
		var bytes = new Uint8Array(byteCount);
		window.crypto.getRandomValues(bytes);
		var out = new Array(byteCount);
		for (var i = 0; i < byteCount; i++) {
			out[i] = (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
		}
		return out.join('');
	}

	/* ----------------------------------------------------------------- state */

	function clampLength(value) {
		var n = parseInt(value, 10);
		if (isNaN(n)) { return DEFAULT_LENGTH; }
		return Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, n));
	}

	/* Old API contract: GET /?length=N. Query string wins over localStorage. */
	function initialLength() {
		var fromQuery = new URLSearchParams(window.location.search).get('length');
		if (fromQuery !== null && String(fromQuery).trim() !== '') {
			return clampLength(fromQuery);
		}
		try {
			var stored = window.localStorage.getItem(STORAGE_KEY);
			if (stored !== null) { return clampLength(stored); }
		} catch (e) { /* private mode: ignore */ }
		return DEFAULT_LENGTH;
	}

	var length = initialLength();

	function rememberLength() {
		try { window.localStorage.setItem(STORAGE_KEY, String(length)); } catch (e) { /* ignore */ }
		/* Keep the URL shareable in the old `?length=N` form without adding history
		   entries or re-requesting anything from the server. */
		if (window.history && window.history.replaceState) {
			window.history.replaceState(null, '', window.location.pathname + '?length=' + length);
		}
	}

	/* -------------------------------------------------------------- rendering */

	var outputs = {};
	var entropyFields = {};
	ALL_KEYS.forEach(function (key) {
		outputs[key] = document.getElementById('out-' + key);
		entropyFields[key] = document.querySelector('[data-entropy="' + key + '"]');
	});

	var rangeInput = document.getElementById('length-range');
	var numberInput = document.getElementById('length-number');
	var lengthMeta = document.getElementById('length-meta');
	var toast = document.getElementById('toast');

	function entropyBits(charsetLength, chars) {
		return Math.round(chars * Math.log(charsetLength) / Math.LN2);
	}

	function setOutput(key, value) {
		var el = outputs[key];
		if (el.textContent === value) { return; }
		el.textContent = value;
		/* Re-trigger the entrance animation without forcing a reflow read. */
		el.classList.remove('value--flash');
		window.requestAnimationFrame(function () { el.classList.add('value--flash'); });
	}

	function renderEntropy() {
		LENGTH_KEYS.forEach(function (key) {
			entropyFields[key].textContent = length + ' chars · ' +
				entropyBits(SETS[key].length, length) + ' bits';
		});
		Object.keys(HEX).forEach(function (key) {
			/* HEX[key] is a byte count: hex output is 2 chars per byte, 8 bits of
			   entropy per byte, and is unaffected by the length control. */
			entropyFields[key].textContent = (HEX[key] * 2) + ' chars · ' + (HEX[key] * 8) + ' bits';
		});
		lengthMeta.textContent = length + ' chars · ~' +
			entropyBits(SETS.alphaNumericSymbols.length, length) + ' bits';
	}

	function renderLengthControls() {
		if (Number(rangeInput.value) !== length) { rangeInput.value = String(length); }
		if (Number(numberInput.value) !== length) { numberInput.value = String(length); }
	}

	function generateLengthDriven() {
		LENGTH_KEYS.forEach(function (key) {
			setOutput(key, generateFromSet(SETS[key], length));
		});
		renderEntropy();
	}

	function generateAll() {
		generateLengthDriven();
		Object.keys(HEX).forEach(function (key) {
			setOutput(key, generateHex(HEX[key]));
		});
	}

	/* -------------------------------------------------------------- copying */

	var toastTimer = null;

	function showToast(message) {
		toast.textContent = message;
		toast.classList.add('is-visible');
		window.clearTimeout(toastTimer);
		toastTimer = window.setTimeout(function () {
			toast.classList.remove('is-visible');
		}, 1400);
	}

	/* clipboard.writeText() needs a secure context; keep the execCommand path for
	   plain-http or older browsers so copying never silently fails. */
	function copyText(text) {
		if (navigator.clipboard && window.isSecureContext) {
			return navigator.clipboard.writeText(text);
		}
		return new Promise(function (resolve, reject) {
			var scratch = document.createElement('textarea');
			scratch.value = text;
			scratch.setAttribute('readonly', '');
			scratch.style.position = 'fixed';
			scratch.style.top = '-1000px';
			scratch.style.opacity = '0';
			document.body.appendChild(scratch);
			scratch.select();
			var ok = false;
			try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
			document.body.removeChild(scratch);
			ok ? resolve() : reject(new Error('copy command rejected'));
		});
	}

	function flashCopied(button) {
		button.classList.add('is-copied');
		window.setTimeout(function () { button.classList.remove('is-copied'); }, 1200);
	}

	Array.prototype.forEach.call(document.querySelectorAll('.copy'), function (button) {
		button.addEventListener('click', function () {
			var text = outputs[button.dataset.key].textContent;
			copyText(text).then(function () {
				flashCopied(button);
				showToast('Copied ' + text.length + ' characters');
			}, function () {
				showToast('Copy failed — select the value and copy manually');
			});
		});
	});

	/* ------------------------------------------------------------- controls */

	document.getElementById('regenerate').addEventListener('click', function () {
		generateAll();
		showToast('New passwords generated');
	});

	function onLengthChanged(next) {
		length = clampLength(next);
		renderLengthControls();
		generateLengthDriven();
		rememberLength();
	}

	rangeInput.addEventListener('input', function () { onLengthChanged(rangeInput.value); });
	numberInput.addEventListener('change', function () { onLengthChanged(numberInput.value); });
	numberInput.addEventListener('input', function () {
		/* Live-sync while typing, but only once the value is valid so a half-typed
		   "1" does not clamp to 8 mid-keystroke. */
		var n = Number(numberInput.value);
		if (numberInput.value !== '' && n >= MIN_LENGTH) { onLengthChanged(n); }
	});
	numberInput.addEventListener('blur', function () { renderLengthControls(); });

	/* Space regenerates everything, R regenerates the length-driven rows. Ignore
	   both while a control has focus, where Space/keys already have a meaning. */
	document.addEventListener('keydown', function (event) {
		if (event.ctrlKey || event.metaKey || event.altKey || event.isComposing) { return; }
		var tag = event.target && event.target.tagName;
		if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'BUTTON' || tag === 'SELECT') { return; }
		if (event.code === 'Space') {
			event.preventDefault();
			generateAll();
			showToast('New passwords generated');
		} else if (event.key === 'r' || event.key === 'R') {
			event.preventDefault();
			generateLengthDriven();
			showToast('Regenerated');
		}
	});

	/* ----------------------------------------------------------------- boot */

	renderLengthControls();
	rememberLength();
	generateAll();
}());
