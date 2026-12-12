/* Password Generator — dependency-free, entirely client-side.
 *
 * Every value comes from crypto.getRandomValues(), and every draw uses
 * rejection sampling instead of a plain modulo so no character, byte or word
 * is more likely than its neighbours. The passphrase row draws from a word
 * list rather than a character set, so it has its own word-count control.
 */
(function () {
	'use strict';

	var DEFAULT_LENGTH = 18;
	var MIN_LENGTH = 8;
	var MAX_LENGTH = 256;
	var STORAGE_KEY = 'password-generator:length';
	var THEME_STORAGE_KEY = 'password-generator:theme';
	var THEMES = ['amber', 'light', 'ocean', 'grape', 'terra', 'mint', 'rose', 'slate', 'sand'];
	var LIGHT_SCHEME_QUERY = '(prefers-color-scheme: light)';

	/* Character sets for the three length-driven rows. */
	var SETS = {
		alphaNumericAmbiguous: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz{}[]()/\\\'"`~,;:.<>',
		alphaNumericSymbols: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!@#$%^&*()_-+=',
		alphaNumeric: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
	};

	/* Fixed-length rows; the values are byte counts. */
	var HEX = { hex32: 16, hex64: 32, hex128: 64 };

	/* Passphrase word list, served by words.js. Word count is independent of the
	   character-length slider. */
	var WORDS = window.PASSPHRASE_WORDS || [];
	var WORDS_KEY = 'passphrase';
	var WORD_SEPARATOR = '-';
	var DEFAULT_WORDS = 6;
	var MIN_WORDS = 3;
	var MAX_WORDS = 8;
	var WORD_STORAGE_KEY = 'password-generator:words';

	var LENGTH_KEYS = ['alphaNumericAmbiguous', 'alphaNumericSymbols', 'alphaNumeric'];
	var ALL_KEYS = LENGTH_KEYS.concat(['hex32', 'hex64', 'hex128', WORDS_KEY]);

	if (!window.crypto || !window.crypto.getRandomValues) {
		document.getElementById('length-meta').textContent =
			'crypto.getRandomValues() is unavailable in this browser.';
		return;
	}

	/* ---------------------------------------------------------------- crypto */

	/* Random 32-bit words are read from a pooled buffer, so generating a long
	   password costs one getRandomValues() call instead of one per character. */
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

	/* Uniform integer in [0, max) for max <= 256: values >= limit are discarded
	   so every outcome keeps exactly the same probability. */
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

	/* Same idea for ranges wider than one byte (the word list): the rejection
	   happens on the tail of the 32-bit range instead of the byte range. */
	function randomListIndex(max) {
		var limit = 0x100000000 - (0x100000000 % max);
		var value;
		do {
			value = randomWord();
		} while (value >= limit);
		return value % max;
	}

	function generatePassphrase(count) {
		var out = new Array(count);
		for (var i = 0; i < count; i++) {
			out[i] = WORDS[randomListIndex(WORDS.length)];
		}
		return out.join(WORD_SEPARATOR);
	}

	/* ----------------------------------------------------------------- state */

	function clampLength(value) {
		var n = parseInt(value, 10);
		if (isNaN(n)) { return DEFAULT_LENGTH; }
		return Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, n));
	}

	/* The query string wins over localStorage. */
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

	function clampWords(value) {
		var n = parseInt(value, 10);
		if (isNaN(n)) { return DEFAULT_WORDS; }
		return Math.min(MAX_WORDS, Math.max(MIN_WORDS, n));
	}

	/* Same rule as the length. */
	function initialWords() {
		var fromQuery = new URLSearchParams(window.location.search).get('words');
		if (fromQuery !== null && String(fromQuery).trim() !== '') {
			return clampWords(fromQuery);
		}
		try {
			var stored = window.localStorage.getItem(WORD_STORAGE_KEY);
			if (stored !== null) { return clampWords(stored); }
		} catch (e) { /* private mode: ignore */ }
		return DEFAULT_WORDS;
	}

	var wordCount = initialWords();

	/* Echo the current settings into the URL so a page can be shared, without
	   adding history entries or re-requesting anything. */
	function shareUrl() {
		if (!window.history || !window.history.replaceState) { return; }
		window.history.replaceState(
			null, '',
			window.location.pathname + '?length=' + length + '&words=' + wordCount
		);
	}

	function rememberLength() {
		try { window.localStorage.setItem(STORAGE_KEY, String(length)); } catch (e) { /* ignore */ }
		shareUrl();
	}

	function rememberWords() {
		try { window.localStorage.setItem(WORD_STORAGE_KEY, String(wordCount)); } catch (e) { /* ignore */ }
		shareUrl();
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
	var wordCountGroup = document.getElementById('word-count');
	var wordCountButtons = Array.prototype.slice.call(
		document.querySelectorAll('#word-count .wordcount__btn')
	);
	var toast = document.getElementById('toast');

	/* Entropy per word comes from the list actually loaded, never a literal, so
	   trimming or extending words.js cannot make the label lie. */
	var BITS_PER_WORD = WORDS.length ? Math.log(WORDS.length) / Math.LN2 : 0;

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
			/* HEX[key] is a byte count: two characters and eight bits of entropy per
			   byte. These rows ignore the length control. */
			entropyFields[key].textContent = (HEX[key] * 2) + ' chars · ' + (HEX[key] * 8) + ' bits';
		});
		if (WORDS.length) {
			/* Floored, so the label never overstates strength. The character count is
			   whatever the drawn words add up to, so it is measured not predicted. */
			var chars = outputs[WORDS_KEY].textContent.length;
			entropyFields[WORDS_KEY].textContent = wordCount + ' words \u00b7 ' +
				Math.floor(wordCount * BITS_PER_WORD) + ' bits' +
				(chars ? ' \u00b7 ' + chars + ' chars' : '');
		}
		lengthMeta.textContent = length + ' chars · ~' +
			entropyBits(SETS.alphaNumericSymbols.length, length) + ' bits';
	}

	function renderWordCountControls() {
		wordCountButtons.forEach(function (button) {
			var active = Number(button.dataset.words) === wordCount;
			button.classList.toggle('is-active', active);
			button.setAttribute('aria-pressed', active ? 'true' : 'false');
		});
	}

	function renderPassphrase() {
		if (!WORDS.length) { return; }
		setOutput(WORDS_KEY, generatePassphrase(wordCount));
		renderEntropy();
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
		renderPassphrase();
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

	/* Clicking the active count is a redraw: the phrase is replaced either way. */
	wordCountButtons.forEach(function (button) {
		button.addEventListener('click', function () {
			var next = clampWords(button.dataset.words);
			wordCount = next;
			renderWordCountControls();
			renderPassphrase();
			rememberWords();
		});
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
		/* Live-sync while typing, but only once the value is valid, so a half-typed
		   number is not clamped mid-keystroke. */
		var n = Number(numberInput.value);
		if (numberInput.value !== '' && n >= MIN_LENGTH) { onLengthChanged(n); }
	});
	numberInput.addEventListener('blur', function () { renderLengthControls(); });

	/* Space regenerates everything, R regenerates the parameter-driven rows.
	   Both are ignored while a form control or button has the focus. */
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
			renderPassphrase();
			showToast('Regenerated');
		}
	});

	/* ---------------------------------------------------------------- themes */

	var themeButtons = Array.prototype.slice.call(document.querySelectorAll('.theme-swatch'));

	function storedTheme() {
		try { return window.localStorage.getItem(THEME_STORAGE_KEY); } catch (e) { return null; }
	}

	/* While nothing is stored, the OS colour scheme decides. */
	function systemTheme() {
		return window.matchMedia && window.matchMedia(LIGHT_SCHEME_QUERY).matches ? 'light' : 'amber';
	}

	function currentTheme() {
		var stored = storedTheme();
		if (THEMES.indexOf(stored) !== -1) { return stored; }
		var attr = document.documentElement.getAttribute('data-theme');
		if (THEMES.indexOf(attr) !== -1) { return attr; }
		return systemTheme();
	}

	/* True while the user has not picked a theme, i.e. the OS still decides. */
	function followingSystem() {
		return THEMES.indexOf(storedTheme()) === -1;
	}

	function applyTheme(theme, remember) {
		document.documentElement.setAttribute('data-theme', theme);
		themeButtons.forEach(function (button) {
			var active = button.dataset.theme === theme;
			button.classList.toggle('is-active', active);
			button.setAttribute('aria-pressed', active ? 'true' : 'false');
		});
		if (remember) {
			try { window.localStorage.setItem(THEME_STORAGE_KEY, theme); } catch (e) { /* ignore */ }
		}
	}

	themeButtons.forEach(function (button) {
		button.addEventListener('click', function () {
			applyTheme(button.dataset.theme, true);
		});
	});

	applyTheme(currentTheme(), false);

	/* Keep tracking the OS light/dark setting until a swatch is clicked; after a
	   theme is stored that choice wins for good. */
	if (window.matchMedia) {
		var lightScheme = window.matchMedia(LIGHT_SCHEME_QUERY);
		var onSchemeChange = function () {
			if (followingSystem()) { applyTheme(systemTheme(), false); }
		};
		if (lightScheme.addEventListener) { lightScheme.addEventListener('change', onSchemeChange); }
		else if (lightScheme.addListener) { lightScheme.addListener(onSchemeChange); }
	}

	/* ----------------------------------------------------------------- boot */

	if (WORDS.length) {
		document.getElementById('passphrase-set').textContent =
			'EFF word list \u00b7 ' + WORDS.length.toLocaleString('en-US') + ' words \u00b7 ' +
			BITS_PER_WORD.toFixed(1) + ' bits each \u00b7 lowercase, hyphenated';
	} else {
		outputs[WORDS_KEY].textContent = 'Word list unavailable (words.js failed to load).';
		wordCountGroup.hidden = true;
	}

	renderLengthControls();
	renderWordCountControls();
	rememberLength();
	rememberWords();
	generateAll();
}());
