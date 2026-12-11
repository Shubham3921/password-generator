/**
 * Password Generator — script.js
 * Uses crypto.getRandomValues for cryptographically secure randomness.
 * No external dependencies.
 */

'use strict';

// ─── Character Sets ──────────────────────────────────────────────────────────

const CHARS = {
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  numbers:   '0123456789',
  symbols:   '!@#$%^&*()-_=+[]{}|;:,.<>?'
};

// ─── DOM References ──────────────────────────────────────────────────────────

const passwordOutput  = document.getElementById('password-output');
const btnCopy         = document.getElementById('btn-copy');
const btnRegenerate   = document.getElementById('btn-regenerate');
const btnGenerate     = document.getElementById('btn-generate');
const lengthSlider    = document.getElementById('length-slider');
const lengthDisplay   = document.getElementById('length-display');
const optUppercase    = document.getElementById('opt-uppercase');
const optLowercase    = document.getElementById('opt-lowercase');
const optNumbers      = document.getElementById('opt-numbers');
const optSymbols      = document.getElementById('opt-symbols');
const validationMsg   = document.getElementById('validation-msg');
const copyMsg         = document.getElementById('copy-msg');
const strengthText    = document.getElementById('strength-text');
const strengthFill    = document.getElementById('strength-fill');
const strengthBar     = document.querySelector('.strength-bar');

// ─── State ───────────────────────────────────────────────────────────────────

let currentPassword = '';
let copyMsgTimer    = null;

// ─── Helpers ─────────────────────────────────────────────────────────────────

/**
 * Returns a cryptographically secure random integer in [0, max).
 * Uses rejection sampling to avoid modulo bias.
 * @param {number} max
 * @returns {number}
 */
function secureRandom(max) {
  const randomBuffer = new Uint32Array(1);
  const limit = 0x100000000 - (0x100000000 % max);
  let value;
  do {
    crypto.getRandomValues(randomBuffer);
    value = randomBuffer[0];
  } while (value >= limit);
  return value % max;
}

/**
 * Shuffle an array in-place using Fisher-Yates with secure randomness.
 * @param {Array} arr
 * @returns {Array}
 */
function secureShuffleArray(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = secureRandom(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

// ─── Validation ──────────────────────────────────────────────────────────────

/**
 * Returns true when at least one character type is checked.
 * Shows/clears validation message as a side effect.
 */
function validateOptions() {
  const anySelected = optUppercase.checked || optLowercase.checked
                    || optNumbers.checked  || optSymbols.checked;
  if (!anySelected) {
    validationMsg.textContent = 'Select at least one character type.';
    return false;
  }
  validationMsg.textContent = '';
  return true;
}

// ─── Password Generation ─────────────────────────────────────────────────────

/**
 * Build the full character pool from checked options and
 * guarantee at least one character from every selected set.
 * @returns {string} generated password
 */
function generatePassword() {
  const length = parseInt(lengthSlider.value, 10);

  // Build the pool and mandatory characters
  let pool       = '';
  const mandatory = [];

  if (optUppercase.checked) { pool += CHARS.uppercase; mandatory.push(CHARS.uppercase[secureRandom(CHARS.uppercase.length)]); }
  if (optLowercase.checked) { pool += CHARS.lowercase; mandatory.push(CHARS.lowercase[secureRandom(CHARS.lowercase.length)]); }
  if (optNumbers.checked)   { pool += CHARS.numbers;   mandatory.push(CHARS.numbers[secureRandom(CHARS.numbers.length)]); }
  if (optSymbols.checked)   { pool += CHARS.symbols;   mandatory.push(CHARS.symbols[secureRandom(CHARS.symbols.length)]); }

  // Fill remaining positions
  const remaining = length - mandatory.length;
  const fillerChars = [];
  for (let i = 0; i < remaining; i++) {
    fillerChars.push(pool[secureRandom(pool.length)]);
  }

  // Combine and shuffle to avoid predictable positions
  const combined = secureShuffleArray([...mandatory, ...fillerChars]);
  return combined.join('');
}

// ─── Strength Scoring ────────────────────────────────────────────────────────

/**
 * Score password strength on a 0–4 scale.
 * @param {string} password
 * @param {number} length
 * @returns {{ score: number, label: string, cssClass: string }}
 */
function scoreStrength(password, length) {
  if (!password) return { score: 0, label: '—', cssClass: '' };

  let score = 0;

  // Length contribution
  if (length >= 8)  score++;
  if (length >= 16) score++;
  if (length >= 24) score++;

  // Character variety contribution
  const typesUsed = [
    /[A-Z]/.test(password),
    /[a-z]/.test(password),
    /[0-9]/.test(password),
    /[^A-Za-z0-9]/.test(password)
  ].filter(Boolean).length;

  if (typesUsed >= 2) score++;
  if (typesUsed >= 3) score++;

  // Cap at 4
  score = Math.min(score, 4);

  const levels = [
    { score: 1, label: 'Weak',   cssClass: 'weak'   },
    { score: 2, label: 'Fair',   cssClass: 'fair'   },
    { score: 3, label: 'Good',   cssClass: 'good'   },
    { score: 4, label: 'Strong', cssClass: 'strong' }
  ];

  const level = levels[score - 1] || { label: 'Weak', cssClass: 'weak' };
  return { score, label: level.label, cssClass: level.cssClass };
}

/**
 * Update the strength bar and badge UI.
 */
function updateStrengthUI(password) {
  const length = parseInt(lengthSlider.value, 10);
  const { score, label, cssClass } = scoreStrength(password, length);

  // Reset classes
  strengthText.className = 'strength-badge';
  strengthFill.className = 'strength-fill';
  strengthBar.setAttribute('aria-valuenow', score);

  if (!password) {
    strengthText.textContent = '—';
    strengthFill.style.width = '0%';
    return;
  }

  strengthText.textContent = label;
  strengthFill.style.width  = `${(score / 4) * 100}%`;

  if (cssClass) {
    strengthText.classList.add(cssClass);
    strengthFill.classList.add(cssClass);
  }
}

// ─── Clipboard ───────────────────────────────────────────────────────────────

async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Fallback for environments without clipboard API
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      return true;
    } catch {
      return false;
    }
  }
}

function showCopyFeedback(success) {
  if (copyMsgTimer) clearTimeout(copyMsgTimer);

  if (success) {
    copyMsg.textContent = '✓ Copied to clipboard!';
    btnCopy.classList.add('copied');
  } else {
    copyMsg.textContent = '✗ Copy failed — try manually.';
    copyMsg.style.color = 'var(--danger)';
  }

  copyMsg.classList.add('visible');

  copyMsgTimer = setTimeout(() => {
    copyMsg.classList.remove('visible');
    btnCopy.classList.remove('copied');
    copyMsg.style.color = '';
  }, 2500);
}

// ─── UI Update ───────────────────────────────────────────────────────────────

function displayPassword(password) {
  currentPassword = password;
  passwordOutput.textContent = password;
  passwordOutput.classList.remove('placeholder');
  btnCopy.disabled       = false;
  btnRegenerate.disabled = false;
  updateStrengthUI(password);
}

function resetToPlaceholder() {
  currentPassword = '';
  passwordOutput.textContent = 'Click Generate';
  passwordOutput.classList.add('placeholder');
  btnCopy.disabled       = true;
  btnRegenerate.disabled = true;
  updateStrengthUI('');
}

// ─── Slider Progress Fill ────────────────────────────────────────────────────

function updateSliderTrack() {
  const slider = lengthSlider;
  const min = parseInt(slider.min, 10);
  const max = parseInt(slider.max, 10);
  const val = parseInt(slider.value, 10);
  const pct = ((val - min) / (max - min)) * 100;
  slider.style.background = `linear-gradient(to right, var(--accent) ${pct}%, var(--surface-2) ${pct}%)`;
  slider.setAttribute('aria-valuenow', val);
}

// ─── Event Handlers ──────────────────────────────────────────────────────────

btnGenerate.addEventListener('click', () => {
  if (!validateOptions()) return;
  const password = generatePassword();
  displayPassword(password);
});

btnRegenerate.addEventListener('click', () => {
  if (!validateOptions()) return;
  const password = generatePassword();
  displayPassword(password);
});

btnCopy.addEventListener('click', async () => {
  if (!currentPassword) return;
  const success = await copyToClipboard(currentPassword);
  showCopyFeedback(success);
});

lengthSlider.addEventListener('input', () => {
  lengthDisplay.textContent = lengthSlider.value;
  updateSliderTrack();
  // Live-update strength when slider changes if password exists
  if (currentPassword) updateStrengthUI(currentPassword);
});

// Re-validate when any checkbox changes, clear stale password if invalid
[optUppercase, optLowercase, optNumbers, optSymbols].forEach(cb => {
  cb.addEventListener('change', () => {
    const valid = validateOptions();
    if (!valid && currentPassword) resetToPlaceholder();
  });
});

// ─── Init ────────────────────────────────────────────────────────────────────

(function init() {
  lengthDisplay.textContent = lengthSlider.value;
  passwordOutput.classList.add('placeholder');
  updateSliderTrack();
})();
