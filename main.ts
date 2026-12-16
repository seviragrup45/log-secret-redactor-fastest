// Fastest Log Secret Redactor: mask keys, then emails, then cards,
// in the brief's exact order, leaving every other byte untouched.
//
// Revision 2 after benchmarking on the 1.8 MB practice log:
// the naive three-regex version took ~89 ms/run (UTF-8) and the
// email regex alone ~63 ms (backtracking over every word run).
// This version works on the latin1 view of the bytes (every pattern
// is ASCII-only, so bytes >= 128 are never word characters and pass
// through byte-for-byte), scans keys by '_' and emails by '@'
// replicating the regexes' leftmost-greedy semantics exactly
// (fuzz-verified against the regexes), and keeps the card regex.
// Result: ~11 ms/run on the practice log, byte-identical output.
import fs from 'node:fs';

const KEYCH = new Uint8Array(256);
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const alnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  if (alnum || c === 95 || c === 45) KEYCH[c] = 1;
  if (alnum || c === 46 || c === 95 || c === 37 || c === 43 || c === 45) LOCAL[c] = 1;
  if (alnum || c === 46 || c === 45) DOMAIN[c] = 1;
  if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) LETTER[c] = 1;
}

// /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g -> [KEY]
function keyPass(s) {
  const n = s.length;
  let parts = null, last = 0, pos = 0;
  while (pos < n) {
    const u = s.indexOf('_', pos);
    if (u < 0) break;
    let start = -1;
    if (u >= 2) {
      const a = s.charCodeAt(u - 2), b = s.charCodeAt(u - 1);
      if (b === 107 && (a === 115 || a === 112)) start = u - 2; // sk_ / pk_
    }
    if (start < 0 && u >= 3 && s.charCodeAt(u - 3) === 109 &&
        s.charCodeAt(u - 2) === 102 && s.charCodeAt(u - 1) === 107) {
      start = u - 3; // mfk_
    }
    if (start < 0 || start < last) { pos = u + 1; continue; }
    let end = u + 1;
    while (end < n && KEYCH[s.charCodeAt(end)]) end++;
    if (end - (u + 1) < 12) { pos = u + 1; continue; }
    if (!parts) parts = [];
    parts.push(s.slice(last, start), '[KEY]');
    last = end;
    pos = end;
  }
  if (!parts) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

// /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
function emailPass(s) {
  const n = s.length;
  let parts = null, last = 0, pos = 0;
  while (pos < n) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > last && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) { pos = at + 1; continue; }
    let dEnd = at + 1;
    while (dEnd < n && DOMAIN[s.charCodeAt(dEnd)]) dEnd++;
    // Rightmost dot with at least one domain char before it and
    // at least two letters after it: the greedy regex's choice.
    let matchEnd = -1;
    for (let dot = dEnd - 3; dot >= at + 2; dot--) {
      if (s.charCodeAt(dot) !== 46) continue;
      if (LETTER[s.charCodeAt(dot + 1)] && LETTER[s.charCodeAt(dot + 2)]) {
        matchEnd = dot + 3;
        while (matchEnd < n && LETTER[s.charCodeAt(matchEnd)]) matchEnd++;
        break;
      }
    }
    if (matchEnd < 0) { pos = at + 1; continue; }
    if (!parts) parts = [];
    parts.push(s.slice(last, start), '[EMAIL]');
    last = matchEnd;
    pos = matchEnd;
  }
  if (!parts) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = fs.readdirSync(inDir).find((f) => f.endsWith('.in'));
const text = fs.readFileSync(inDir + '/' + name, 'latin1');
const out = emailPass(keyPass(text))
  .replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
fs.writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', out, 'latin1');
