'use strict';
// QR-code maken zonder pakketten: bytemodus, foutcorrectie L, versie 1 tot 6 (genoeg voor een korte link).
const EXP = new Array(512), LOG = new Array(256);
(function () { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 256) x ^= 0x11d; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
function rsGenerator(n) { let p = [1]; for (let i = 0; i < n; i++) { const q = new Array(p.length + 1).fill(0); for (let j = 0; j < p.length; j++) { q[j] ^= p[j]; q[j + 1] ^= mul(p[j], EXP[i]); } p = q; } return p; }
function rsRest(data, n) { const g = rsGenerator(n), r = new Array(n).fill(0); for (const d of data) { const f = d ^ r.shift(); r.push(0); if (f) for (let i = 0; i < n; i++) r[i] ^= mul(g[i + 1], f); } return r; }
// versie: [datawoorden per blok, aantal blokken, ec-woorden per blok, uitlijnpatroon]
const VERS = { 1: [19, 1, 7, []], 2: [34, 1, 10, [6, 18]], 3: [55, 1, 15, [6, 22]], 4: [80, 1, 20, [6, 26]], 5: [108, 1, 26, [6, 30]], 6: [68, 2, 18, [6, 34]] };
const CAP = { 1: 17, 2: 32, 3: 53, 4: 78, 5: 106, 6: 134 };
function bch(v, poly, bits) { let d = v << bits; const len = (x) => 32 - Math.clz32(x); while (len(d) >= len(poly)) d ^= poly << (len(d) - len(poly)); return (v << bits) | d; }
function maakQr(tekst) {
  const bytes = typeof Buffer !== 'undefined' ? Buffer.from(tekst, 'utf8') : new TextEncoder().encode(tekst);
  let ver = 0; for (let v = 1; v <= 6; v++) if (bytes.length <= CAP[v]) { ver = v; break; }
  if (!ver) throw new Error('Tekst te lang voor de QR-code.');
  const [dpb, nb, ecw, align] = VERS[ver], totaal = dpb * nb;
  const bits = []; const put = (v, n) => { for (let i = n - 1; i >= 0; i--) bits.push((v >> i) & 1); };
  put(4, 4); put(bytes.length, 8); for (const b of bytes) put(b, 8);
  put(0, Math.min(4, totaal * 8 - bits.length)); while (bits.length % 8) bits.push(0);
  const data = []; for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
  for (let pad = 0xec; data.length < totaal; pad ^= 0xec ^ 0x11) data.push(pad);
  const blokken = []; for (let b = 0; b < nb; b++) blokken.push(data.slice(b * dpb, (b + 1) * dpb));
  const ecs = blokken.map((b) => rsRest(b, ecw));
  const out = []; for (let i = 0; i < dpb; i++) for (const b of blokken) out.push(b[i]);
  for (let i = 0; i < ecw; i++) for (const e of ecs) out.push(e[i]);
  const stroom = []; for (const w of out) for (let i = 7; i >= 0; i--) stroom.push((w >> i) & 1);
  if (ver >= 2) for (let i = 0; i < 7; i++) stroom.push(0);
  const N = 17 + 4 * ver, M = Array.from({ length: N }, () => new Array(N).fill(null));
  const set = (r, c, v) => { if (r >= 0 && c >= 0 && r < N && c < N) M[r][c] = v; };
  const zoek = (r, c) => { for (let i = -1; i <= 7; i++) for (let j = -1; j <= 7; j++) { const x = (i >= 0 && i <= 6 && (j === 0 || j === 6)) || (j >= 0 && j <= 6 && (i === 0 || i === 6)) || (i >= 2 && i <= 4 && j >= 2 && j <= 4); set(r + i, c + j, x ? 1 : 0); } };
  zoek(0, 0); zoek(0, N - 7); zoek(N - 7, 0);
  for (let i = 8; i < N - 8; i++) { set(6, i, i % 2 ? 0 : 1); set(i, 6, i % 2 ? 0 : 1); }
  for (const r of align) for (const c of align) { if (M[r][c] !== null) continue; for (let i = -2; i <= 2; i++) for (let j = -2; j <= 2; j++) set(r + i, c + j, Math.max(Math.abs(i), Math.abs(j)) !== 1 ? 1 : 0); }
  const vast = M.map((r) => r.map((v) => v !== null));
  for (let i = 0; i < 9; i++) { if (M[8][i] === null) { M[8][i] = 0; vast[8][i] = true; } if (M[i][8] === null) { M[i][8] = 0; vast[i][8] = true; } }
  for (let i = 0; i < 8; i++) { if (M[8][N - 1 - i] === null) { M[8][N - 1 - i] = 0; vast[8][N - 1 - i] = true; } if (M[N - 1 - i][8] === null) { M[N - 1 - i][8] = 0; vast[N - 1 - i][8] = true; } }
  M[N - 8][8] = 1;
  // gegevens plaatsen, in zigzag van rechtsonder
  let k = 0, op = true;
  for (let c = N - 1; c > 0; c -= 2) { if (c === 6) c--; for (let t = 0; t < N; t++) { const r = op ? N - 1 - t : t; for (let d = 0; d < 2; d++) { const cc = c - d; if (!vast[r][cc]) { M[r][cc] = k < stroom.length ? stroom[k] : 0; k++; } } } op = !op; }
  // masker kiezen met de laagste straf
  const maskers = [(r, c) => (r + c) % 2 === 0, (r) => r % 2 === 0, (r, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0, (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0, (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0, (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0];
  const maakMatrix = (m) => {
    const X = M.map((row) => row.slice());
    for (let r = 0; r < N; r++) for (let c = 0; c < N; c++) if (!vast[r][c] && maskers[m](r, c)) X[r][c] ^= 1;
    const f = bch((1 << 3) | m, 0x537, 10) ^ 0x5412; // niveau L = 01
    const fb = (i) => (f >> i) & 1;
    for (let i = 0; i <= 5; i++) X[i][8] = fb(i); X[7][8] = fb(6); X[8][8] = fb(7); X[8][7] = fb(8); for (let i = 9; i < 15; i++) X[8][14 - i] = fb(i);
    for (let i = 0; i < 8; i++) X[8][N - 1 - i] = fb(i); for (let i = 8; i < 15; i++) X[N - 15 + i][8] = fb(i);
    X[N - 8][8] = 1; return X;
  };
  const straf = (X) => {
    let s = 0;
    for (let a = 0; a < 2; a++) for (let i = 0; i < N; i++) { let run = 1; for (let j = 1; j < N; j++) { const p = a ? X[j][i] : X[i][j], q = a ? X[j - 1][i] : X[i][j - 1]; if (p === q) { run++; if (run === 5) s += 3; else if (run > 5) s++; } else run = 1; } }
    for (let r = 0; r < N - 1; r++) for (let c = 0; c < N - 1; c++) if (X[r][c] === X[r][c + 1] && X[r][c] === X[r + 1][c] && X[r][c] === X[r + 1][c + 1]) s += 3;
    let donker = 0; for (const row of X) for (const v of row) donker += v; s += Math.floor(Math.abs((donker * 100) / (N * N) - 50) / 5) * 10;
    return s;
  };
  let beste = null, bs = Infinity; for (let m = 0; m < 8; m++) { const X = maakMatrix(m), s = straf(X); if (s < bs) { bs = s; beste = X; } }
  return beste;
}
// als svg-tekst met rustrand van vier vakjes
function qrSvg(tekst) {
  const X = maakQr(tekst), N = X.length, rand = 4; let d = '';
  for (let r = 0; r < N; r++) for (let c = 0; c < N; c++) if (X[r][c]) d += 'M' + (c + rand) + ' ' + (r + rand) + 'h1v1h-1z';
  const n = N + 2 * rand;
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + n + ' ' + n + '" shape-rendering="crispEdges"><rect width="' + n + '" height="' + n + '" fill="#fff"/><path d="' + d + '" fill="#000"/></svg>';
}
if (typeof module !== 'undefined') module.exports = { maakQr, qrSvg };
