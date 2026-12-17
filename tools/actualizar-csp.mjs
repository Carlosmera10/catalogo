// Recalcula las huellas SHA-256 de los <script> en línea de index.html y las escribe
// en la política de seguridad (CSP) de la etiqueta <meta>.
// Úsalo cada vez que cambies el código del <script>:   node tools/actualizar-csp.mjs
// Con --comprobar solo avisa (sale con error) si la huella no coincide; no modifica nada.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const file = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'index.html');
const check = process.argv.includes('--comprobar');

function scriptHashes(html) {
  // Solo los <script> sin src (los que van escritos dentro de la página)
  html = html.replace(/<!--[\s\S]*?-->/g, ''); // los comentarios no cuentan
  return [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)]
    .map(m => `'sha256-${crypto.createHash('sha256').update(m[1], 'utf8').digest('base64')}'`);
}

const html = fs.readFileSync(file, 'utf8');
const hashes = scriptHashes(html);
const re = /(<meta http-equiv="Content-Security-Policy" content="[^"]*?script-src )([^;"]*)/;
const m = html.match(re);
if (!m) { console.error('❌ No encuentro la CSP con script-src en index.html'); process.exit(1); }
const want = hashes.join(' ');
if (m[2].trim() === want) { console.log(`✅ La CSP ya está al día (${hashes.length} script: ${want})`); process.exit(0); }
if (check) { console.error(`❌ La huella de la CSP no coincide con el script.\n   Tiene: ${m[2]}\n   Debe:  ${want}\n   Ejecuta: node tools/actualizar-csp.mjs`); process.exit(1); }
fs.writeFileSync(file, html.replace(re, `$1${want}`));
console.log(`✏️  CSP actualizada: script-src ${want}`);
