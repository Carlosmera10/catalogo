// Prueba automática de seguridad de Catálogo. No necesita instalar nada: solo Node.
// Uso:  node tests/seguridad.mjs
// Comprueba el código (CSP, enlaces, conexiones, almacenamiento, secretos…) y ejecuta
// el bloque SEGURIDAD de index.html con datos maliciosos para ver que los neutraliza.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const html = read('index.html'), sw = read('sw.js'), manifest = read('app.webmanifest');
const noComments = html.replace(/<!--[\s\S]*?-->/g, '');
const scripts = [...noComments.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]);
const js = scripts.join('\n');

let fails = 0, n = 0;
const ok = (cond, msg, extra = '') => { n++; if (cond) console.log('✅ ' + msg); else { fails++; console.log('❌ ' + msg + (extra ? ' → ' + extra : '')); } };
const sec = t => console.log('\n— ' + t);

/* 1. Política de seguridad (CSP) */
sec('Política de seguridad (CSP)');
const cspM = noComments.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/);
ok(!!cspM, 'Hay CSP en <meta>');
const csp = Object.fromEntries((cspM?.[1] || '').split(';').map(s => s.trim()).filter(Boolean).map(d => { const [k, ...v] = d.split(/\s+/); return [k, v]; }));
ok(noComments.indexOf('Content-Security-Policy') < noComments.search(/<script|<style/i), 'La CSP va antes de cualquier script o estilo');
ok(csp['default-src']?.join(' ') === "'none'", "default-src 'none' (todo cerrado salvo lo que se abre)");
const ss = csp['script-src'] || [];
ok(ss.length > 0 && ss.every(x => /^'sha256-[A-Za-z0-9+/=]{44}'$/.test(x)), 'script-src solo admite huellas SHA-256 (ni unsafe-inline, ni eval, ni dominios)', ss.join(' '));
const want = scripts.map(s => `'sha256-${crypto.createHash('sha256').update(s, 'utf8').digest('base64')}'`);
ok(ss.join(' ') === want.join(' '), 'La huella SHA-256 coincide con el script actual (si no: node tools/actualizar-csp.mjs)', `tiene ${ss.join(' ')} · debe ${want.join(' ')}`);
for (const [d, v] of [['connect-src', "'none'"], ['object-src', "'none'"], ['base-uri', "'none'"], ['form-action', "'none'"], ['frame-src', "'none'"], ['font-src', "'none'"], ['media-src', "'none'"]])
  ok(csp[d]?.join(' ') === v, `${d} ${v}`);
for (const [d, v] of [['manifest-src', "'self'"], ['worker-src', "'self'"]]) ok(csp[d]?.join(' ') === v, `${d} ${v}`);
ok(csp['style-src']?.join(' ') === "'unsafe-inline'", "style-src solo estilos escritos en la propia página (sin hojas de estilo de fuera)");
ok(JSON.stringify(csp['img-src']) === JSON.stringify(["'self'", 'data:', 'https:']), "img-src 'self' data: https: (fotos propias y direcciones de imagen que pongas tú)");
ok(!/unsafe-eval|\*/.test(cspM?.[1] || ''), 'Sin unsafe-eval ni comodines *');
ok(/<meta name="referrer" content="no-referrer">/.test(html), 'No se envía la dirección de la app a otros sitios (referrer)');

/* 2. Código peligroso */
sec('Código peligroso e inyección (XSS)');
ok(scripts.length === 1, 'Un único script, escrito dentro de la página');
ok(!/<script[^>]*\bsrc=/i.test(noComments), 'No se carga ningún script externo');
ok(!/<link(?![^>]*href="(app\.webmanifest|icon-[\w-]+\.png)")/i.test(noComments), 'Los <link> solo apuntan a archivos propios');
const handlers = [...noComments.matchAll(/<[a-z][^>]*\son[a-z]+\s*=/gi)].map(m => m[0].slice(0, 60));
ok(handlers.length === 0, 'Sin atributos onclick/onerror… en el HTML ni en las plantillas', handlers.join(' | '));
for (const [re, what] of [[/\beval\s*\(/, 'eval('], [/new\s+Function\s*\(/, 'new Function'], [/set(Timeout|Interval)\s*\(\s*['"`]/, 'setTimeout con texto'], [/document\.write/, 'document.write'], [/insertAdjacentHTML/, 'insertAdjacentHTML'], [/javascript:/i, 'javascript:'], [/\.srcdoc\b/, 'srcdoc'], [/import\s*\(/, 'import() dinámico'], [/innerHTML\s*\+=/, 'innerHTML +=']])
  ok(!re.test(js), `No se usa ${what}`);
// Todo lo que se mete en un atributo HTML de una plantilla va escapado con esc()
function attrInterpolations(src) {
  const out = []; let i = 0;
  while ((i = src.indexOf('="${', i)) >= 0) {
    let k = i + 4, depth = 1, q = null;
    while (depth && k < src.length) { const ch = src[k]; if (q) { if (ch === '\\') k++; else if (ch === q) q = null; } else if ("'\"`".includes(ch)) q = ch; else if (ch === '{') depth++; else if (ch === '}') depth--; k++; }
    if (src[k] === '"') out.push(src.slice(i + 4, k - 1)); i = k;
  }
  return out;
}
const rawAttrs = attrInterpolations(js).filter(e => !/^(esc|CSS\.escape)\(/.test(e));
ok(rawAttrs.length === 0, 'Todos los valores dentro de atributos HTML van escapados', rawAttrs.join(' | '));
const styleVars = [...js.matchAll(/(--c:|background:)\$\{([^}]*)\}/g)].map(m => m[2]).filter(e => !/safeColor\(/.test(e) && !/^n \/ max/.test(e));
ok(styleVars.length === 0, 'Los colores que se pintan pasan por safeColor()', styleVars.join(' | '));
ok(/case 'url':[^\n]*safeUrl\(/.test(js), 'Los enlaces de las fichas pasan por safeUrl()');
ok((js.match(/<img[^`]*src="\$\{esc\(src\)\}/g) || []).length >= 2 && !/src="\$\{esc\(v\)\}"/.test(js) && !/src="\$\{esc\(getVal/.test(js), 'Las imágenes pasan por safeImg()');
ok(/rel="noopener noreferrer"/.test(js), 'Los enlaces externos se abren con noopener noreferrer');
ok(/window\.top !== window\.self/.test(js), 'No se deja abrir dentro de un marco de otra página');
ok(/S = sanState\(await Store\.get\('state'\)\)/.test(js), 'Lo guardado en el navegador se limpia al arrancar');
ok(/sanState\(\{ catalogs: d\.catalogs/.test(js) && /sanCatalog\(c\)/.test(js), 'Las copias .json importadas se limpian antes de usarse');
ok(/t\.replaceChildren\(\)/.test(js) && /sp\.textContent = msg/.test(js), 'Los avisos (toast) se pintan como texto');
try { new vm.Script(js); ok(true, 'El script no tiene errores de sintaxis'); } catch (e) { ok(false, 'El script no tiene errores de sintaxis', e.message); }

/* 3. Conexiones */
sec('Conexiones');
ok(!/\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b/.test(js), 'La página no se conecta a ningún sitio (ni fetch, ni XHR, ni WebSocket, ni beacons)');
const urls = [...(html + sw + manifest).matchAll(/https?:\/\/[^\s"'`<>)]+/g)].map(m => m[0]);
ok(urls.every(u => /^https:\/\/…/.test(u) || u === 'https://'), 'No hay direcciones de otros dominios en el código', urls.join(' '));
ok(/url\.origin !== location\.origin/.test(sw) && /url\.pathname\.startsWith\(SCOPE\)/.test(sw), 'El service worker solo atiende archivos de su carpeta');
ok(/k\.startsWith\("catalogo-"\)/.test(sw) && !/caches\.delete\((?!k\))/.test(sw), 'El service worker solo borra sus propias cachés');
ok(!/caches\.match\(/.test(sw) && /caches\.open\(CACHE\)\.then\(c => c\.match\(/.test(sw), 'Sin conexión, el service worker solo lee de su propia caché (no de las de otras apps)');
ok(/^const CACHE = "catalogo-v\d+";$/m.test(sw), 'La caché del service worker tiene nombre propio y versión');

ok(/if \(f\.size > MAX\.fileJSON\)/.test(js) && /f\.size > MAX\.fileCSV/.test(js) && !/openBulk\(await readTextFile/.test(js), 'Los archivos que se importan tienen un tamaño máximo');
ok(/if \(!await askImages\(clean\.catalogs\)\) return;/.test(js) && /if \(!await askImages\(\[c\]\)\) return;/.test(js), 'Al importar, se avisa de las imágenes de otras webs antes de mostrarlas');

/* 3b. Código de terceros */
sec('Código de terceros');
const wf = read('.github/workflows/seguridad.yml');
const uses = [...wf.matchAll(/uses:\s*(\S+)/g)].map(m => m[1]);
ok(uses.length > 0 && uses.every(u => /^actions\/[\w-]+@[0-9a-f]{40}$/.test(u)), 'Las acciones de GitHub van fijadas por su huella (SHA) y son las oficiales de GitHub', uses.join(' '));
ok(/^permissions:\s*\n\s+contents: read\s*$/m.test(wf) && !/secrets\./.test(wf), 'El flujo de GitHub solo puede leer el repositorio y no usa secretos');
ok(/playwright@\d+\.\d+\.\d+/.test(wf) && /--ignore-scripts/.test(wf), 'Playwright (solo para las pruebas) con versión exacta y sin scripts de instalación');
ok(!fs.existsSync(path.join(ROOT, 'package-lock.json')) && !/"(dependencies|devDependencies)"/.test(read('package.json')), 'La app no tiene dependencias (nada de npm llega a la web)');

/* 4. Almacenamiento */
sec('Almacenamiento del navegador');
const lsKeys = [...js.matchAll(/localStorage\.(getItem|setItem|removeItem)\(([^,)]+)/g)].map(m => m[2].trim());
ok(lsKeys.length > 0 && lsKeys.every(k => /^'catalogo-' \+/.test(k)), "localStorage: solo claves que empiezan por 'catalogo-'", lsKeys.join(', '));
ok(!/localStorage\.(key|length|clear)\b|Object\.(keys|entries|values)\(localStorage\)|for\s*\([^)]*in\s+localStorage/.test(js), 'No recorre ni borra las claves de otras apps');
ok(!/sessionStorage|document\.cookie|indexedDB\.databases|indexedDB\.deleteDatabase/.test(js), 'No usa cookies, sessionStorage ni otras bases de datos');
ok([...js.matchAll(/indexedDB\.open\(([^,)]+)/g)].every(m => m[1].trim() === "'catalogo-app'"), "IndexedDB: solo su base 'catalogo-app'");
ok(!/habitos|habitica/i.test(js), 'No menciona ni lee datos de Hábitos/Habitica');

/* 5. Secretos */
sec('Secretos (código, repositorio e historial de git)');
// Las claves de Habitica (x-api-user / x-api-key) son UUID: también se buscan.
const SECRET = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gh[ousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[abp]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(api[_-]?key|token|secret|passw(or)?d|contraseña)\s*[:=]\s*['"][^'"\s]{12,}['"])/i;
let tracked = [];
try { tracked = execSync('git ls-files', { cwd: ROOT, encoding: 'utf8' }).split('\n').filter(Boolean); } catch (e) { tracked = ['index.html', 'sw.js', 'app.webmanifest', 'README.md']; }
const hits = tracked.filter(f => !/\.(png|jpe?g|webp|ico)$/i.test(f) && SECRET.test(fs.readFileSync(path.join(ROOT, f), 'utf8')));
ok(hits.length === 0, 'Ningún archivo del repositorio contiene tokens, claves o contraseñas', hits.join(', '));
try {
  const shallow = execSync('git rev-parse --is-shallow-repository', { cwd: ROOT, encoding: 'utf8' }).trim();
  const hist = execSync('git log -p --all --text', { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 28 });
  const m = hist.match(SECRET);
  ok(!m, `Tampoco en el historial de git${shallow === 'true' ? ' (copia parcial del historial)' : ''}`, m?.[0]);
  const names = execSync('git log --all --name-only --format=', { cwd: ROOT, encoding: 'utf8' }).split('\n').filter(Boolean);
  const bad = [...new Set(names.filter(f => /(^|\/)(\.env(\..*)?|.*\.(pem|key|p12|pfx)|id_rsa.*|credentials.*|secrets?\..*|\.npmrc)$/i.test(f)))];
  ok(bad.length === 0, 'Nunca se ha subido un archivo de credenciales (.env, .pem, id_rsa…)', bad.join(', '));
} catch (e) { console.log('⏭  Sin git: no se revisa el historial'); }
const uuidDemo = ['3f2a9c1e', '7b4d', '4e8a', '9c2f', '1a2b3c4d5e6f'].join('-');
ok(SECRET.test(uuidDemo) && SECRET.test('ghp_' + 'a'.repeat(36)), 'El detector de secretos reconoce claves de Habitica (UUID) y tokens de GitHub');

/* 6. Prueba del bloque SEGURIDAD con datos maliciosos */
sec('Limpieza de datos (bloque SEGURIDAD de index.html)');
const a = js.indexOf('/* ========== Utilidades'), b = js.indexOf('/* ===== SEGURIDAD-FIN');
ok(a > 0 && b > a, 'Encuentro el bloque SEGURIDAD');
const ctx = vm.createContext({ URL, console });
vm.runInContext(js.slice(a, b) + '\n;globalThis.T = { esc, safeUrl, safeImg, safeColor, csvCell, unprotectCell, isId, sanState, sanCatalog, sanValue, uid, privateHost, externalImages, stripExternalImages, MAX };', ctx);
const T = ctx.T;
const protoBefore = Object.getOwnPropertyNames(Object.prototype).length;

ok(T.esc(`<img src=x onerror="a('b')">&`) === '&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt;&amp;', 'esc() escapa < > " \' &');
const badUrls = ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' javascript:alert(1)', 'java\tscript:alert(1)', 'java\nscript:alert(1)', 'data:text/html,<script>alert(1)</script>', 'vbscript:msgbox(1)', 'file:///etc/passwd', '//evil.example/x', 'blob:https://x/y', '\u0001javascript:alert(1)'];
const leaked = badUrls.filter(u => T.safeUrl(u) !== '');
ok(leaked.length === 0, 'safeUrl() rechaza javascript:, data:, vbscript:, file:, blob: y trucos con espacios', leaked.join(' | '));
ok(T.safeUrl('https://boardgamegeek.com/x?a=1') === 'https://boardgamegeek.com/x?a=1' && T.safeUrl('mailto:yo@ejemplo.es') === 'mailto:yo@ejemplo.es' && T.safeUrl('www.bgg.com') === 'https://www.bgg.com/', 'safeUrl() acepta https, mailto y «www.…» (añade https://)');
const badImgs = ['javascript:alert(1)', 'data:image/svg+xml;base64,PHN2Zz4=', 'data:text/html;base64,PHNjcmlwdD4=', 'data:image/png;base64,AAA" onerror="x', 'file:///c:/x.png'];
ok(badImgs.every(u => T.safeImg(u) === ''), 'safeImg() rechaza javascript:, SVG, HTML y data: trucados');
ok(T.safeImg('data:image/jpeg;base64,/9j/4AAQ') === 'data:image/jpeg;base64,/9j/4AAQ' && T.safeImg('https://cf.geekdo-images.com/a.jpg') === 'https://cf.geekdo-images.com/a.jpg', 'safeImg() acepta fotos propias (data:image/jpeg) y https');
ok(T.safeColor('red"><img>') === T.safeColor(null) && T.safeColor('#1f6f5c') === '#1f6f5c' && T.safeColor('url(x)') !== 'url(x)', 'safeColor() solo deja colores #hex');
ok(T.csvCell('=HYPERLINK("http://x")') === `"'=HYPERLINK(""http://x"")"` && T.csvCell('+1') === "'+1" && T.csvCell('-cmd') === "'-cmd" && T.csvCell('@SUM(A1)') === "'@SUM(A1)" && T.csvCell('\tx') === "'\tx" && T.csvCell('Catan') === 'Catan' && T.csvCell('a;b') === '"a;b"', 'csvCell() pone apóstrofo delante de = + - @ y tabulador');
ok(T.unprotectCell("'=x") === '=x' && T.unprotectCell("'hola") === "'hola", 'unprotectCell() solo quita el apóstrofo protector');
const tricky = [' =1+1', '\u00a0=1+1', '\u3000@SUM(A1)', '\uff1dHYPERLINK("http://x")', '\uff0b1', '\uff0d1', '\uff20x', '\n=1', '\r=1', '  -2+3'];
ok(tricky.every(x => T.csvCell(x).replace(/^"/, '').startsWith("'")), 'csvCell() también protege fórmulas tras espacios y con signos de ancho completo (＝＋－＠)', tricky.filter(x => !T.csvCell(x).replace(/^"/, '').startsWith("'")).map(JSON.stringify).join(' '));
ok(tricky.every(x => T.unprotectCell(T.csvCell(x).replace(/^"|"$/g, '').replace(/""/g, '"')) === x), 'Exportar y volver a importar devuelve el texto original');
ok(['Catan', '7 Wonders', "'hola", 'a-b', 'x=y'].every(x => !T.csvCell(x).startsWith("'") || x.startsWith("'")), 'Los textos normales no se tocan');
ok(T.csvCell('a,b') === '"a,b"', 'Celdas con coma van entre comillas (por si el Excel usa coma)');

const privImgs = ['http://192.168.1.1/x.png', 'http://10.0.0.5/a.jpg', 'http://127.0.0.1/a.png', 'http://localhost:8080/a.png', 'http://router/a.png', 'http://nas.local/a.jpg', 'http://[::1]/a.png', 'http://[fe80::1]/a.png', 'http://172.20.0.1/a.png', 'http://169.254.169.254/latest', 'http://2130706433/a.png', 'http://0x7f.1/a.png', 'https://user:pass@example.org/a.png', 'https://example.org/' + 'a'.repeat(2100)];
const okPriv = privImgs.filter(u => T.safeImg(u) !== '');
ok(okPriv.length === 0, 'safeImg() rechaza direcciones de tu red local o del propio equipo, con usuario/contraseña o kilométricas', okPriv.join(' | '));
ok(T.safeImg('https://172.32.0.1/a.png') !== '' && T.safeImg('https://8.8.8.8/a.png') !== '' && T.safeImg('https://[2001:db8::1]/a.png') !== '', 'safeImg() sí acepta direcciones públicas');
ok(T.safeImg('data:image/jpeg;base64,' + 'A'.repeat(T.MAX.imgData)) === '', 'safeImg() rechaza fotos incrustadas gigantes (más de 3 MB)');

const extC = T.sanCatalog({ fields: [{ id: 'n', name: 'Nombre', type: 'text' }, { id: 'p', name: 'Foto', type: 'image' }], items: [{ id: 'a', values: { n: 'A', p: 'https://rastreo.example/pixel.gif' } }, { id: 'b', values: { n: 'B', p: 'data:image/png;base64,iVBORw0KGgo=' } }, { id: 'c', values: { n: 'C', p: 'https://otra.example/x.png' } }] });
const ext = T.externalImages([extC]);
ok(ext.n === 2 && ext.hosts.join(',') === 'rastreo.example,otra.example', 'externalImages() cuenta las imágenes de otras webs y dice de qué webs son');
T.stripExternalImages([extC]);
ok(!extC.items[0].values.p && !extC.items[2].values.p && extC.items[1].values.p.startsWith('data:image/png') && extC.items[0].values.n === 'A', 'stripExternalImages() quita solo esas imágenes y conserva las fotos propias y lo demás');

const big = T.sanState({ catalogs: Array.from({ length: T.MAX.catalogs + 5 }, (_, i) => ({ id: 'c' + i, fields: Array.from({ length: i ? 1 : T.MAX.fields + 50 }, (_, j) => ({ id: 'f' + j, name: 'F', type: j === 1 ? 'select' : 'text', options: j === 1 ? Array.from({ length: T.MAX.options + 10 }, (_, k) => ({ id: 'o' + k, label: 'O' })) : undefined })), items: [], views: i ? [] : Array.from({ length: T.MAX.views + 10 }, (_, k) => ({ id: 'v' + k, name: 'V' })) })) });
ok(big.catalogs.length === T.MAX.catalogs && big.catalogs[0].fields.length === T.MAX.fields && big.catalogs[0].fields[1].options.length === T.MAX.options && big.catalogs[0].views.length === T.MAX.views, 'Archivos desmesurados se recortan (catálogos, campos, opciones, vistas): no pueden colgar la app');
ok(!T.isId('__proto__') && !T.isId('constructor') && !T.isId('a"b') && !T.isId('') && T.isId(T.uid()), 'isId() rechaza __proto__, comillas y vacíos');

const IMG = '<img src=x onerror=alert(1)>';
const evil = JSON.parse(JSON.stringify({
  theme: '"><script>', currentId: 'c1', lastBackup: IMG,
  catalogs: [{
    id: 'c1', name: 'Malo ' + IMG, icon: IMG,
    fields: [
      { id: 'f1', name: 'Nombre', type: 'text', showOnCard: true },
      { id: '"><img src=x onerror=alert(1)>', name: 'Cat', type: 'select', showOnCard: true, options: [{ id: 'o1', label: 'A', color: 'red"><img>' }, { id: 'o1', label: 'B', color: '#abc' }, { id: '__none', label: 'C' }] },
      { id: '__proto__', name: 'Proto', type: 'select', options: [{ id: 'inc', label: 'P' }] },
      { id: 'f4', name: 'Web', type: 'url' }, { id: 'f5', name: 'Fecha', type: 'date' }, { id: 'f6', name: 'Nota', type: 'rating' },
      { id: 'f7', name: 'Foto', type: 'image' }, { id: 'f8', name: 'Raro', type: '<script>' }, { id: 'f1', name: 'Repetido', type: 'number' }, { id: '_any', name: 'Pseudo', type: 'text' },
    ],
    items: [
      { id: 'i1', created: IMG, updated: '2026-01-01T00:00:00Z', values: { f1: { toString: 1 }, f4: 'javascript:alert(1)', '"><img src=x onerror=alert(1)>': 'o1', f5: IMG, f6: '9', f7: 'javascript:alert(1)', f8: 12 } },
      { id: 'i1', values: { f1: 'Dos', f5: '31/12/2025', f6: 3, f7: 'data:image/jpeg;base64,/9j/4A' } },
      null, 'x',
    ],
    views: [{ id: 'v1"><img>', name: IMG, facets: { f6: { min: IMG } }, adv: { type: 'group', op: '<b>', children: [{ type: 'cond', field: 'f5', op: 'on', value: IMG }, { type: 'cond', field: 'nope', op: 'x' }, { type: 'evil' }] }, sort: { field: IMG, dir: IMG } }],
    settings: { titleField: IMG, imageField: 'f7' },
    ui: { search: IMG, facets: { f6: { min: IMG }, '"><x': { inc: ['a'] } }, adv: null, layout: '"><x', sort: { field: 'f6', dir: -1 }, collapsed: { f1: true, x: 'y' } },
  }, null, 5],
}));
evil.catalogs[0].items[0].values.__proto__ = { polluted: true };
const S = T.sanState(evil);
const c = S.catalogs[0];
const allIds = [c.id, ...c.fields.map(f => f.id), ...c.fields.flatMap(f => (f.options || []).map(o => o.id)), ...c.items.map(i => i.id), ...c.views.map(v => v.id)];
ok(allIds.every(T.isId), 'Tras limpiar, todos los identificadores son seguros', allIds.filter(x => !T.isId(x)).join(' | '));
ok(new Set(c.fields.map(f => f.id)).size === c.fields.length && new Set(c.items.map(i => i.id)).size === c.items.length, 'Sin identificadores repetidos');
ok(!c.fields.some(f => f.id === '_any'), 'Un campo no puede hacerse pasar por un campo interno (_any)');
ok(c.fields.every(f => ['text', 'longtext', 'number', 'date', 'select', 'multi', 'bool', 'rating', 'url', 'image'].includes(f.type)), 'Tipos de campo desconocidos pasan a «texto»');
ok(c.fields.flatMap(f => f.options || []).every(o => /^#[0-9a-f]{3,8}$/i.test(o.color)), 'Todos los colores son #hex');
const cat = c.fields.find(f => f.name === 'Cat');
ok(c.items[0].values[cat.id] === cat.options[0].id && cat.id !== '"><img src=x onerror=alert(1)>', 'Los datos de un campo con id malicioso se conservan bajo un id nuevo');
ok(c.fields.find(f => f.name === 'Repetido').id !== 'f1' && c.items[0].values.f1 === undefined, 'Un id de campo repetido no se queda los datos del primero');
const fid = n => c.fields.find(f => f.name === n).id;
ok(c.items[0].values[fid('Web')] === 'javascript:alert(1)' && T.safeUrl(c.items[0].values[fid('Web')]) === '', 'Un enlace javascript: se guarda como texto pero nunca se pinta como enlace');
ok(c.items[0].values[fid('Foto')] === undefined && c.items[1].values[fid('Foto')]?.startsWith('data:image/jpeg'), 'Imágenes no válidas se descartan; las fotos propias se conservan');
ok(c.items[0].values[fid('Fecha')] === undefined && c.items[1].values[fid('Fecha')] === '2025-12-31', 'Fechas: solo formato AAAA-MM-DD válido');
ok(c.items[0].values[fid('Nota')] === 5 && c.items[0].values[fid('Nombre')] === undefined, 'Números acotados (valoración 0-5) y objetos raros descartados');
ok(!isNaN(Date.parse(c.items[0].created)) && c.items[0].created.endsWith('Z'), 'Fechas de alta saneadas');
ok(typeof c.views[0].facets[fid('Nota')]?.min === 'undefined' && c.ui.facets[fid('Nota')]?.min === undefined, 'Filtros con mínimos no numéricos se descartan');
ok(c.views[0].adv.op === 'AND' && c.views[0].adv.children.length === 1 && typeof c.views[0].adv.children[0].value === 'string', 'Filtro avanzado: operaciones y campos desconocidos fuera; valores como texto');
ok(c.views[0].sort.field === '_title' && c.views[0].sort.dir === 1 && c.ui.layout === 'cards' && c.ui.sort.dir === -1, 'Orden y vista solo con valores conocidos');
ok(!('titleField' in c.settings) && c.settings.imageField === 'f7', 'Ajustes que apuntan a campos inexistentes se quitan');
ok(S.theme === 'auto' && !('lastBackup' in S) && S.catalogs.length === 1, 'Tema, fecha de copia y catálogos nulos saneados');
ok(Object.getOwnPropertyNames(Object.prototype).length === protoBefore && ({}).polluted === undefined && ({}).inc === undefined, 'Object.prototype intacto (sin contaminación por __proto__)');
ok(T.sanState({}) === null && T.sanState({ catalogs: [] }) === null && T.sanState('x') === null, 'Archivos sin catálogos se rechazan');

// Un estado legítimo sobrevive intacto a la limpieza
const good = { version: 1, theme: 'dark', currentId: 'aaa1', lastBackup: '2026-12-01T10:00:00.000Z', catalogs: [{ id: 'aaa1', name: 'Juegos', icon: '🎲', created: '2026-11-01T00:00:00.000Z',
  fields: [{ id: 'fa', name: 'Nombre', type: 'text', showOnCard: true }, { id: 'fb', name: 'Cat', type: 'select', showOnCard: true, options: [{ id: 'oa', label: 'Fácil', color: '#2f7d6d' }] }, { id: 'fc', name: 'Mec', type: 'multi', showOnCard: true, options: [{ id: 'ob', label: 'Dados', color: '#3b6fb6' }] }, { id: 'fd', name: 'Min', type: 'number', showOnCard: true }, { id: 'fe', name: 'Lo tengo', type: 'bool', showOnCard: true }, { id: 'ff', name: 'Web', type: 'url', showOnCard: false }, { id: 'fg', name: 'Nota', type: 'rating', showOnCard: true }, { id: 'fh', name: 'Fecha', type: 'date', showOnCard: true }, { id: 'fi', name: 'Notas', type: 'longtext', showOnCard: false }],
  items: [{ id: 'it1', created: '2026-11-02T00:00:00.000Z', updated: '2026-11-03T00:00:00.000Z', values: { fa: 'Catan', fb: 'oa', fc: ['ob'], fd: 3, fe: false, ff: 'https://x.es', fg: 4, fh: '2026-01-05', fi: 'línea 1\nlínea 2' } }],
  views: [{ id: 'vw1', name: 'Rápidos', search: 'cat', facets: { fb: { inc: ['oa'], exc: [], mode: 'OR' }, fg: { inc: [], exc: [], mode: 'OR', min: 3 } }, adv: { type: 'group', op: 'OR', not: true, children: [{ type: 'cond', field: 'fd', op: 'lte', value: '30', value2: '' }, { type: 'cond', field: '_created', op: 'lastDays', value: '7', value2: '' }] }, advOn: true, facetJoin: 'AND', sort: { field: 'fd', dir: -1 } }],
  settings: { titleField: 'fa' }, ui: { search: '', facets: {}, adv: null, advOn: true, facetJoin: 'OR', sort: { field: '_title', dir: 1 }, layout: 'table', collapsed: { fb: true } } }] };
const g2 = T.sanState(JSON.parse(JSON.stringify(good)));
const canon = o => JSON.stringify(o, (k, v) => v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : 1)) : v);
ok(canon(g2) === canon(good), 'Unos datos normales no cambian al limpiarlos', canon(g2).slice(0, 400));

console.log(`\n${fails ? '❌' : '✅'} ${n - fails} de ${n} comprobaciones superadas`);
process.exit(fails ? 1 : 0);
