// Genera api/_articles.json desde index.html para que el agente de
// WhatsApp responda con los artículos reales de L'Atelier.
// Ejecutar tras cada edición diaria, antes de publicar:
//   node build-whatsapp-knowledge.js
const fs = require('fs');
const path = require('path');

const root = __dirname;
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const start = html.indexOf('var ARTICLES = [');
const end = html.indexOf('ARTICLES=ARTICLES.concat');
if (start < 0 || end < 0) throw new Error('No se encontraron los artículos en index.html');

eval(html.slice(start, end) + ';globalThis.__ARTICLES = ARTICLES.concat(NEW_ARTICLES, ARCHIVE);');

const articles = globalThis.__ARTICLES.map((a) => ({
  id: a.id,
  title: a.title,
  dek: a.dek || '',
  sec: a.sec || '',
  year: a.year || null,
  by: a.by || '',
  pinned: a.pinned || 0,
  archive: !!a.archive,
  body: (a.body || []).filter((p) => !String(p).startsWith('## ')),
}));

fs.writeFileSync(path.join(root, 'api', '_articles.json'), JSON.stringify(articles));
console.log('artículos', articles.length);
