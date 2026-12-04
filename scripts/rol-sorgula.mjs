// Sanal uygulamaların rol sorgulama uç noktasını elle test etmek için yardımcı betik.
// Kimlik servisinin yapacağı gibi tüm uygulamalara paralel, 2 sn zaman sınırıyla sorar.
//
// Kullanım (geliştirme CA'sını tanıtan npm betiği üzerinden):
//   npm run rol-sorgula -- --ogrenci 990000002 --sicil 90001
//   npm run rol-sorgula -- --sicil 90003 --uygulama bolum
//   npm run rol-sorgula -- --sicil 90003 --yanlis-anahtar      (401 beklenir)
//
// Beklenen rollerle otomatik karşılaştırma için: npm run test:roller
import { parseArgs } from 'node:util';
import { envOku, sanalUygulamalariOku, rolleriSorgula } from '../test/lib/rol-sorgu.mjs';

const { values: arg } = parseArgs({
  options: {
    ogrenci: { type: 'string' },
    sicil: { type: 'string' },
    uygulama: { type: 'string' },
    'yanlis-anahtar': { type: 'boolean', default: false },
    sinir: { type: 'string', default: '2000' },
  },
});

if (!arg.ogrenci && !arg.sicil) {
  console.error('En az birini verin: --ogrenci <no> veya --sicil <no>');
  process.exit(1);
}

const uygulamalar = sanalUygulamalariOku().filter((u) => !arg.uygulama || u.kod === arg.uygulama);
const sonuclar = await rolleriSorgula({
  ogrenci_no: arg.ogrenci ?? null,
  sicil_no: arg.sicil ?? null,
  uygulamalar,
  env: envOku(),
  sinirMs: Number(arg.sinir),
  yanlisAnahtar: arg['yanlis-anahtar'],
});

let rolDonen = 0;
for (const s of sonuclar) {
  const kod = s.kod.padEnd(12);
  if (!s.basarili) {
    console.log(`${kod} ${s.neden}`);
    continue;
  }
  const roller = s.http === 200 ? s.govde.roller : null;
  if (roller?.length) rolDonen++;
  const ozet = roller ? (roller.length ? roller.map((r) => `${r.rol}@${r.birim}`).join(', ') : '(rol yok)') : JSON.stringify(s.govde);
  console.log(`${kod} HTTP ${s.http}  ${String(s.sure).padStart(4)} ms  ${ozet}`);
}
console.log(`\nÖzet: ${sonuclar.length} uygulamadan ${rolDonen} tanesi rol döndürdü, ${sonuclar.filter((s) => !s.basarili).length} tanesi cevap vermedi.`);
