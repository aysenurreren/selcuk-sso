// Tüm testleri çalıştırır: önce bilgisayardaki testler (npm test), ardından gerçek tarayıcı testleri
// (npm run test:e2e). Biri başarısız olsa bile diğeri DE çalışır; böylece iki özet de her zaman görülür.
// En sonda, e2e DAHİL tüm çalıştırma boyunca demo kullanıcılarına ait olay kaydı oluşmadığı denetlenir.
//
// - Başka bir test çalıştırması sürüyorsa HİÇBİR test başlatılmadan açık hatayla durur (scripts/test-kilidi.mjs).
// - Her aşamanın çıktısı canlı gösterilir; özet raporcusunun "TOPLAM:" satırları okunur ve sonda
//   geçti / başarısız / İPTAL / atlandı olarak ayrı ayrı toplanır. İptal edilen test geçmiş sayılmaz.
// - Herhangi bir aşama başarısızsa, iptal edilen test varsa ya da bir aşamanın özeti okunamazsa çıkış kodu 1'dir.
//
// Kullanım: node scripts/ca-ile.mjs scripts/hepsi.mjs   (npm run test:hepsi)
import { spawn } from 'node:child_process';
import { enBuyukOlayId } from '../test/lib/gizli-tarama.mjs';
import { testKilidiAl } from './test-kilidi.mjs';

try {
  testKilidiAl('npm run test:hepsi');
} catch (hata) {
  console.error(`[test:hepsi] HATA: ${hata.message}`);
  process.exit(1);
}

const TOPLAM_SATIRI = /TOPLAM: (\d+) geçti, (\d+) başarısız, (\d+) iptal, (\d+) atlandı/g;
const ANSI = /\u001b\[[0-9;?]*[A-Za-z]/g;

/** Komutu çalıştırır; çıktıyı canlı aktarır ve aynı zamanda biriktirir. */
function calistir(komut, argumanlar, env = {}) {
  return new Promise((coz) => {
    const cocuk = spawn(komut, argumanlar, {
      stdio: ['inherit', 'pipe', 'pipe'],
      shell: komut === 'npm',
      env: { ...process.env, ...(process.stdout.isTTY ? { FORCE_COLOR: '1' } : {}), ...env },
    });
    let cikti = '';
    cocuk.stdout.on('data', (p) => { process.stdout.write(p); cikti += p.toString('utf8'); });
    cocuk.stderr.on('data', (p) => { process.stderr.write(p); cikti += p.toString('utf8'); });
    cocuk.on('error', (hata) => { cikti += `\n${hata.message}`; });
    cocuk.on('close', (kod) => coz({ kod: kod ?? 1, cikti }));
  });
}

/** Çıktıdaki tüm TOPLAM satırlarını toplar (npm test iki aşamada iki satır yazar). Hiç yoksa null. */
function sayilariOku(cikti) {
  const bulunan = [...cikti.replace(ANSI, '').matchAll(TOPLAM_SATIRI)];
  if (bulunan.length === 0) return null;
  return bulunan.reduce((t, m) => ({
    gecti: t.gecti + Number(m[1]), basarisiz: t.basarisiz + Number(m[2]), iptal: t.iptal + Number(m[3]), atlandi: t.atlandi + Number(m[4]),
  }), { gecti: 0, basarisiz: 0, iptal: 0, atlandi: 0 });
}

const RAPORCU = ['--test-reporter=spec', '--test-reporter-destination=stdout', '--test-reporter=./test/lib/ozet-raporcu.mjs', '--test-reporter-destination=stdout'];

const basId = enBuyukOlayId();
const asamalar = [
  { ad: 'npm test', komut: 'npm', argumanlar: ['run', 'test'] },
  { ad: 'npm run test:e2e', komut: 'npm', argumanlar: ['run', 'test:e2e'] },
  {
    ad: 'demo dokunulmazlık (e2e dahil)', komut: process.execPath,
    argumanlar: ['--test', ...RAPORCU, 'test/demo-dokunulmazlik.test.mjs'], env: { TEST_BASLANGIC_OLAY_ID: String(basId) },
    once: '\n[test:hepsi] Son denetim: e2e dahil tüm çalıştırmada demo kullanıcılarına dokunulmadı mı?',
  },
];

const sonuclar = [];
for (const a of asamalar) {
  if (a.once) console.log(a.once);
  const { kod, cikti } = await calistir(a.komut, a.argumanlar, a.env);
  sonuclar.push({ ad: a.ad, kod, sayilar: sayilariOku(cikti) });
}

const toplam = { gecti: 0, basarisiz: 0, iptal: 0, atlandi: 0 };
const yaz = (s) => `${s.gecti} geçti, ${s.basarisiz} başarısız, ${s.iptal} iptal, ${s.atlandi} atlandı`;
console.log('\n════════ test:hepsi ════════');
for (const { ad, kod, sayilar } of sonuclar) {
  const tamam = kod === 0 && sayilar && sayilar.basarisiz === 0 && sayilar.iptal === 0;
  const durum = !sayilar ? 'ÖZET OKUNAMADI' : yaz(sayilar);
  console.log(`${tamam ? '✔' : '✖'} ${ad}: ${durum}${kod === 0 ? '' : ` (çıkış kodu ${kod})`}`);
  if (sayilar) for (const k of Object.keys(toplam)) toplam[k] += sayilar[k];
}
console.log(`TOPLAM: ${toplam.gecti} geçti · ${toplam.basarisiz} başarısız · ${toplam.iptal} İPTAL · ${toplam.atlandi} atlandı`);
if (toplam.iptal) console.log(`UYARI: ${toplam.iptal} test iptal edildi (hiç çalışmadı); geçmiş sayılmaz.`);
const basarili = sonuclar.every((s) => s.kod === 0 && s.sayilar && s.sayilar.basarisiz === 0 && s.sayilar.iptal === 0);
process.exit(basarili ? 0 : 1);
