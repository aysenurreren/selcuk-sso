// .env.example dosyasından rastgele secret'larla .env üretir ve geliştirme sertifikalarını hazırlar.
// Kullanım (önce: npm install):
//   npm run kurulum                              -> .env yoksa oluşturur; sertifikalar yoksa üretir
//   npm run kurulum -- --eksikleri-ekle          -> .env'de olmayan değişkenleri ekler; sertifikalar yoksa üretir
//   npm run kurulum -- --sertifika-yenile        -> geliştirme CA'sını ve sertifikaları yeniden üretir
//   npm run kurulum -- --zorla                   -> .env'yi baştan üretir (TÜM secret'lar değişir)
// Kriptografi Node.js'in yerleşik crypto modülüyle ve @peculiar/x509 ile yapılır (elle yazılmış algoritma yok).
import { readFileSync, writeFileSync, appendFileSync, existsSync } from 'node:fs';
import { randomBytes, randomInt, generateKeyPairSync } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const kok = join(dirname(fileURLToPath(import.meta.url)), '..');
const ornekYol = join(kok, '.env.example');
const envYol = join(kok, '.env');
const zorla = process.argv.includes('--zorla');
const eksikleriEkle = process.argv.includes('--eksikleri-ekle');
const sertifikaYenile = process.argv.includes('--sertifika-yenile');
const SERTIFIKA_DIZINI = join(kok, 'sertifikalar');
const GEREKEN_SERTIFIKALAR = ['gelistirme-ca.crt', 'kimlik.crt', 'kimlik.key', 'sanal-uygulamalar.crt', 'sanal-uygulamalar.key'];

async function sertifikalariHazirla({ yenile = false } = {}) {
  const eksik = GEREKEN_SERTIFIKALAR.filter((d) => !existsSync(join(SERTIFIKA_DIZINI, d)));
  if (!yenile && eksik.length === 0) {
    console.log('Geliştirme sertifikaları zaten var (yenilemek için: npm run kurulum -- --sertifika-yenile).');
    return;
  }
  let sertifikalariUret;
  try {
    ({ sertifikalariUret } = await import('./sertifika.mjs'));
  } catch {
    console.error('Sertifika kütüphanesi bulunamadı. Önce proje kökünde: npm install');
    process.exit(1);
  }
  const { caParmakIzi, bitis } = await sertifikalariUret(SERTIFIKA_DIZINI);
  console.log(`Geliştirme sertifikaları üretildi: sertifikalar/ (geçerlilik sonu: ${bitis.toISOString().slice(0, 10)})`);
  console.log(`  CA SHA-256 parmak izi: ${caParmakIzi}`);
  console.log('  CA\'nın özel anahtarı diske yazılmadı. Tarayıcıya tanıtmak için README > "Geliştirme sertifikasını Windows\'a tanıtma".');
  if (yenile) console.log('  DİKKAT: CA değişti. Eski CA\'yı Windows\'tan kaldırıp yenisini ekleyin, ardından: docker compose up -d --force-recreate');
}

if (sertifikaYenile) {
  await sertifikalariHazirla({ yenile: true });
  process.exit(0);
}

// Okunabilir demo şifresi: karışabilecek karakterler (0/O, 1/l/I) yok. Örn: Kp7m-Qa2x-Rt9w
function okunabilirSifre() {
  const alfabe = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const parca = () => Array.from({ length: 4 }, () => alfabe[randomInt(alfabe.length)]).join('');
  return `${parca()}-${parca()}-${parca()}`;
}

function degerUret(sablon) {
  return sablon
    .replace(/__URET_EC__/g, () => {
      const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      return Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64');
    })
    .replace(/__URET_KID__/g, () => `anahtar-${new Date().toISOString().slice(0, 10)}-${randomBytes(4).toString('hex')}`)
    .replace(/__URET_SIFRE__/g, () => okunabilirSifre())
    .replace(/__URET__/g, () => randomBytes(32).toString('base64url'));
}

const ornekSatirlar = readFileSync(ornekYol, 'utf8').split(/\r?\n/);

if (eksikleriEkle) {
  if (!existsSync(envYol)) {
    console.error('.env bulunamadı. Önce: npm run kurulum');
    process.exit(1);
  }
  const mevcutAnahtarlar = new Set(
    readFileSync(envYol, 'utf8').split(/\r?\n/).map((s) => s.match(/^([A-Za-z0-9_]+)=/)?.[1]).filter(Boolean),
  );
  const eklenecek = ornekSatirlar.filter((s) => {
    const anahtar = s.match(/^([A-Za-z0-9_]+)=/)?.[1];
    return anahtar && !mevcutAnahtarlar.has(anahtar);
  });
  if (eklenecek.length === 0) {
    console.log('.env güncel; eklenecek değişken yok.');
  } else {
    appendFileSync(envYol, `\n# --- ${new Date().toISOString()} eklendi ---\n${eklenecek.map(degerUret).join('\n')}\n`);
    console.log(`.env dosyasına eklendi: ${eklenecek.map((s) => s.split('=')[0]).join(', ')}`);
  }
  await sertifikalariHazirla();
  process.exit(0);
}

if (existsSync(envYol) && !zorla) {
  console.error('.env zaten var. Yeni değişkenler için: npm run kurulum -- --eksikleri-ekle');
  console.error('Baştan üretmek için: npm run kurulum -- --zorla  (UYARI: tüm parolalar ve imza anahtarı değişir; veritabanı hacmini de sıfırlamanız gerekir)');
  process.exit(1);
}

writeFileSync(envYol, ornekSatirlar.map(degerUret).join('\n'), { encoding: 'utf8', mode: 0o600 });
console.log('.env oluşturuldu.');
await sertifikalariHazirla();
