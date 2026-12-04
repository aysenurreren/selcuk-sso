// Test çalıştırıcısı.
//
// 1) Başlamadan önce olaylar tablosundaki en büyük id'yi alır ve TEST_BASLANGIC_OLAY_ID olarak tüm
//    test süreçlerine verir. Gizlilik testi bu çalıştırmanın ürettiği kayıtları (id > bu değer) tarar.
//    Saat yerine id kullanılır: bilgisayar ile veritabanı saati arasındaki farktan etkilenmez.
// 2) Testleri İKİ AŞAMADA çalıştırır: önce diğer tüm test dosyaları, EN SON gizlilik taraması
//    (olay-gizlilik.test.mjs). node --test dosyaları alfabetik sırayla çalıştırdığı için, tek aşamada
//    gizlilik taraması kendisinden sonra çalışan testlerin kayıtlarını göremezdi.
//    Birinci aşama başarısız olsa da ikinci aşama çalışır.
//
// Kullanım: node scripts/ca-ile.mjs scripts/test-calistir.mjs <node --test seçenekleri ve dosyaları>
import { spawnSync } from 'node:child_process';
import { enBuyukOlayId } from '../test/lib/gizli-tarama.mjs';
import { testKilidiAl } from './test-kilidi.mjs';

// Aynı anda başka bir test çalıştırması varsa hiçbir test başlatılmadan açık hatayla durulur.
// (test:hepsi içinden çağrılınca kilit devralınır.)
try {
  testKilidiAl('npm test');
} catch (hata) {
  console.error(`[test] HATA: ${hata.message}`);
  process.exit(1);
}

// Bu çalıştırmanın TÜM kayıtlarını denetleyen testler en son çalışır.
const SON_CALISACAK = /(olay-gizlilik|demo-dokunulmazlik)\.test\.mjs$/;

const argumanlar = process.argv.slice(2);
const dosyaMi = (a) => /\.test\.mjs$/.test(a);
const secenekler = argumanlar.filter((a) => !dosyaMi(a));
const dosyalar = argumanlar.filter(dosyaMi);
const asamalar = [
  { ad: 'Aşama 1/2: testler', dosyalar: dosyalar.filter((d) => !SON_CALISACAK.test(d)) },
  { ad: 'Aşama 2/2: gizlilik taraması (en son; bu çalıştırmanın tüm kayıtlarını tarar)', dosyalar: dosyalar.filter((d) => SON_CALISACAK.test(d)) },
].filter((a) => a.dosyalar.length);

const basId = enBuyukOlayId();
console.log(`[test] Bu çalıştırmanın olay kayıtları: id > ${basId}`);

let sonuc = 0;
for (const asama of asamalar) {
  console.log(`\n[test] ${asama.ad}`);
  const s = spawnSync(process.execPath, [...secenekler, ...asama.dosyalar], {
    stdio: 'inherit',
    env: { ...process.env, TEST_BASLANGIC_OLAY_ID: String(basId) },
  });
  if (s.status !== 0) sonuc = 1;
}
process.exit(sonuc);
