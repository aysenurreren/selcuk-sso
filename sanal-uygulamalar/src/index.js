// Sanal uygulama sunucusu: ayarlar/uygulamalar.json'daki her uygulama için ayrı portta bir sunucu açar.
// Ayar dosyası izlenir; "durum" değişiklikleri yeniden başlatmadan uygulanır:
//   normal -> port açık, cevaplar hemen
//   yavas  -> port açık, her cevap yavas_gecikme_ms kadar gecikir
//   kapali -> port kapatılır, bağlantılar reddedilir
import http from 'node:http';
import https from 'node:https';
import { readFileSync, watchFile } from 'node:fs';
import { join } from 'node:path';
import { uygulamaOlustur } from './uygulama.js';
import { yonlendirmeleriBaslat } from './yonlendirici.js';

// Geliştirmede HTTPS (sertifikalar npm run kurulum ile üretilir). Kimlik servisine yapılacak
// istekler sertifika doğrulamasıyla yapılır; geliştirme CA'sı NODE_EXTRA_CA_CERTS ile tanıtılır.
const TLS = process.env.TLS_SERTIFIKA
  ? { cert: readFileSync(process.env.TLS_SERTIFIKA), key: readFileSync(process.env.TLS_ANAHTAR) }
  : null;

const AYAR_DIZINI = process.env.AYAR_DIZINI ?? './ayarlar';
const AYAR_DOSYASI = join(AYAR_DIZINI, 'uygulamalar.json');
const VERI_DIZINI = join(AYAR_DIZINI, 'veri');
const GECERLI_DURUMLAR = new Set(['normal', 'yavas', 'kapali']);

/** kod -> { tanim, sunucu|null } */
const calisanlar = new Map();
let yavasGecikmeMs = 3000;

function ayarlariOku() {
  const ham = JSON.parse(readFileSync(AYAR_DOSYASI, 'utf8'));
  for (const u of ham.uygulamalar) {
    if (!GECERLI_DURUMLAR.has(u.durum)) throw new Error(`${u.kod}: geçersiz durum "${u.durum}" (normal | yavas | kapali)`);
  }
  return ham;
}

function apiAnahtari(kod) {
  const ad = `SANAL_${kod.toUpperCase()}_ROL_API_ANAHTARI`;
  const deger = process.env[ad];
  if (!deger) throw new Error(`${ad} ortam değişkeni eksik`);
  return deger;
}

function clientSecret(kod) {
  const ad = `SANAL_${kod.toUpperCase()}_CLIENT_SECRET`;
  const deger = process.env[ad];
  if (!deger) throw new Error(`${ad} ortam değişkeni eksik`);
  return deger;
}

const ISSUER = process.env.KIMLIK_ISSUER ?? 'https://localhost:3000';
const TARAYICI_SABLONU = process.env.TARAYICI_ADRES_SABLONU ?? 'https://localhost:{port}';

function portuAc(kod) {
  const kayit = calisanlar.get(kod);
  const app = uygulamaOlustur({
    kod,
    ad: kayit.tanim.ad,
    port: kayit.tanim.port,
    clientSecret: clientSecret(kod),
    issuer: ISSUER,
    tarayiciAdresi: TARAYICI_SABLONU.replace('{port}', kayit.tanim.port),
    rolApiAnahtari: apiAnahtari(kod),
    veriDizini: VERI_DIZINI,
    durumAl: () => ({ durum: calisanlar.get(kod)?.tanim.durum ?? 'kapali', yavasGecikmeMs }),
  });
  const port = kayit.tanim.port;
  kayit.sunucu = (TLS ? https.createServer({ ...TLS, minVersion: 'TLSv1.2' }, app) : http.createServer(app))
    .listen(port, '0.0.0.0', () => console.log(`[${kod}] ${port} portunda açıldı (${TLS ? 'HTTPS' : 'HTTP'}, ${kayit.tanim.durum})`));
  kayit.sunucu.on('error', (hata) => console.error(`[${kod}] port ${port} açılamadı: ${hata.message}`));
}

function portuKapat(kod) {
  const kayit = calisanlar.get(kod);
  if (!kayit?.sunucu) return;
  kayit.sunucu.close();
  kayit.sunucu.closeAllConnections();
  kayit.sunucu = null;
  console.log(`[${kod}] port kapatıldı`);
}

function uygula(ayarlar) {
  yavasGecikmeMs = Number(ayarlar.yavas_gecikme_ms ?? 3000);
  const yeniKodlar = new Set(ayarlar.uygulamalar.map((u) => u.kod));

  // Listeden çıkarılanları kapat
  for (const kod of calisanlar.keys()) {
    if (!yeniKodlar.has(kod)) {
      portuKapat(kod);
      calisanlar.delete(kod);
    }
  }

  for (const tanim of ayarlar.uygulamalar) {
    const onceki = calisanlar.get(tanim.kod);
    const portDegisti = onceki && onceki.tanim.port !== tanim.port;
    if (onceki && onceki.tanim.durum !== tanim.durum) {
      console.log(`[${tanim.kod}] durum: ${onceki.tanim.durum} -> ${tanim.durum}`);
    }
    if (!onceki) calisanlar.set(tanim.kod, { tanim, sunucu: null });
    else onceki.tanim = tanim;

    if (portDegisti || tanim.durum === 'kapali') portuKapat(tanim.kod);
    if (tanim.durum !== 'kapali' && !calisanlar.get(tanim.kod).sunucu) {
      try {
        portuAc(tanim.kod);
      } catch (hata) {
        console.error(`[${tanim.kod}] başlatılamadı: ${hata.message}`);
      }
    }
  }
}

// Geliştirme: kimlik servisinin genel adresine (https://localhost:3000) konteynerin içinden de ulaşılsın.
if (process.env.KIMLIK_YONLENDIRME) await yonlendirmeleriBaslat(process.env.KIMLIK_YONLENDIRME);

uygula(ayarlariOku());

// Docker'da Windows klasörlerinde dosya olayları güvenilir değildir; bu yüzden yoklama (polling) kullanılır.
watchFile(AYAR_DOSYASI, { interval: 1000 }, () => {
  try {
    uygula(ayarlariOku());
  } catch (hata) {
    console.error(`[ayarlar] Okunamadı, önceki ayarlar korunuyor: ${hata.message}`);
  }
});

process.on('SIGTERM', () => process.exit(0));
process.on('SIGINT', () => process.exit(0));
