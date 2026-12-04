import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { yapilandirma } from './yapilandirma.js';
import { havuz } from './veritabani.js';
import { redis } from './redis.js';
import { gocleriUygula } from './goc.js';
import { sifreModuluHazirla } from './sifre/index.js';
import { oturumYukle } from './oturum.js';
import { girisRotalari } from './rotalar/giris.js';
import { rolRotalari } from './rotalar/roller.js';
import { totpRotalari } from './rotalar/totp.js';
import { oidcRotalari } from './oidc/rotalar.js';
import { yonetimRotalari } from './rotalar/yonetim.js';

const SRC = dirname(fileURLToPath(import.meta.url));
const httpsMi = yapilandirma.issuer.startsWith('https://');

const uygulama = express();
uygulama.disable('x-powered-by');
// X-Forwarded-For yalnızca GUVENILEN_PROXY'deki adreslerden gelirse dikkate alınır; liste boşsa hiç alınmaz.
uygulama.set('trust proxy', yapilandirma.guvenilenProxy.length ? yapilandirma.guvenilenProxy : false);
uygulama.set('view engine', 'ejs');
uygulama.set('views', join(SRC, 'gorunumler'));

// Güvenlik başlıkları
uygulama.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'"],
      fontSrc: ["'self'"],
      connectSrc: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      baseUri: ["'none'"],
      objectSrc: ["'none'"],
      ...(httpsMi ? { upgradeInsecureRequests: [] } : {}),
    },
  },
  // HSTS yalnızca HTTPS'te anlamlıdır (canlı ortam).
  strictTransportSecurity: httpsMi ? { maxAge: 31_536_000, includeSubDomains: true } : false,
  // "no-referrer" KULLANILMAZ: bu politikada tarayıcılar form gönderiminde "Origin: null" yollar
  // ve CSRF Origin kontrolü her girişi reddeder. "same-origin" ile kendi sitemize Origin/Referer
  // gider, başka sitelere hiçbir referrer bilgisi gitmez. (Uçtan uca testte denetlenir.)
  referrerPolicy: { policy: 'same-origin' },
}));

// Statik dosyalar (CSS, JS, logo). Logo assets/ klasöründen olduğu gibi sunulur.
uygulama.use('/statik', express.static(join(SRC, 'statik'), { maxAge: '1h' }));
uygulama.use('/varliklar', express.static(yapilandirma.assetsDir, { maxAge: '1d' }));

uygulama.get('/saglik', async (_istek, cevap) => {
  const durum = { veritabani: 'hata', redis: 'hata' };
  try {
    await havuz.query('SELECT 1');
    durum.veritabani = 'ok';
  } catch (hata) {
    console.error('[saglik] Veritabanı:', hata.message);
  }
  try {
    if ((await redis.ping()) === 'PONG') durum.redis = 'ok';
  } catch (hata) {
    console.error('[saglik] Redis:', hata.message);
  }
  const saglikli = durum.veritabani === 'ok' && durum.redis === 'ok';
  cevap.status(saglikli ? 200 : 503).json({ durum: saglikli ? 'saglikli' : 'sorunlu', ...durum });
});

// Kimlik sayfaları önbelleğe alınmaz.
uygulama.use((_istek, cevap, devam) => {
  cevap.set('Cache-Control', 'no-store');
  devam();
});
uygulama.use(cookieParser());
uygulama.use(oturumYukle);
uygulama.use(oidcRotalari);
uygulama.use(girisRotalari);
uygulama.use(totpRotalari);
uygulama.use(rolRotalari);
uygulama.use(yonetimRotalari);

uygulama.use((_istek, cevap) => {
  cevap.status(404).render('hata', { baslik: 'Sayfa bulunamadı', mesaj: 'Aradığınız sayfa bulunamadı.', geriAdres: '/' });
});

uygulama.use((hata, _istek, cevap, _devam) => {
  console.error('[kimlik] Beklenmeyen hata:', hata);
  cevap.status(500).render('hata', { baslik: 'Bir sorun oluştu', mesaj: 'İşleminiz tamamlanamadı. Lütfen daha sonra tekrar deneyin.', geriAdres: '/' });
});

async function baslat() {
  await gocleriUygula();
  await redis.connect();
  await sifreModuluHazirla();
  const { tlsSertifika, tlsAnahtar } = yapilandirma;
  if (Boolean(tlsSertifika) !== Boolean(tlsAnahtar)) throw new Error('TLS_SERTIFIKA ve TLS_ANAHTAR birlikte verilmeli');
  if (httpsMi && !tlsSertifika && !yapilandirma.canliOrtam) {
    throw new Error('KIMLIK_ISSUER https ama TLS_SERTIFIKA/TLS_ANAHTAR verilmemiş (npm run kurulum)');
  }
  const sunucu = tlsSertifika
    ? https.createServer({ cert: readFileSync(tlsSertifika), key: readFileSync(tlsAnahtar), minVersion: 'TLSv1.2' }, uygulama)
    : http.createServer(uygulama);
  sunucu.listen(yapilandirma.port, '0.0.0.0', () => {
    console.log(`[kimlik] ${yapilandirma.port} portunda çalışıyor (${tlsSertifika ? 'HTTPS' : 'HTTP'}). Genel adres: ${yapilandirma.issuer}`);
    console.log(`[kimlik] ${yapilandirma.roller.size} rol, ${yapilandirma.birimler.size} birim yüklendi. Şifre doğrulama: ${yapilandirma.sifreDogrulamaYontemi}`);
  });

  const kapat = async () => {
    console.log('[kimlik] Kapatılıyor...');
    sunucu.close();
    await Promise.allSettled([havuz.end(), redis.quit()]);
    process.exit(0);
  };
  process.on('SIGTERM', kapat);
  process.on('SIGINT', kapat);
}

baslat().catch((hata) => {
  console.error('[kimlik] Başlatılamadı:', hata);
  process.exit(1);
});
