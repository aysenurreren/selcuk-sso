// Ortam değişkenlerini ve config/ dosyalarını okur, doğrular. Eksik değer varsa servis hiç başlamaz.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { kimlikBicimleriniYukle } from './kimlik-bicimleri.js';

function zorunlu(ad) {
  const deger = process.env[ad];
  if (!deger || deger.includes('__URET')) {
    throw new Error(`Ortam değişkeni eksik veya üretilmemiş: ${ad} (npm run kurulum -- --eksikleri-ekle)`);
  }
  return deger;
}

const CONFIG_DIR = process.env.CONFIG_DIR ?? '../config';

function jsonOku(dosya) {
  return JSON.parse(readFileSync(join(CONFIG_DIR, dosya), 'utf8'));
}

// --- Test amaçlı IP taklidi: canlı ortamda ASLA açılamaz ---
const canliOrtam = process.env.NODE_ENV === 'production';
const testIpTaklidi = process.env.TEST_IP_TAKLIDI === 'acik';
if (testIpTaklidi && canliOrtam) {
  throw new Error('TEST_IP_TAKLIDI=acik canlı ortamda (NODE_ENV=production) kullanılamaz. Servis başlatılmadı.');
}

const rollerDosyasi = jsonOku('roller.json');
const birimlerDosyasi = jsonOku('birimler.json');
const guvenlik = jsonOku('guvenlik.json');

export const yapilandirma = Object.freeze({
  port: Number(process.env.KIMLIK_PORT ?? 3000),
  issuer: zorunlu('KIMLIK_ISSUER').replace(/\/$/, ''),
  canliOrtam,
  cookieSecure: process.env.COOKIE_SECURE !== 'false',
  // Boş liste = X-Forwarded-For'a hiç güvenilmez.
  guvenilenProxy: (process.env.GUVENILEN_PROXY ?? '').split(',').map((s) => s.trim()).filter(Boolean),
  testIpTaklidiAnahtari: testIpTaklidi ? zorunlu('TEST_IP_TAKLIDI_ANAHTARI') : null,
  gunlukHmacAnahtari: zorunlu('GUNLUK_HMAC_ANAHTARI'),
  kurtarmaKoduAnahtari: zorunlu('KURTARMA_KODU_ANAHTARI'),
  sifreDogrulamaYontemi: process.env.SIFRE_DOGRULAMA_YONTEMI ?? 'yerel',
  databaseUrl: zorunlu('DATABASE_URL'),
  redisUrl: zorunlu('REDIS_URL'),
  imzaAnahtariPem: Buffer.from(zorunlu('OIDC_IMZA_ANAHTARI_B64'), 'base64').toString('utf8'),
  imzaAnahtariKid: zorunlu('OIDC_IMZA_ANAHTARI_KID'),
  veriSifrelemeAnahtari: zorunlu('VERI_SIFRELEME_ANAHTARI'),
  assetsDir: process.env.ASSETS_DIR ?? '../assets',
  // TLS: geliştirmede kimlik servisi HTTPS'i kendisi sunar (sertifikalar npm run kurulum ile üretilir).
  // Canlı ortamda TLS Nginx'te sonlandırılırsa bu iki değişken boş bırakılabilir.
  tlsSertifika: process.env.TLS_SERTIFIKA || null,
  tlsAnahtar: process.env.TLS_ANAHTAR || null,
  // Ortak listeler (config/ klasöründen)
  roller: new Map(rollerDosyasi.roller.map((r) => [r.kod, r])),
  birimler: new Map(Object.entries(birimlerDosyasi.birimler)),
  kimlikBicimleri: kimlikBicimleriniYukle(CONFIG_DIR),
  guvenlik: Object.freeze({
    asgariYanitMs: Number(guvenlik.giris.asgari_yanit_ms),
    kilit: Object.freeze({ hesap: guvenlik.kilit.hesap, ip: guvenlik.kilit.ip }),
    rolSorguZamanSiniriMs: Number(guvenlik.rol_sorgu.zaman_siniri_ms),
    rolSorguAzamiBayt: Number(guvenlik.rol_sorgu.azami_cevap_bayt),
    kodOmruSn: Number(guvenlik.oidc.kod_omru_sn),
    kodTekrarIzlemeSn: Number(guvenlik.oidc.kod_tekrar_izleme_sn),
    idTokenOmruSn: Number(guvenlik.oidc.id_token_omru_sn),
    erisimTokenOmruSn: Number(guvenlik.oidc.erisim_token_omru_sn),
    cikisTokenOmruSn: Number(guvenlik.oidc.cikis_token_omru_sn),
    cikisBildirimiZamanSiniriMs: Number(guvenlik.oidc.cikis_bildirimi_zaman_siniri_ms),
    oturumBostaSn: Number(guvenlik.oturum.bosta_kalma_sn),
    oturumAzamiSn: Number(guvenlik.oturum.azami_sure_sn),
  }),
});
