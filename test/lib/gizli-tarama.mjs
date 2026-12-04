// Olay kayıtlarında gizli bilgi taraması — gizlilik testi ve "npm run denetim:olaylar" ortak kullanır.
//
// Tablo PARÇA PARÇA okunur (id'ye göre sıralı, her seferinde en fazla "parca" kayıt): tablo ne kadar
// büyürse büyüsün bellek ve çıktı sınırına takılmaz.
// Bulunan ihlaller DEĞERİ İÇERMEZ: yalnızca olay id'si, gizli değerin türü ve bulunduğu alan raporlanır.
import { psql, envOku } from './altyapi.mjs';

export const YASAK_DESENLER = [
  { tur: 'argon2 özeti', desen: /\$argon2(id|i|d)\$/ },
  { tur: 'JWT/JWE (token)', desen: /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/ },
  { tur: 'Bearer başlığı', desen: /Bearer\s+[A-Za-z0-9._~+/-]{16,}/i },
  { tur: 'otpauth adresi (TOTP sırrı)', desen: /otpauth:\/\//i },
];

// Kullanıcı girdisinin düşebileceği serbest alanlar. Kısa sayısal değerler (6 haneli TOTP kodları)
// yalnızca bu alanlarda aranır: "zaman" gibi alanlardaki rastgele rakam dizileriyle karışmasın diye.
const SERBEST_ALANLAR = new Set(['ayrinti', 'kullanici_ajani']);

/** .env'deki gizli değerler + OIDC imza anahtarının PEM satırları. */
export function envGizlileri(env = envOku()) {
  const gizliler = [];
  for (const [ad, deger] of Object.entries(env)) {
    if (/(PASSWORD|SIFRE|SECRET|ANAHTARI|_B64)/.test(ad) && !ad.endsWith('_KID') && deger.length >= 8) {
      gizliler.push({ tur: `.env ${ad}`, deger });
    }
  }
  const pem = Buffer.from(env.OIDC_IMZA_ANAHTARI_B64, 'base64').toString('utf8');
  pem.split('\n').filter((s) => s && !s.startsWith('-----'))
    .forEach((satir, i) => gizliler.push({ tur: `.env OIDC_IMZA_ANAHTARI (PEM satır ${i + 1})`, deger: satir }));
  return gizliler;
}

/** Veritabanında saklanan özet/şifreli değerler de olaylara kopyalanmamalı. */
export function veritabaniGizlileri() {
  const gizliler = [];
  const ekle = (tur, satirlar) => satirlar.forEach((deger) => deger && gizliler.push({ tur, deger }));
  ekle('kullanıcı şifre özeti', psql('SELECT sifre_ozeti FROM kullanicilar WHERE sifre_ozeti IS NOT NULL'));
  ekle('şifreli TOTP sırrı (veritabanı)', psql('SELECT totp_sirri_sifreli FROM kullanicilar WHERE totp_sirri_sifreli IS NOT NULL'));
  ekle('kurtarma kodu özeti', psql('SELECT kod_ozeti FROM totp_kurtarma_kodlari'));
  ekle('client secret özeti', psql('SELECT client_secret_ozeti FROM uygulamalar'));
  ekle('şifreli rol API anahtarı', psql('SELECT rol_api_anahtari_sifreli FROM uygulamalar'));
  return gizliler;
}

const kisaKodDeseni = (kod) => new RegExp(`(^|[^0-9])${kod}([^0-9]|$)`);

/**
 * Tek bir olay kaydını (row_to_json nesnesi) alan alan tarar.
 * @param {object} kayit
 * @param {{tur: string, deger: string}[]} gizliler  her yerde aranır
 * @param {{tur: string, deger: string}[]} kisaKodlar  yalnızca serbest alanlarda, sayı sınırıyla aranır
 * @returns {{tur: string, alan: string}[]}
 */
export function kayitTara(kayit, gizliler, kisaKodlar = []) {
  const bulunan = [];
  for (const [alan, deger] of Object.entries(kayit)) {
    if (deger === null || deger === undefined) continue;
    const metin = typeof deger === 'string' ? deger : JSON.stringify(deger);
    for (const g of gizliler) if (metin.includes(g.deger)) bulunan.push({ tur: g.tur, alan });
    for (const d of YASAK_DESENLER) if (d.desen.test(metin)) bulunan.push({ tur: d.tur, alan });
    if (SERBEST_ALANLAR.has(alan)) {
      for (const k of kisaKodlar) if (kisaKodDeseni(k.deger).test(metin)) bulunan.push({ tur: k.tur, alan });
    }
  }
  return bulunan;
}

/** Düz metni (ör. konteyner günlüğü) tarar. */
export function metinTara(metin, gizliler, kisaKodlar = []) {
  const bulunan = new Set();
  for (const g of gizliler) if (metin.includes(g.deger)) bulunan.add(g.tur);
  for (const d of YASAK_DESENLER) if (d.desen.test(metin)) bulunan.add(d.tur);
  for (const k of kisaKodlar) if (kisaKodDeseni(k.deger).test(metin)) bulunan.add(k.tur);
  return [...bulunan];
}

export function enBuyukOlayId() {
  return Number(psql('SELECT coalesce(max(id), 0) FROM olaylar')[0]);
}

/**
 * id > basId olan olayları parça parça tarar.
 * @returns {{ taranan: number, sonId: number, ihlaller: {id: number, tur: string, alan: string}[] }}
 */
export function olaylariTara({ basId = 0, parca = 1000, gizliler, kisaKodlar = [], ilerleme = null }) {
  if (!Number.isInteger(basId) || basId < 0 || !Number.isInteger(parca) || parca < 1) throw new Error('geçersiz argüman');
  let sonId = basId;
  let taranan = 0;
  const ihlaller = [];
  for (;;) {
    const satirlar = psql(`SELECT row_to_json(o)::text FROM olaylar o WHERE id > ${sonId} ORDER BY id LIMIT ${parca}`);
    if (satirlar.length === 0) break;
    for (const satir of satirlar) {
      const kayit = JSON.parse(satir);
      for (const b of kayitTara(kayit, gizliler, kisaKodlar)) ihlaller.push({ id: kayit.id, ...b });
      sonId = kayit.id;
    }
    taranan += satirlar.length;
    ilerleme?.({ taranan, sonId });
    if (satirlar.length < parca) break;
  }
  return { taranan, sonId, ihlaller };
}
