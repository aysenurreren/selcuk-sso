// TOTP (Google Authenticator vb.) ve kurtarma kodları.
//
// - Kod üretme/doğrulama: otplib (RFC 6238, SHA-1, 6 hane, 30 sn). Kriptografi elle yazılmaz.
// - Saat farkı toleransı: yalnızca ±1 adım (30 sn).
// - Tekrar saldırısı koruması: kabul edilen son zaman adımı kullanicilar.totp_son_adim'da tutulur;
//   aynı ya da daha eski adımın kodu tek bir koşullu UPDATE ile reddedilir (yarış durumuna dayanıklı).
// - TOTP sırrı veritabanında VERI_SIFRELEME_ANAHTARI ile şifreli (JWE) durur.
// - Kurtarma kodları: 10 adet, her biri 50 bit rastgele; yalnızca HMAC-SHA256 özeti saklanır
//   (KURTARMA_KODU_ANAHTARI). Yüksek entropili oldukları için yavaş özet (argon2) gerekmez.
import otplib from 'otplib';
import QRCode from 'qrcode';
import { createHmac, randomInt } from 'node:crypto';
import { havuz } from './veritabani.js';
import { yapilandirma } from './yapilandirma.js';
import { sifrele, coz } from './gizli-veri.js';

export const ADIM_SN = 30;
export const KURTARMA_KODU_SAYISI = 10;
const YAYINCI = 'Selçuk Üniversitesi SSO';

const temel = otplib.authenticator.clone({ step: ADIM_SN, window: 1, digits: 6 });

export const yeniSir = () => temel.generateSecret(20); // 160 bit, base32

/**
 * Kodu doğrular. Geçerliyse kodun ait olduğu zaman ADIMINI döndürür (tekrar koruması için), değilse null.
 * Yalnızca [şimdiki adım - 1, şimdiki adım + 1] aralığı kabul edilir.
 */
export function kodDogrula(sir, kod, simdiMs = Date.now()) {
  const temiz = String(kod ?? '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(temiz)) return null;
  const delta = temel.clone({ epoch: simdiMs }).checkDelta(temiz, sir);
  if (delta === null || Math.abs(delta) > 1) return null;
  return Math.floor(simdiMs / 1000 / ADIM_SN) + delta;
}

export const otpauthAdresi = (hesapAdi, sir) => temel.keyuri(hesapAdi, YAYINCI, sir);

export const qrSvg = (adres) => QRCode.toString(adres, {
  type: 'svg', errorCorrectionLevel: 'M', margin: 2, color: { dark: '#2A2A2AFF', light: '#FFFFFFFF' },
});

/** Sırrı okunur gruplara böler: "ABCD EFGH ..." */
export const sirGruplu = (sir) => sir.match(/.{1,4}/g).join(' ');

// ---------------------------------------------------------------- kurtarma kodları
const ALFABE = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 karakter; 0/O, 1/I karışmaz

function kurtarmaKoduUret() {
  const k = Array.from({ length: 10 }, () => ALFABE[randomInt(ALFABE.length)]).join('');
  return `${k.slice(0, 5)}-${k.slice(5)}`;
}

/** Kullanıcının yazdığı kodu standart biçime çevirir; geçersizse null. */
export function kurtarmaKoduNormallestir(kod) {
  const temiz = String(kod ?? '').toUpperCase().replace(/[\s-]/g, '');
  if (!/^[A-HJ-NP-Z2-9]{10}$/.test(temiz)) return null;
  return `${temiz.slice(0, 5)}-${temiz.slice(5)}`;
}

const kurtarmaOzeti = (kanonik) => createHmac('sha256', yapilandirma.kurtarmaKoduAnahtari).update(kanonik).digest('hex');

// ---------------------------------------------------------------- veritabanı
export async function totpSirri(kullaniciId) {
  const { rows } = await havuz.query('SELECT totp_sirri_sifreli FROM kullanicilar WHERE id = $1 AND totp_etkin', [kullaniciId]);
  return rows[0] ? coz(rows[0].totp_sirri_sifreli) : null;
}

/**
 * TOTP kaydını tamamlar: sırrı şifreli kaydeder, eski kurtarma kodlarını siler, yenilerini üretir.
 * Kurtarma kodlarının DÜZ hâli yalnızca burada döner ve yalnızca bir kez gösterilir.
 */
export async function totpKaydet(kullaniciId, sir, kullanilanAdim) {
  const kodlar = Array.from({ length: KURTARMA_KODU_SAYISI }, kurtarmaKoduUret);
  const sifreli = await sifrele(sir);
  const baglanti = await havuz.connect();
  try {
    await baglanti.query('BEGIN');
    await baglanti.query(
      'UPDATE kullanicilar SET totp_sirri_sifreli = $2, totp_etkin = true, totp_son_adim = $3 WHERE id = $1',
      [kullaniciId, sifreli, kullanilanAdim],
    );
    await baglanti.query('DELETE FROM totp_kurtarma_kodlari WHERE kullanici_id = $1', [kullaniciId]);
    for (const kod of kodlar) {
      await baglanti.query('INSERT INTO totp_kurtarma_kodlari (kullanici_id, kod_ozeti) VALUES ($1, $2)', [kullaniciId, kurtarmaOzeti(kod)]);
    }
    await baglanti.query('COMMIT');
  } catch (hata) {
    await baglanti.query('ROLLBACK');
    throw hata;
  } finally {
    baglanti.release();
  }
  return kodlar;
}

/** Adımı "kullanıldı" olarak işaretler. Aynı ya da daha eski bir adım daha önce kullanıldıysa false (tekrar). */
export async function adimKullan(kullaniciId, adim) {
  const { rowCount } = await havuz.query(
    'UPDATE kullanicilar SET totp_son_adim = $2 WHERE id = $1 AND (totp_son_adim IS NULL OR totp_son_adim < $2)',
    [kullaniciId, adim],
  );
  return rowCount === 1;
}

/** Kurtarma kodunu tek seferlik kullanır. { kullanildi, kalan } döner. */
export async function kurtarmaKoduKullan(kullaniciId, kod) {
  const kanonik = kurtarmaKoduNormallestir(kod);
  let kullanildi = false;
  if (kanonik) {
    const { rowCount } = await havuz.query(
      'UPDATE totp_kurtarma_kodlari SET kullanildi = now() WHERE kullanici_id = $1 AND kod_ozeti = $2 AND kullanildi IS NULL',
      [kullaniciId, kurtarmaOzeti(kanonik)],
    );
    kullanildi = rowCount === 1;
  }
  const { rows } = await havuz.query('SELECT count(*)::int AS kalan FROM totp_kurtarma_kodlari WHERE kullanici_id = $1 AND kullanildi IS NULL', [kullaniciId]);
  return { kullanildi, kalan: rows[0].kalan };

}

/** Kullanıcının TOTP kaydını ve kurtarma kodlarını silerek iki adımlı doğrulamayı kapatır. */
export async function totpKapat(kullaniciId) {
  const baglanti = await havuz.connect();
  try {
    await baglanti.query('BEGIN');
    await baglanti.query(
      'UPDATE kullanicilar SET totp_sirri_sifreli = NULL, totp_etkin = false, totp_son_adim = NULL WHERE id = $1',
      [kullaniciId],
    );
    await baglanti.query('DELETE FROM totp_kurtarma_kodlari WHERE kullanici_id = $1', [kullaniciId]);
    await baglanti.query('COMMIT');
  } catch (hata) {
    await baglanti.query('ROLLBACK');
    throw hata;
  } finally {
    baglanti.release();
  }
}