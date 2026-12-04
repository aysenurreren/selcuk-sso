// Olay kayıtları (denetim günlüğü).
// KURAL: Şifre, client secret, API anahtarı, TOTP kodu, oturum kimliği (çerez değeri), CSRF token'ı
// ve hiçbir token buraya yazılmaz. Güvenlik ağı olarak "ayrinti" içindeki şüpheli adlı alanlar
// yazılmadan önce maskelenir ve uyarı verilir; ama asıl kural, bu değerleri hiç göndermemektir.
// Oturumlar için çerez değeri değil, ondan bağımsız rastgele "oturum_no" (OIDC sid) kullanılır.
import { isIP } from 'node:net';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { havuz } from './veritabani.js';
import { yapilandirma } from './yapilandirma.js';

/**
 * Sistemde kayıtlı OLMAYAN bir numarayı olay kaydına yazmak için HMAC-SHA256 özeti.
 * Aynı numara her zaman aynı özeti verir (tekrarlanan denemeler ilişkilendirilebilir),
 * ama anahtar olmadan numara geri elde edilemez ve sözlük saldırısı yapılamaz.
 */
export function numaraOzeti(numaraTuru, numara) {
  const ozet = createHmac('sha256', yapilandirma.gunlukHmacAnahtari).update(`${numaraTuru}:${numara}`).digest('hex');
  return `hmac-sha256:${ozet}`;
}

const YASAK_ALAN = /(sifre|parola|password|secret|anahtar|token|totp|otp|cookie|cerez|csrf|session|oturum_kimligi|authorization)/i;

function temizle(deger, yol = '') {
  if (Array.isArray(deger)) return deger.map((d, i) => temizle(d, `${yol}[${i}]`));
  if (deger && typeof deger === 'object') {
    const sonuc = {};
    for (const [anahtar, alt] of Object.entries(deger)) {
      if (YASAK_ALAN.test(anahtar)) {
        console.warn(`[olay] UYARI: "${yol}${anahtar}" alanı olay kaydına yazılmak istendi; maskelendi.`);
        sonuc[anahtar] = '[maskelendi]';
      } else {
        sonuc[anahtar] = temizle(alt, `${yol}${anahtar}.`);
      }
    }
    return sonuc;
  }
  return deger;
}

const ipNormallestir = (ip) => String(ip ?? '').replace(/^::ffff:/, '');

function sabitSureliEsit(a, b) {
  const x = createHash('sha256').update(String(a)).digest();
  const y = createHash('sha256').update(String(b)).digest();
  return timingSafeEqual(x, y);
}

/**
 * İstemcinin IP adresi.
 * 1) Yalnızca test ortamında (TEST_IP_TAKLIDI=acik, canlıda açılamaz): X-Test-Istemci-Ip + doğru X-Test-Anahtar.
 * 2) istek.ip: Express, X-Forwarded-For'u yalnızca GUVENILEN_PROXY'den gelen isteklerde dikkate alır.
 * 3) Değer geçersizse bağlantının gerçek kaynak adresi (bozuk başlıkla IP kilidi atlatılamaz).
 */
export function istemciIp(istek) {
  const testAnahtari = yapilandirma.testIpTaklidiAnahtari;
  if (testAnahtari) {
    const taklit = istek?.get?.('x-test-istemci-ip');
    const anahtar = istek?.get?.('x-test-anahtar');
    if (taklit && anahtar && sabitSureliEsit(anahtar, testAnahtari) && isIP(taklit)) return taklit;
  }
  const ip = ipNormallestir(istek?.ip);
  if (isIP(ip)) return ip;
  const soket = ipNormallestir(istek?.socket?.remoteAddress);
  return isIP(soket) ? soket : null;
}

/**
 * @param {object} o
 * @param {string} o.tur
 * @param {'basarili'|'basarisiz'|'bilgi'|'uyari'} o.sonuc
 * @param {string} [o.kullaniciId]
 * @param {string} [o.yapanId]
 * @param {string} [o.uygulamaId]
 * @param {string} [o.oturumNo]   oturumun herkese açık numarası (sid) — çerez değeri DEĞİL
 * @param {import('express').Request} [o.istek]
 * @param {object} [o.ayrinti]
 */
export async function olayYaz({ tur, sonuc, kullaniciId = null, yapanId = null, uygulamaId = null, oturumNo = null, istek = null, ayrinti = {} }) {
  try {
    await havuz.query(
      `INSERT INTO olaylar (tur, sonuc, kullanici_id, yapan_id, uygulama_id, oturum_no, ip, kullanici_ajani, ayrinti)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
      [
        tur, sonuc, kullaniciId, yapanId, uygulamaId, oturumNo,
        istemciIp(istek),
        istek?.get?.('user-agent')?.slice(0, 300) ?? null,
        temizle(ayrinti),
      ],
    );
  } catch (hata) {
    // Olay yazılamaması isteği düşürmemeli, ama mutlaka görünmeli.
    console.error(`[olay] YAZILAMADI (${tur}/${sonuc}): ${hata.message}`);
  }
}
