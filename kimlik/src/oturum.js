// Redis tabanlı oturum yönetimi.
//
// - Çerez değeri (oturum kimliği) 256 bit rastgeledir ve yalnızca tarayıcıda durur.
//   Redis'te anahtar olarak onun SHA-256 özeti tutulur; Redis dökümü ele geçse bile oturum çalınamaz.
// - Her oturumun ayrıca herkese açık, rastgele bir "oturumNo"su vardır (OIDC "sid").
//   Olay kayıtlarına ve token'lara çerez değeri değil bu yazılır.
// - Girişte oturum kimliği yenilenir (oturum sabitleme saldırısına karşı).
// - Hareketsiz kalma ve azami süre config/guvenlik.json'dan gelir.
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { redis } from './redis.js';
import { yapilandirma } from './yapilandirma.js';

export const OTURUM_CEREZI = 'sso_oturum';
const redisAnahtari = (kimlik) => `oturum:${createHash('sha256').update(kimlik).digest('base64url')}`;
// Kullanıcının açık oturumlarının dizini (Redis kümesi; elemanlar oturum ANAHTARLARIDIR, çerez değerleri değil).
// Yönetici işlemlerinde (ör. TOTP sıfırlama) kişinin tüm oturumlarını kapatmak için kullanılır.
const kullaniciDizini = (kullaniciId) => `kullanici-oturumlari:${kullaniciId}`;

function cerezSecenekleri() {
  return {
    httpOnly: true,
    secure: yapilandirma.cookieSecure,
    sameSite: 'lax',
    path: '/',
  };
}

class Oturum {
  constructor(kimlik, veri) {
    this.kimlik = kimlik;
    this.veri = veri;
  }

  get oturumNo() { return this.veri.oturumNo; }
  get csrf() { return this.veri.csrf; }
  get kullaniciId() { return this.veri.kullaniciId ?? null; }

  async kaydet() {
    const anahtar = redisAnahtari(this.kimlik);
    const islem = redis.multi().set(anahtar, JSON.stringify(this.veri), { EX: yapilandirma.guvenlik.oturumBostaSn });
    if (this.kullaniciId) {
      islem.sAdd(kullaniciDizini(this.kullaniciId), anahtar).expire(kullaniciDizini(this.kullaniciId), yapilandirma.guvenlik.oturumAzamiSn);
    }
    await islem.exec();
  }
}

async function oturumAnahtariniSil(anahtar, kullaniciId) {
  const islem = redis.multi().del(anahtar);
  if (kullaniciId) islem.sRem(kullaniciDizini(kullaniciId), anahtar);
  await islem.exec();
}

/**
 * Kişinin açık oturum anahtarları: dizindekiler + Redis taraması (dizin eklenmeden önce açılmış ya da
 * dizine düşmemiş oturumlar da bulunsun diye). Yalnızca seyrek yapılan yönetici işlemlerinde kullanılır.
 */
async function kullanicininOturumAnahtarlari(kullaniciId) {
  const anahtarlar = new Set(await redis.sMembers(kullaniciDizini(kullaniciId)));
  for await (const parca of redis.scanIterator({ MATCH: 'oturum:*', COUNT: 1000 })) {
    for (const anahtar of Array.isArray(parca) ? parca : [parca]) {
      if (anahtarlar.has(anahtar)) continue;
      const ham = await redis.get(anahtar);
      try {
        if (ham && JSON.parse(ham).kullaniciId === kullaniciId) anahtarlar.add(anahtar);
      } catch { /* bozuk kayıt: yok say */ }
    }
  }
  const liste = [...anahtarlar];
  if (liste.length === 0) return [];
  const varMi = await Promise.all(liste.map((a) => redis.exists(a)));
  return liste.filter((_, i) => varMi[i] === 1);
}

/** Kişinin açık (süresi dolmamış) oturum sayısı. */
export async function acikOturumSayisi(kullaniciId) {
  return (await kullanicininOturumAnahtarlari(kullaniciId)).length;
}

/**
 * Kişinin TÜM oturumlarını kapatır (yönetici işlemleri için). Kapatılan oturumların verisini
 * (oturumNo ve girilen uygulamalar) döndürür; çağıran bunlarla back-channel logout gönderir.
 */
export async function kullanicininOturumlariniKapat(kullaniciId) {
  const anahtarlar = await kullanicininOturumAnahtarlari(kullaniciId);
  const kapatilanlar = [];
  for (const anahtar of anahtarlar) {
    const ham = await redis.getDel(anahtar);
    if (!ham) continue;
    try {
      const veri = JSON.parse(ham);
      kapatilanlar.push({ oturumNo: veri.oturumNo, girilenUygulamalar: veri.girilenUygulamalar ?? [] });
    } catch { /* bozuk kayıt */ }
  }
  await redis.del(kullaniciDizini(kullaniciId));
  return kapatilanlar;
}

function yeniVeri(ekVeri = {}) {
  return {
    oturumNo: randomUUID(),
    csrf: randomBytes(32).toString('base64url'),
    olusturma: Date.now(),
    ...ekVeri,
  };
}

/** Express ara katmanı: istek.oturum'u yükler (yoksa null). */
export async function oturumYukle(istek, cevap, devam) {
  istek.oturum = null;
  const kimlik = istek.cookies?.[OTURUM_CEREZI];
  if (typeof kimlik === 'string' && /^[A-Za-z0-9_-]{43}$/.test(kimlik)) {
    const ham = await redis.get(redisAnahtari(kimlik));
    if (ham) {
      const veri = JSON.parse(ham);
      if (Date.now() - veri.olusturma < yapilandirma.guvenlik.oturumAzamiSn * 1000) {
        istek.oturum = new Oturum(kimlik, veri);
        // Hareketsiz kalma süresini tazele
        await redis.expire(redisAnahtari(kimlik), yapilandirma.guvenlik.oturumBostaSn);
      } else {
        await oturumAnahtariniSil(redisAnahtari(kimlik), veri.kullaniciId);
      }
    }
  }
  devam();
}

/** Yeni oturum oluşturur (eskisi varsa siler) ve çerezi ayarlar. */
export async function oturumBaslat(istek, cevap, ekVeri = {}) {
  if (istek.oturum) await oturumAnahtariniSil(redisAnahtari(istek.oturum.kimlik), istek.oturum.kullaniciId);
  const kimlik = randomBytes(32).toString('base64url');
  const oturum = new Oturum(kimlik, yeniVeri(ekVeri));
  await oturum.kaydet();
  cevap.cookie(OTURUM_CEREZI, kimlik, cerezSecenekleri());
  istek.oturum = oturum;
  return oturum;
}

/**
 * Yetki düzeyi değişince (ör. TOTP tamamlanınca) oturum kimliğini ve CSRF token'ını yeniler;
 * oturum verisi ve herkese açık oturum numarası (sid) korunur.
 */
export async function oturumKimliginiYenile(istek, cevap) {
  const veri = { ...istek.oturum.veri, csrf: randomBytes(32).toString('base64url') };
  await oturumAnahtariniSil(redisAnahtari(istek.oturum.kimlik), istek.oturum.kullaniciId);
  const kimlik = randomBytes(32).toString('base64url');
  const oturum = new Oturum(kimlik, veri);
  await oturum.kaydet();
  cevap.cookie(OTURUM_CEREZI, kimlik, cerezSecenekleri());
  istek.oturum = oturum;
  return oturum;
}

export async function oturumSil(istek, cevap) {
  if (istek.oturum) await oturumAnahtariniSil(redisAnahtari(istek.oturum.kimlik), istek.oturum.kullaniciId);
  cevap.clearCookie(OTURUM_CEREZI, cerezSecenekleri());
  istek.oturum = null;
}
