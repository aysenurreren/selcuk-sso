// YÖNETİCİ İŞLEMLERİ: uygulama (OIDC istemcisi) kaydı, düzenleme ve anahtar yenileme.
//
// - client secret ve rol API anahtarı burada üretilir ve DÜZ hâlleri yalnızca işlemin cevabında,
//   bir kez gösterilir. Saklanan: client secret'ın argon2id özeti, rol API anahtarının JWE ile şifreli hâli.
// - Her işlem, işlemi yapan yöneticiyle birlikte olay kaydına yazılır (yapan_id + ayrıntıda ad ve sicil).
//   Anahtar değerleri hiçbir zaman olay kaydına ya da günlüğe yazılmaz.
// - kod ve client_id sonradan değiştirilemez (token'lardaki "aud" ve uygulamaların ayarları buna bağlıdır).
import { randomBytes } from 'node:crypto';
import { havuz } from '../veritabani.js';
import { olayYaz } from '../olay.js';
import { ozetle } from '../sifre-ozeti.js';
import { sifrele } from '../gizli-veri.js';

export const KOD_DESENI = /^[a-z0-9][a-z0-9_-]{1,40}$/;
const AZAMI_ADRES = 500;
const AZAMI_LISTE = 10;

/** Formdaki alanlar ve ekranda görünen adları (hata mesajları ve değişiklik kaydı için). */
export const ALANLAR = Object.freeze({
  ad: 'Görünen ad',
  aciklama: 'Açıklama',
  rol_sorgu_url: 'Rol sorgulama adresi',
  yonlendirme_urileri: 'Dönüş adresleri (redirect_uri)',
  cikis_yonlendirme_urileri: 'Çıkış sonrası dönüş adresleri',
  backchannel_logout_uri: 'Çıkış bildirimi adresi',
  baslangic_url: 'Başlangıç adresi',
  aktif: 'Etkin',
});

const SECILECEK = `id, kod, ad, aciklama, client_id, rol_sorgu_url, yonlendirme_urileri, cikis_yonlendirme_urileri,
                   backchannel_logout_uri, baslangic_url, aktif, olusturma, guncelleme`;

/** Yeni bir gizli değer: 256 bit rastgele, base64url. */
const yeniGizliDeger = () => randomBytes(32).toString('base64url');

/**
 * Adres denetimi. Yalnızca https; kullanıcı adı/şifre ve "#" parçası yok; standart biçimde yazılmış olmalı
 * (redirect_uri birebir karşılaştırıldığı için "https://Localhost:4001" ile "https://localhost:4001/" farklıdır).
 * Hata metni ya da null döner.
 */
export function adresHatasi(deger) {
  if (deger.length > AZAMI_ADRES) return `en fazla ${AZAMI_ADRES} karakter olabilir`;
  if (/\s/.test(deger)) return 'boşluk içeremez';
  let url;
  try {
    url = new URL(deger);
  } catch {
    return 'geçerli bir adres değil';
  }
  if (url.protocol !== 'https:') return 'https:// ile başlamalı';
  if (url.username || url.password) return 'kullanıcı adı veya şifre içeremez';
  if (url.hash || deger.includes('#')) return '"#" ile başlayan parça içeremez';
  if (url.href !== deger) return `standart biçimde yazılmalı: ${url.href}`;
  return null;
}

const metin = (v) => (typeof v === 'string' ? v.trim() : '');
const satirlar = (v) => metin(v).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

/**
 * Form verisini denetler. { deger, hatalar } döner; hatalar alan adı -> mesaj.
 * @param {object} govde  istek gövdesi
 * @param {{ yeni: boolean }} o  yeni kayıtta kod da denetlenir
 */
export function formuDenetle(govde, { yeni }) {
  const hatalar = {};
  const deger = {
    ad: metin(govde.ad),
    aciklama: metin(govde.aciklama),
    rol_sorgu_url: metin(govde.rol_sorgu_url),
    yonlendirme_urileri: satirlar(govde.yonlendirme_urileri),
    cikis_yonlendirme_urileri: satirlar(govde.cikis_yonlendirme_urileri),
    backchannel_logout_uri: metin(govde.backchannel_logout_uri) || null,
    baslangic_url: metin(govde.baslangic_url),
    aktif: govde.aktif === '1',
  };
  if (yeni) {
    deger.kod = metin(govde.kod);
    if (!KOD_DESENI.test(deger.kod)) hatalar.kod = 'Kod 2-41 karakter olmalı; küçük harf, rakam, "-" ve "_" kullanılabilir, harf ya da rakamla başlamalı.';
  }
  if (!deger.ad || deger.ad.length > 100) hatalar.ad = 'Görünen ad 1-100 karakter olmalı.';
  if (deger.aciklama.length > 300) hatalar.aciklama = 'Açıklama en fazla 300 karakter olabilir.';

  for (const alan of ['rol_sorgu_url', 'baslangic_url', 'backchannel_logout_uri']) {
    const d = deger[alan];
    if (!d) {
      if (alan !== 'backchannel_logout_uri') hatalar[alan] = `${ALANLAR[alan]} zorunlu.`;
      continue;
    }
    const h = adresHatasi(d);
    if (h) hatalar[alan] = `${ALANLAR[alan]}: ${h}.`;
  }
  for (const alan of ['yonlendirme_urileri', 'cikis_yonlendirme_urileri']) {
    const liste = deger[alan];
    if (alan === 'yonlendirme_urileri' && liste.length === 0) hatalar[alan] = 'En az bir dönüş adresi gerekli.';
    else if (liste.length > AZAMI_LISTE) hatalar[alan] = `En fazla ${AZAMI_LISTE} adres yazılabilir.`;
    else if (new Set(liste).size !== liste.length) hatalar[alan] = 'Aynı adres birden fazla kez yazılmış.';
    else {
      for (const a of liste) {
        const h = adresHatasi(a);
        if (h) { hatalar[alan] = `${a.slice(0, 80)}: ${h}.`; break; }
      }
    }
  }
  return { deger, hatalar };
}

const yapanBilgisi = (yapan) => ({ yapan: `${yapan.ad} ${yapan.soyad}`, yapan_sicil: yapan.sicil_no });

export async function uygulamalariListele() {
  const { rows } = await havuz.query(`SELECT ${SECILECEK} FROM uygulamalar ORDER BY aktif DESC, kod`);
  return rows;
}

export async function uygulamaGetir(kod) {
  if (!KOD_DESENI.test(String(kod))) return null;
  const { rows } = await havuz.query(`SELECT ${SECILECEK} FROM uygulamalar WHERE kod = $1`, [kod]);
  return rows[0] ?? null;
}

/** Başarısız (denetimden geçmeyen) yönetici işlemi: yalnızca hatalı alanların ADLARI yazılır. */
export async function basarisizIslemiYaz({ tur, yapan, istek, uygulama = null, hatalar }) {
  await olayYaz({
    tur, sonuc: 'basarisiz', yapanId: yapan.id, uygulamaId: uygulama?.id ?? null, istek,
    ayrinti: { ...yapanBilgisi(yapan), uygulama: uygulama?.kod ?? null, neden: 'gecersiz_form', hatali_alanlar: Object.keys(hatalar) },
  });
}

/**
 * Yeni uygulama kaydı. Kod zaten varsa { hatalar } döner.
 * Başarılıysa { uygulama, clientSecret, rolApiAnahtari } — iki gizli değer YALNIZCA bu cevapta vardır.
 */
export async function uygulamaEkle({ deger, yapan, istek }) {
  const clientSecret = yeniGizliDeger();
  const rolApiAnahtari = yeniGizliDeger();
  const [secretOzeti, anahtarSifreli] = await Promise.all([ozetle(clientSecret), sifrele(rolApiAnahtari)]);

  const { rows } = await havuz.query(
    `INSERT INTO uygulamalar
       (kod, ad, aciklama, client_id, client_secret_ozeti, rol_sorgu_url, rol_api_anahtari_sifreli,
        yonlendirme_urileri, cikis_yonlendirme_urileri, backchannel_logout_uri, baslangic_url, aktif)
     VALUES ($1,$2,$3,$1,$4,$5,$6,$7,$8,$9,$10,$11)
     ON CONFLICT DO NOTHING
     RETURNING ${SECILECEK}`,
    [deger.kod, deger.ad, deger.aciklama, secretOzeti, deger.rol_sorgu_url, anahtarSifreli,
      deger.yonlendirme_urileri, deger.cikis_yonlendirme_urileri, deger.backchannel_logout_uri, deger.baslangic_url, deger.aktif],
  );
  if (!rows[0]) {
    const hatalar = { kod: `"${deger.kod}" kodlu bir uygulama zaten kayıtlı.` };
    await basarisizIslemiYaz({ tur: 'yonetim_uygulama_ekleme', yapan, istek, hatalar });
    return { hatalar };
  }
  const uygulama = rows[0];
  await olayYaz({
    tur: 'yonetim_uygulama_ekleme', sonuc: 'basarili', yapanId: yapan.id, uygulamaId: uygulama.id, istek,
    ayrinti: {
      ...yapanBilgisi(yapan),
      uygulama: uygulama.kod,
      ad: uygulama.ad,
      rol_sorgu_url: uygulama.rol_sorgu_url,
      yonlendirme_urileri: uygulama.yonlendirme_urileri,
      cikis_yonlendirme_urileri: uygulama.cikis_yonlendirme_urileri,
      backchannel_logout_uri: uygulama.backchannel_logout_uri,
      baslangic_url: uygulama.baslangic_url,
      aktif: uygulama.aktif,
    },
  });
  return { uygulama, clientSecret, rolApiAnahtari };
}

const karsilastirilabilir = (v) => (Array.isArray(v) ? JSON.stringify(v) : v ?? null);

/**
 * Uygulamanın düzenlenebilir alanlarını günceller. Değişen her alan, önceki ve sonraki değeriyle
 * olay kaydına yazılır. Değişiklik yoksa hiçbir şey yazılmaz. { uygulama, degisiklikler } döner.
 */
export async function uygulamaGuncelle({ kod, deger, yapan, istek }) {
  const baglanti = await havuz.connect();
  let onceki;
  let sonraki;
  try {
    await baglanti.query('BEGIN');
    const { rows } = await baglanti.query(`SELECT ${SECILECEK} FROM uygulamalar WHERE kod = $1 FOR UPDATE`, [kod]);
    onceki = rows[0];
    if (!onceki) { await baglanti.query('ROLLBACK'); return null; }
    const guncel = await baglanti.query(
      `UPDATE uygulamalar SET ad=$2, aciklama=$3, rol_sorgu_url=$4, yonlendirme_urileri=$5, cikis_yonlendirme_urileri=$6,
              backchannel_logout_uri=$7, baslangic_url=$8, aktif=$9
       WHERE kod = $1 RETURNING ${SECILECEK}`,
      [kod, deger.ad, deger.aciklama, deger.rol_sorgu_url, deger.yonlendirme_urileri, deger.cikis_yonlendirme_urileri,
        deger.backchannel_logout_uri, deger.baslangic_url, deger.aktif],
    );
    sonraki = guncel.rows[0];
    await baglanti.query('COMMIT');
  } catch (hata) {
    await baglanti.query('ROLLBACK');
    throw hata;
  } finally {
    baglanti.release();
  }

  const degisiklikler = {};
  for (const alan of Object.keys(ALANLAR)) {
    if (karsilastirilabilir(onceki[alan]) !== karsilastirilabilir(sonraki[alan])) {
      degisiklikler[alan] = { once: onceki[alan], sonra: sonraki[alan] };
    }
  }
  if (Object.keys(degisiklikler).length) {
    await olayYaz({
      tur: 'yonetim_uygulama_duzenleme', sonuc: 'basarili', yapanId: yapan.id, uygulamaId: sonraki.id, istek,
      ayrinti: { ...yapanBilgisi(yapan), uygulama: sonraki.kod, degisiklikler },
    });
  }
  return { uygulama: sonraki, degisiklikler };
}

/** Yenilenebilen anahtar türleri (adres parçası -> açıklama). */
export const ANAHTAR_TURLERI = Object.freeze({
  'client-secret': {
    ad: 'Client secret',
    sonuc: 'Uygulamanın token alırken kullandığı client secret yenilenir. Eski secret HEMEN geçersiz olur; '
      + 'uygulama yeni değerle güncellenene kadar kullanıcılar uygulamaya giriş yapamaz.',
  },
  'rol-api': {
    ad: 'Rol API anahtarı',
    sonuc: 'Kimlik servisinin rol sorgularken uygulamaya gönderdiği anahtar yenilenir. Uygulama yeni anahtarı '
      + 'tanıyana kadar rol sorgusu reddedilir ve bu uygulamadaki roller rol kartlarında görünmez.',
  },
});

/** Anahtarı yeniler; yeni düz değeri YALNIZCA bu cevapta döndürür. */
export async function anahtarYenile({ kod, tur, yapan, istek }) {
  if (!ANAHTAR_TURLERI[tur]) throw new Error('bilinmeyen anahtar türü');
  const yeni = yeniGizliDeger();
  const sql = tur === 'client-secret'
    ? 'UPDATE uygulamalar SET client_secret_ozeti = $2 WHERE kod = $1 RETURNING id, kod, client_id'
    : 'UPDATE uygulamalar SET rol_api_anahtari_sifreli = $2 WHERE kod = $1 RETURNING id, kod, client_id';
  const saklanan = tur === 'client-secret' ? await ozetle(yeni) : await sifrele(yeni);
  const { rows } = await havuz.query(sql, [kod, saklanan]);
  if (!rows[0]) return null;
  await olayYaz({
    tur: 'yonetim_anahtar_yenileme', sonuc: 'basarili', yapanId: yapan.id, uygulamaId: rows[0].id, istek,
    ayrinti: { ...yapanBilgisi(yapan), uygulama: rows[0].kod, yenilenen: tur === 'client-secret' ? 'client_secret' : 'rol_api' },
  });
  return { uygulama: rows[0], yeniDeger: yeni };
}
