// YÖNETİCİ İŞLEMİ: Bir kişinin TOTP kaydını ve kurtarma kodlarını sıfırlar, açık oturumlarını kapatır.
// Telefonunu ve kurtarma kodlarını kaybeden kullanıcı için Bilgi İşlem tarafından yapılır.
// Kişi bir sonraki girişinde QR kodla yeniden kayıt olur.
//
// Kullananlar: src/komutlar/totp-sifirla.js (komut satırı) ve yönetim paneli (rotalar/yonetim.js, "TOTP sıfırla" düğmesi).
// İşlem; kim, kimin, ne zaman (olay zamanı) ve hangi kanaldan bilgisiyle olay kaydına yazılır.
import { havuz } from '../veritabani.js';
import { olayYaz } from '../olay.js';
import { kullanicininOturumlariniKapat, acikOturumSayisi } from '../oturum.js';
import { cikisBildir } from '../oidc/cikis-bildirimi.js';

const KISI_ALANLARI = 'id, ad, soyad, sicil_no, ogrenci_no, yonetici, aktif, totp_etkin';
const UUID_DESENI = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export async function kisiBul({ sicilNo = null, ogrenciNo = null }) {
  const [alan, deger] = sicilNo ? ['sicil_no', sicilNo] : ['ogrenci_no', ogrenciNo];
  if (!deger) return null;
  const { rows } = await havuz.query(`SELECT ${KISI_ALANLARI} FROM kullanicilar WHERE ${alan} = $1`, [deger]);
  return rows[0] ?? null;
}

/** Yönetim panelinde kullanıcı satırından gelen kimlikle (UUID) arama. */
export async function kisiBulId(id) {
  if (!UUID_DESENI.test(String(id))) return null;
  const { rows } = await havuz.query(`SELECT ${KISI_ALANLARI} FROM kullanicilar WHERE id = $1`, [id]);
  return rows[0] ?? null;
}

/** Onay ekranında gösterilecek durum bilgisi (gizli değer içermez). */
export async function totpDurumu(kullanici) {
  const { rows } = await havuz.query(
    'SELECT count(*) FILTER (WHERE kullanildi IS NULL)::int AS kalan FROM totp_kurtarma_kodlari WHERE kullanici_id = $1',
    [kullanici.id],
  );
  return { totpEtkin: kullanici.totp_etkin, kalanKurtarmaKodu: rows[0].kalan, acikOturum: await acikOturumSayisi(kullanici.id) };
}

/**
 * @param {object} p
 * @param {object} p.kullanici  sıfırlanacak kişi (kisiBul sonucu)
 * @param {object} p.yapan      işlemi yapan yönetici (kisiBul sonucu; yonetici ve aktif olmalı)
 * @param {'komut_satiri'|'yonetim_paneli'} p.kanal
 * @param {'totp_kodu'|'oturum_totp'} p.yapanDogrulama  yöneticinin kimliği nasıl doğrulandı
 *        (komut: o anda girilen kendi TOTP kodu; panel: TOTP ile tamamlanmış oturum)
 * @param {import('express').Request} [p.istek]
 */
export async function totpKaydiniSifirla({ kullanici, yapan, kanal, yapanDogrulama, istek = null }) {
  if (!yapan?.yonetici || !yapan.aktif) throw new Error('İşlemi yalnızca aktif bir yönetici yapabilir.');
  // Kendi ikinci faktörünü sıfırlamak, ele geçirilmiş bir yönetici oturumunun kalıcı hale gelmesine yol açabilir.
  if (yapan.id === kullanici.id) throw new Error('Yönetici kendi TOTP kaydını sıfırlayamaz; işlemi başka bir yönetici yapmalı.');
  const once = await totpDurumu(kullanici);

  const baglanti = await havuz.connect();
  try {
    await baglanti.query('BEGIN');
    await baglanti.query('DELETE FROM totp_kurtarma_kodlari WHERE kullanici_id = $1', [kullanici.id]);
    await baglanti.query(
      'UPDATE kullanicilar SET totp_etkin = false, totp_sirri_sifreli = NULL, totp_son_adim = NULL WHERE id = $1',
      [kullanici.id],
    );
    await baglanti.query('COMMIT');
  } catch (hata) {
    await baglanti.query('ROLLBACK');
    throw hata;
  } finally {
    baglanti.release();
  }

  // Açık oturumlar kapatılır ve her oturumda girilen uygulamalara back-channel logout gönderilir.
  const kapatilanlar = await kullanicininOturumlariniKapat(kullanici.id);
  const kapatilanOturum = kapatilanlar.length;
  let bildirilenUygulama = 0;
  for (const o of kapatilanlar) {
    const ozet = await cikisBildir({ kullaniciId: kullanici.id, oturumNo: o.oturumNo, girilenler: o.girilenUygulamalar, neden: 'yonetici_islemi', istek });
    bildirilenUygulama += ozet.gonderilen;
  }
  await olayYaz({
    tur: 'totp_sifirlandi', sonuc: 'basarili', kullaniciId: kullanici.id, yapanId: yapan.id, istek,
    ayrinti: {
      kanal,
      yapan: `${yapan.ad} ${yapan.soyad}`,
      yapan_dogrulama: yapanDogrulama ?? null,
      yapan_sicil: yapan.sicil_no,
      onceki_ikinci_faktor_kaydi: once.totpEtkin,
      silinen_kurtarma_kodu: once.kalanKurtarmaKodu,
      kapatilan_oturum: kapatilanOturum,
      bildirilen_uygulama: bildirilenUygulama,
    },
  });
  return { ...once, kapatilanOturum, bildirilenUygulama };
}
