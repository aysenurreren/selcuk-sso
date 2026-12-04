// Geliştirme/demo için başlangıç verisini yükler: test kullanıcıları ve 10 sanal uygulamanın kaydı.
// Tekrar çalıştırılabilir (idempotent): var olan kayıtları günceller, TOTP kayıtlarına dokunmaz.
// Kullanım: docker compose exec kimlik node src/tohum.js
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { havuz } from './veritabani.js';
import { gocleriUygula } from './goc.js';
import { ozetle } from './sifre-ozeti.js';
import { sifrele } from './gizli-veri.js';
import { yapilandirma } from './yapilandirma.js';
import { NUMARA_TURLERI, numaraGecerliMi } from './kimlik-bicimleri.js';

if (process.env.NODE_ENV === 'production') {
  console.error('[tohum] Canlı ortamda (NODE_ENV=production) test verisi yüklenmez.');
  process.exit(1);
}

const TOHUM_DIZINI = process.env.TOHUM_DIR ?? '../tohum';
const oku = (dosya) => JSON.parse(readFileSync(join(TOHUM_DIZINI, dosya), 'utf8'));

function ortam(ad) {
  const deger = process.env[ad];
  if (!deger || deger.includes('__URET')) throw new Error(`.env içinde ${ad} eksik (npm run kurulum -- --eksikleri-ekle)`);
  return deger;
}

async function kullanicilariYukle(baglanti) {
  const { kullanicilar } = oku('kullanicilar.json');
  const testOzeti = await ozetle(ortam('TOHUM_TEST_SIFRESI'));
  const yoneticiOzeti = await ozetle(ortam('TOHUM_YONETICI_SIFRESI'));

  for (const k of kullanicilar) {
    for (const tur of NUMARA_TURLERI) {
      if (k[tur] !== null && !numaraGecerliMi(yapilandirma.kimlikBicimleri, tur, k[tur])) {
        throw new Error(`${k.ad} ${k.soyad}: "${k[tur]}" geçerli bir ${yapilandirma.kimlikBicimleri[tur].ad} değil (config/kimlik-bicimleri.json)`);
      }
    }
    const yonetici = k.yonetici === true;
    const ozet = yonetici ? yoneticiOzeti : testOzeti;
    const mevcut = await baglanti.query(
      'SELECT id FROM kullanicilar WHERE ogrenci_no = $1 OR sicil_no = $2',
      [k.ogrenci_no, k.sicil_no],
    );
    if (mevcut.rowCount > 1) throw new Error(`Çakışan kayıtlar: ${k.ad} ${k.soyad}`);
    if (mevcut.rowCount === 1) {
      await baglanti.query(
        `UPDATE kullanicilar SET ogrenci_no=$2, sicil_no=$3, ad=$4, soyad=$5, eposta=$6, sifre_ozeti=$7, yonetici=$8, aktif=true
         WHERE id=$1`,
        [mevcut.rows[0].id, k.ogrenci_no, k.sicil_no, k.ad, k.soyad, k.eposta, ozet, yonetici],
      );
    } else {
      await baglanti.query(
        `INSERT INTO kullanicilar (ogrenci_no, sicil_no, ad, soyad, eposta, sifre_ozeti, yonetici)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [k.ogrenci_no, k.sicil_no, k.ad, k.soyad, k.eposta, ozet, yonetici],
      );
    }
    console.log(`[tohum] Kullanıcı: ${k.ad} ${k.soyad} (${k.senaryo})`);
  }
  return kullanicilar.length;
}

async function uygulamalariYukle(baglanti) {
  const { uygulamalar, adres_sablonlari: sablon } = oku('uygulamalar.json');
  for (const u of uygulamalar) {
    const tarayici = sablon.tarayici.replace('{port}', u.port);
    const sunucu = sablon.sunucu.replace('{port}', u.port);
    const onEk = `SANAL_${u.kod.toUpperCase()}`;
    const secretOzeti = await ozetle(ortam(`${onEk}_CLIENT_SECRET`));
    const apiAnahtariSifreli = await sifrele(ortam(`${onEk}_ROL_API_ANAHTARI`));

    await baglanti.query(
      `INSERT INTO uygulamalar
         (kod, ad, aciklama, client_id, client_secret_ozeti, rol_sorgu_url, rol_api_anahtari_sifreli,
          yonlendirme_urileri, cikis_yonlendirme_urileri, backchannel_logout_uri, baslangic_url, aktif)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,true)
       ON CONFLICT (kod) DO UPDATE SET
         ad=EXCLUDED.ad, aciklama=EXCLUDED.aciklama, client_id=EXCLUDED.client_id,
         client_secret_ozeti=EXCLUDED.client_secret_ozeti, rol_sorgu_url=EXCLUDED.rol_sorgu_url,
         rol_api_anahtari_sifreli=EXCLUDED.rol_api_anahtari_sifreli,
         yonlendirme_urileri=EXCLUDED.yonlendirme_urileri, cikis_yonlendirme_urileri=EXCLUDED.cikis_yonlendirme_urileri,
         backchannel_logout_uri=EXCLUDED.backchannel_logout_uri, baslangic_url=EXCLUDED.baslangic_url, aktif=true`,
      [
        u.kod, u.ad, u.aciklama, u.kod, secretOzeti,
        `${sunucu}/sso/roller`, apiAnahtariSifreli,
        [`${tarayici}/giris-donus`], [`${tarayici}/`],
        `${sunucu}/sso/cikis`, `${tarayici}/giris`,
      ],
    );
    console.log(`[tohum] Uygulama: ${u.kod} — ${u.ad} (${tarayici})`);
  }
  return uygulamalar.length;
}

async function calistir() {
  await gocleriUygula();
  const baglanti = await havuz.connect();
  try {
    await baglanti.query('BEGIN');
    const kSayisi = await kullanicilariYukle(baglanti);
    const uSayisi = await uygulamalariYukle(baglanti);
    await baglanti.query(
      `INSERT INTO olaylar (tur, sonuc, ayrinti) VALUES ('tohum_yuklendi', 'bilgi', $1)`,
      [{ kullanici_sayisi: kSayisi, uygulama_sayisi: uSayisi }],
    );
    await baglanti.query('COMMIT');
    console.log(`[tohum] Tamam: ${kSayisi} kullanıcı, ${uSayisi} uygulama.`);
  } catch (hata) {
    await baglanti.query('ROLLBACK');
    throw hata;
  } finally {
    baglanti.release();
    await havuz.end();
  }
}

calistir().catch((hata) => {
  console.error('[tohum] Hata:', hata.message);
  process.exit(1);
});
