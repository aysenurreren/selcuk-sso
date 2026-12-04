// YÖNETİM PANELİ (/yonetim)
//
//   GET  /yonetim                                   -> /yonetim/uygulamalar
//   GET  /yonetim/uygulamalar                       Uygulama listesi
//   GET  /yonetim/uygulamalar/yeni                  Yeni uygulama formu
//   POST /yonetim/uygulamalar                       Kayıt; client secret + rol API anahtarı BİR KEZ gösterilir
//   GET  /yonetim/uygulamalar/:kod                  Düzenleme formu
//   POST /yonetim/uygulamalar/:kod                  Düzenleme (kod ve client_id değişmez)
//   GET  /yonetim/uygulamalar/:kod/anahtar/:tur     Anahtar yenileme onayı (tur: client-secret | rol-api)
//   POST /yonetim/uygulamalar/:kod/anahtar/:tur     Anahtar yenileme; yeni değer BİR KEZ gösterilir
//   GET  /yonetim/kullanicilar?ara=                 Kullanıcı arama (en fazla 50 satır)
//   GET  /yonetim/kullanicilar/:id/totp-sifirla     TOTP sıfırlama onayı (kişinin adı ve durumu)
//   POST /yonetim/kullanicilar/:id/totp-sifirla     TOTP sıfırlama (kanal: yonetim_paneli)
//
// Erişim: oturum açmış, etkin, "yonetici" bayrağı olan ve bu oturumda TOTP'yi tamamlamış kişi.
// Yetki her istekte veritabanından yeniden okunur (bayrağı kaldırılan yönetici açık oturumla devam edemez).
// Her işlem, yapan yöneticiyle birlikte olay kaydına yazılır. Tüm POST'lar CSRF korumalıdır.
import express from 'express';
import { havuz } from '../veritabani.js';
import { csrfDogrula } from '../csrf.js';
import { olayYaz } from '../olay.js';
import {
  ALANLAR, ANAHTAR_TURLERI, formuDenetle, uygulamalariListele, uygulamaGetir, uygulamaEkle, uygulamaGuncelle,
  anahtarYenile, basarisizIslemiYaz,
} from '../yonetim/uygulama-kaydi.js';
import { kisiBulId, totpDurumu, totpKaydiniSifirla } from '../yonetim/totp-sifirlama.js';

export const yonetimRotalari = express.Router();
const formOku = express.urlencoded({ extended: false, limit: '16kb' });
const AZAMI_SATIR = 50;

async function yoneticiGerekli(istek, cevap, devam) {
  if (!istek.oturum?.kullaniciId) return cevap.redirect('/giris');
  const { rows } = await havuz.query(
    'SELECT id, ad, soyad, sicil_no, ogrenci_no, yonetici, aktif FROM kullanicilar WHERE id = $1 AND aktif',
    [istek.oturum.kullaniciId],
  );
  const kullanici = rows[0];
  if (!kullanici) return cevap.redirect('/giris');
  if (!kullanici.yonetici) {
    await olayYaz({
      tur: 'yonetim_yetkisiz_erisim', sonuc: 'basarisiz', kullaniciId: kullanici.id, oturumNo: istek.oturum.oturumNo, istek,
      ayrinti: { yol: `${istek.baseUrl}${istek.path}`.slice(0, 200), yontem: istek.method },
    });
    return cevap.status(403).render('hata', { baslik: 'Erişim yok', mesaj: 'Yönetim paneline yalnızca yöneticiler girebilir.', geriAdres: '/portal' });
  }
  // Yöneticiler için TOTP zorunludur; tamamlanmadıysa rol ekranı ikinci faktörü ister.
  if (istek.oturum.veri.ikinciFaktor !== 'tamam') return cevap.redirect('/roller');
  istek.yonetici = kullanici;
  devam();
}

yonetimRotalari.use('/yonetim', yoneticiGerekli);

const ortak = (istek, ekVeri) => ({ kullanici: istek.yonetici, csrf: istek.oturum.csrf, ...ekVeri });
const bulunamadi = (cevap, mesaj) => cevap.status(404).render('hata', { baslik: 'Bulunamadı', mesaj, geriAdres: '/yonetim/uygulamalar' });

yonetimRotalari.get('/yonetim', (_istek, cevap) => cevap.redirect('/yonetim/uygulamalar'));

// ------------------------------------------------------------------ UYGULAMALAR
yonetimRotalari.get('/yonetim/uygulamalar', async (istek, cevap) => {
  cevap.render('yonetim-uygulamalar', ortak(istek, { uygulamalar: await uygulamalariListele(), bolum: 'uygulamalar' }));
});

function formSayfasi(istek, cevap, { yeni, uygulama, deger, hatalar = {}, bilgi = null, durum = 200 }) {
  cevap.status(durum).render('yonetim-uygulama-form', ortak(istek, { yeni, uygulama, deger, hatalar, bilgi, ALANLAR, bolum: 'uygulamalar' }));
}

const BOS_FORM = Object.freeze({
  kod: '', ad: '', aciklama: '', rol_sorgu_url: '', yonlendirme_urileri: [], cikis_yonlendirme_urileri: [],
  backchannel_logout_uri: null, baslangic_url: '', aktif: true,
});

yonetimRotalari.get('/yonetim/uygulamalar/yeni', (istek, cevap) => formSayfasi(istek, cevap, { yeni: true, deger: BOS_FORM }));

yonetimRotalari.post('/yonetim/uygulamalar', formOku, csrfDogrula, async (istek, cevap) => {
  const { deger, hatalar } = formuDenetle(istek.body, { yeni: true });
  if (Object.keys(hatalar).length) {
    await basarisizIslemiYaz({ tur: 'yonetim_uygulama_ekleme', yapan: istek.yonetici, istek, hatalar });
    return formSayfasi(istek, cevap, { yeni: true, deger, hatalar, durum: 400 });
  }
  const sonuc = await uygulamaEkle({ deger, yapan: istek.yonetici, istek });
  if (sonuc.hatalar) return formSayfasi(istek, cevap, { yeni: true, deger, hatalar: sonuc.hatalar, durum: 409 });
  // Gizli değerler YALNIZCA bu cevapta gösterilir; oturuma ya da hiçbir yere yazılmaz.
  cevap.render('yonetim-anahtarlar', ortak(istek, {
    uygulama: sonuc.uygulama, baslik: 'Uygulama kaydedildi', bolum: 'uygulamalar',
    anahtarlar: [
      { id: 'yeni-client-secret', ad: ANAHTAR_TURLERI['client-secret'].ad, deger: sonuc.clientSecret },
      { id: 'yeni-rol-api-anahtari', ad: ANAHTAR_TURLERI['rol-api'].ad, deger: sonuc.rolApiAnahtari },
    ],
  }));
});

yonetimRotalari.get('/yonetim/uygulamalar/:kod', async (istek, cevap) => {
  const uygulama = await uygulamaGetir(istek.params.kod);
  if (!uygulama) return bulunamadi(cevap, 'Uygulama bulunamadı.');
  formSayfasi(istek, cevap, { yeni: false, uygulama, deger: uygulama });
});

yonetimRotalari.post('/yonetim/uygulamalar/:kod', formOku, csrfDogrula, async (istek, cevap) => {
  const uygulama = await uygulamaGetir(istek.params.kod);
  if (!uygulama) return bulunamadi(cevap, 'Uygulama bulunamadı.');
  const { deger, hatalar } = formuDenetle(istek.body, { yeni: false });
  if (Object.keys(hatalar).length) {
    await basarisizIslemiYaz({ tur: 'yonetim_uygulama_duzenleme', yapan: istek.yonetici, istek, uygulama, hatalar });
    return formSayfasi(istek, cevap, { yeni: false, uygulama, deger, hatalar, durum: 400 });
  }
  const sonuc = await uygulamaGuncelle({ kod: uygulama.kod, deger, yapan: istek.yonetici, istek });
  if (!sonuc) return bulunamadi(cevap, 'Uygulama bulunamadı.');
  const sayi = Object.keys(sonuc.degisiklikler).length;
  formSayfasi(istek, cevap, {
    yeni: false, uygulama: sonuc.uygulama, deger: sonuc.uygulama,
    bilgi: sayi ? `${sayi} alan güncellendi ve olay kaydına yazıldı.` : 'Değişiklik yok; hiçbir şey kaydedilmedi.',
  });
});

// ------------------------------------------------------------------ ANAHTAR YENİLEME
async function anahtarHazirla(istek, cevap) {
  const tur = ANAHTAR_TURLERI[istek.params.tur] ? istek.params.tur : null;
  const uygulama = tur ? await uygulamaGetir(istek.params.kod) : null;
  if (!uygulama) { bulunamadi(cevap, 'Uygulama ya da anahtar türü bulunamadı.'); return null; }
  return { tur, uygulama };
}

yonetimRotalari.get('/yonetim/uygulamalar/:kod/anahtar/:tur', async (istek, cevap) => {
  const h = await anahtarHazirla(istek, cevap);
  if (!h) return;
  cevap.render('yonetim-anahtar-onay', ortak(istek, { ...h, bilgi: ANAHTAR_TURLERI[h.tur], bolum: 'uygulamalar' }));
});

yonetimRotalari.post('/yonetim/uygulamalar/:kod/anahtar/:tur', formOku, csrfDogrula, async (istek, cevap) => {
  const h = await anahtarHazirla(istek, cevap);
  if (!h) return;
  const sonuc = await anahtarYenile({ kod: h.uygulama.kod, tur: h.tur, yapan: istek.yonetici, istek });
  if (!sonuc) return bulunamadi(cevap, 'Uygulama bulunamadı.');
  cevap.render('yonetim-anahtarlar', ortak(istek, {
    uygulama: h.uygulama, baslik: `${ANAHTAR_TURLERI[h.tur].ad} yenilendi`, bolum: 'uygulamalar',
    anahtarlar: [{ id: h.tur === 'client-secret' ? 'yeni-client-secret' : 'yeni-rol-api-anahtari', ad: ANAHTAR_TURLERI[h.tur].ad, deger: sonuc.yeniDeger }],
  }));
});

// ------------------------------------------------------------------ KULLANICILAR
yonetimRotalari.get('/yonetim/kullanicilar', async (istek, cevap) => {
  const ara = typeof istek.query.ara === 'string' ? istek.query.ara.trim().slice(0, 64) : '';
  const desen = `%${ara.replace(/[\\%_]/g, '\\$&')}%`;
  const { rows } = await havuz.query(
    `SELECT k.id, k.ad, k.soyad, k.ogrenci_no, k.sicil_no, k.yonetici, k.aktif, k.totp_etkin,
            (SELECT count(*)::int FROM totp_kurtarma_kodlari t WHERE t.kullanici_id = k.id AND t.kullanildi IS NULL) AS kalan_kod
     FROM kullanicilar k
     WHERE $1 = '' OR concat_ws(' ', k.ad, k.soyad) ILIKE $2 OR k.ogrenci_no ILIKE $2 OR k.sicil_no ILIKE $2
     ORDER BY k.soyad, k.ad
     LIMIT ${AZAMI_SATIR + 1}`,
    [ara, desen],
  );
  cevap.render('yonetim-kullanicilar', ortak(istek, {
    ara, kisiler: rows.slice(0, AZAMI_SATIR), dahaFazla: rows.length > AZAMI_SATIR, AZAMI_SATIR, bolum: 'kullanicilar',
  }));
});

async function totpHazirla(istek, cevap) {
  const kisi = await kisiBulId(istek.params.id);
  if (!kisi) {
    cevap.status(404).render('hata', { baslik: 'Bulunamadı', mesaj: 'Kişi bulunamadı.', geriAdres: '/yonetim/kullanicilar' });
    return null;
  }
  if (kisi.id === istek.yonetici.id) {
    cevap.status(403).render('hata', {
      baslik: 'İşlem yapılamaz',
      mesaj: 'Kendi TOTP kaydınızı panelden sıfırlayamazsınız; işlemi başka bir yönetici yapmalı. Yeni telefon için "yeni cihaz" kaydını kullanın.',
      geriAdres: '/yonetim/kullanicilar',
    });
    return null;
  }
  return kisi;
}

yonetimRotalari.get('/yonetim/kullanicilar/:id/totp-sifirla', async (istek, cevap) => {
  const kisi = await totpHazirla(istek, cevap);
  if (!kisi) return;
  cevap.render('yonetim-totp-onay', ortak(istek, { kisi, durum: await totpDurumu(kisi), bolum: 'kullanicilar' }));
});

yonetimRotalari.post('/yonetim/kullanicilar/:id/totp-sifirla', formOku, csrfDogrula, async (istek, cevap) => {
  const kisi = await totpHazirla(istek, cevap);
  if (!kisi) return;
  const sonuc = await totpKaydiniSifirla({ kullanici: kisi, yapan: istek.yonetici, kanal: 'yonetim_paneli', yapanDogrulama: 'oturum_totp', istek });
  cevap.render('yonetim-totp-tamam', ortak(istek, { kisi, sonuc, bolum: 'kullanicilar' }));
});
