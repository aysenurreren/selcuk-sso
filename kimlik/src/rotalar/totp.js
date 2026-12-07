// İki adımlı doğrulama (TOTP) ekranları.
import express from 'express';
import { havuz } from '../veritabani.js';
import { yapilandirma } from '../yapilandirma.js';
import { csrfDogrula } from '../csrf.js';
import { olayYaz, istemciIp } from '../olay.js';
import { sifrele, coz } from '../gizli-veri.js';
import { kilitKontrol, hataliDeneme } from '../kaba-kuvvet.js';
import { oturumKimliginiYenile } from '../oturum.js';
import { girisiTamamla } from '../giris-tamamla.js';
import { kilitMesaji } from './giris.js';
import {
  yeniSir, kodDogrula, otpauthAdresi, qrSvg, sirGruplu, totpSirri, totpKaydet, totpKapat, adimKullan, kurtarmaKoduKullan,
} from '../totp.js';

export const totpRotalari = express.Router();
const formOku = express.urlencoded({ extended: false, limit: '2kb' });
const KOD_HATASI = 'Kod hatalı veya süresi geçmiş. Uygulamadaki güncel kodu girin.';

async function kullaniciGetir(id) {
  const { rows } = await havuz.query('SELECT id, ad, soyad, ogrenci_no, sicil_no, yonetici, totp_etkin FROM kullanicilar WHERE id = $1 AND aktif', [id]);
  return rows[0] ?? null;
}

/** Kullanıcının Bölüm Başkanı veya Yönetici gibi TOTP zorunluluğu olup olmadığını kontrol eder. */
function totpZorunluMu(kullanici, oturumVeri) {
  if (kullanici?.yonetici) return true;
  const kartlar = oturumVeri?.kartlar ?? [];
  return kartlar.some((k) => yapilandirma.roller.get(k.rol)?.totp_zorunlu);
}

/** Giriş yapılmış oturum (zorunlu kurulum veya kullanıcının isteğe bağlı kurulumu). */
function girisYapilmis(istek, cevap, devam) {
  if (!istek.oturum?.kullaniciId) return cevap.redirect('/giris');
  devam();
}

/** Yalnızca şifresi doğrulanmış ve ikinci faktörü BEKLEYEN oturumlar. */
function ikinciFaktorBekleniyor(istek, cevap, devam) {
  if (!istek.oturum?.kullaniciId) return cevap.redirect('/giris');
  if (istek.oturum.veri.ikinciFaktor !== 'gerekli') return cevap.redirect('/roller');
  devam();
}

/** Yalnızca ikinci faktörü TAMAMLANMIŞ oturumlar. */
function ikinciFaktorTamamlandi(istek, cevap, devam) {
  if (!istek.oturum?.kullaniciId) return cevap.redirect('/giris');
  if (istek.oturum.veri.ikinciFaktor !== 'tamam') return cevap.redirect('/roller');
  devam();
}

const kilitAnahtarlari = (istek) => ({ hesap: `k:${istek.oturum.kullaniciId}`, ip: istemciIp(istek) });

async function kilitliMi(istek) {
  const { hesapKalanSn, ipKalanSn } = await kilitKontrol(kilitAnahtarlari(istek));
  return Math.max(hesapKalanSn, ipKalanSn);
}

async function hataliKod(istek, tur, neden) {
  await olayYaz({ tur, sonuc: 'basarisiz', kullaniciId: istek.oturum.kullaniciId, oturumNo: istek.oturum.oturumNo, istek, ayrinti: { neden } });
  const { hesapKilidi, ipKilidi } = await hataliDeneme(kilitAnahtarlari(istek));
  if (hesapKilidi) {
    await olayYaz({ tur: 'hesap_kilitlendi', sonuc: 'uyari', kullaniciId: istek.oturum.kullaniciId, istek, ayrinti: { kaynak: tur, kilit_sn: hesapKilidi.sure, seviye: hesapKilidi.seviye } });
  }
  if (ipKilidi) await olayYaz({ tur: 'ip_kilitlendi', sonuc: 'uyari', istek, ayrinti: { kaynak: tur, kilit_sn: ipKilidi.sure, seviye: ipKilidi.seviye } });
  return hesapKilidi?.sure ?? ipKilidi?.sure ?? 0;
}

async function ikinciFaktoruTamamla(istek, cevap, olayTuru, ayrinti = {}) {
  istek.oturum.veri.ikinciFaktor = 'tamam';
  await oturumKimliginiYenile(istek, cevap);
  await olayYaz({ tur: olayTuru, sonuc: 'basarili', kullaniciId: istek.oturum.kullaniciId, oturumNo: istek.oturum.oturumNo, istek, ayrinti });
  await girisiTamamla(istek, { ikinciFaktor: true });
}

// ------------------------------------------------------------------ KAYIT (zorunlu, isteğe bağlı ve yeni cihaz)
async function kayitSayfasi(istek, cevap, { mod, hata = null, durum = 200 }) {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (!kullanici) return cevap.redirect('/giris');
  const oturum = istek.oturum.veri;
  if (!oturum.bekleyenTotpSirri) {
    oturum.bekleyenTotpSirri = await sifrele(yeniSir());
    await istek.oturum.kaydet();
  }
  const sir = await coz(oturum.bekleyenTotpSirri);
  const hesapAdi = kullanici.sicil_no ?? kullanici.ogrenci_no;
  const adres = otpauthAdresi(hesapAdi, sir);
  const eylem = mod === 'yeni' ? '/totp/yeni-cihaz' : mod === 'istege_bagli' ? '/totp/etkinlestir' : '/totp/kayit';
  cevap.status(durum).render('totp-kayit', {
    kullanici, csrf: istek.oturum.csrf, mod, hata,
    qr: await qrSvg(adres), adres, sir: sirGruplu(sir), eylem,
  });
}

async function kayitGonder(istek, cevap, mod) {
  const sayfa = (hata, durum) => kayitSayfasi(istek, cevap, { mod, hata, durum });
  const kalan = await kilitliMi(istek);
  if (kalan) return sayfa(kilitMesaji(kalan), 429);

  const bekleyen = istek.oturum.veri.bekleyenTotpSirri;
  if (!bekleyen) return sayfa('Kayıt oturumu bulunamadı; QR kod yenilendi. Lütfen yeniden tarayın.', 400);
  const sir = await coz(bekleyen);
  const adim = kodDogrula(sir, istek.body.kod);
  if (adim === null) {
    const yeniKilit = await hataliKod(istek, 'totp_kayit', 'kod_yanlis');
    return yeniKilit ? sayfa(kilitMesaji(yeniKilit), 429) : sayfa(KOD_HATASI, 401);
  }

  const kurtarmaKodlari = await totpKaydet(istek.oturum.kullaniciId, sir, adim);
  delete istek.oturum.veri.bekleyenTotpSirri;
  if (mod === 'yeni') {
    await istek.oturum.kaydet();
    await olayYaz({ tur: 'totp_yeni_cihaz', sonuc: 'basarili', kullaniciId: istek.oturum.kullaniciId, oturumNo: istek.oturum.oturumNo, istek });
  } else {
    await ikinciFaktoruTamamla(istek, cevap, 'totp_kayit');
  }
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  cevap.set('Cache-Control', 'no-store');
  cevap.render('kurtarma-kodlari', { kullanici, csrf: istek.oturum.csrf, kodlar: kurtarmaKodlari });
}

// Zorunlu kayıt rotaları (Bölüm Başkanı / Yönetici)
totpRotalari.get('/totp/kayit', ikinciFaktorBekleniyor, async (istek, cevap) => {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (kullanici?.totp_etkin) return cevap.redirect('/totp');
  await kayitSayfasi(istek, cevap, { mod: 'ilk' });
});

totpRotalari.post('/totp/kayit', ikinciFaktorBekleniyor, formOku, csrfDogrula, async (istek, cevap) => {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (kullanici?.totp_etkin) return cevap.redirect(303, '/totp');
  await kayitGonder(istek, cevap, 'ilk');
});

// İsteğe bağlı aktifleştirme rotaları (Diğer personel ve öğrenciler için)
totpRotalari.get('/totp/etkinlestir', girisYapilmis, async (istek, cevap) => {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (!kullanici) return cevap.redirect('/giris');
  if (kullanici.totp_etkin) return cevap.redirect('/portal');
  await kayitSayfasi(istek, cevap, { mod: 'istege_bagli' });
});

totpRotalari.post('/totp/etkinlestir', girisYapilmis, formOku, csrfDogrula, async (istek, cevap) => {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (!kullanici) return cevap.redirect('/giris');
  if (kullanici.totp_etkin) return cevap.redirect('/portal');
  await kayitGonder(istek, cevap, 'istege_bagli');
});

// İsteğe bağlı devre dışı bırakma rotası (Bölüm Başkanı ve Yönetici hariç)
totpRotalari.post('/totp/kapat', girisYapilmis, formOku, csrfDogrula, async (istek, cevap) => {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (!kullanici) return cevap.redirect('/giris');

  if (totpZorunluMu(kullanici, istek.oturum.veri)) {
    return cevap.status(403).render('hata', {
      baslik: 'İşlem engellendi',
      mesaj: 'Bölüm Başkanı ve Yönetici rolleri için iki adımlı doğrulama zorunludur, kapatılamaz.',
      geriAdres: '/portal',
    });
  }

  await totpKapat(kullanici.id);
  istek.oturum.veri.ikinciFaktor = 'gereksiz';
  await istek.oturum.kaydet();
  await olayYaz({
    tur: 'totp_devre_disi', sonuc: 'bilgi', kullaniciId: kullanici.id, oturumNo: istek.oturum.oturumNo, istek,
  });
  cevap.redirect(303, '/portal');
});

totpRotalari.get('/totp/yeni-cihaz', ikinciFaktorTamamlandi, (istek, cevap) => kayitSayfasi(istek, cevap, { mod: 'yeni' }));
totpRotalari.post('/totp/yeni-cihaz', ikinciFaktorTamamlandi, formOku, csrfDogrula, (istek, cevap) => kayitGonder(istek, cevap, 'yeni'));

// ------------------------------------------------------------------ DOĞRULAMA
async function dogrulamaSayfasi(istek, cevap, { hata = null, durum = 200 } = {}) {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (!kullanici) return cevap.redirect('/giris');
  if (!kullanici.totp_etkin) return cevap.redirect('/totp/kayit');
  cevap.status(durum).render('totp-dogrula', { kullanici, csrf: istek.oturum.csrf, hata });
}

totpRotalari.get('/totp', ikinciFaktorBekleniyor, (istek, cevap) => dogrulamaSayfasi(istek, cevap));

totpRotalari.post('/totp', ikinciFaktorBekleniyor, formOku, csrfDogrula, async (istek, cevap) => {
  const sayfa = (hata, durum) => dogrulamaSayfasi(istek, cevap, { hata, durum });
  const kalan = await kilitliMi(istek);
  if (kalan) return sayfa(kilitMesaji(kalan), 429);

  const sir = await totpSirri(istek.oturum.kullaniciId);
  if (!sir) return cevap.redirect(303, '/totp/kayit');
  const adim = kodDogrula(sir, istek.body.kod);
  const tekrar = adim !== null && !(await adimKullan(istek.oturum.kullaniciId, adim));
  if (adim === null || tekrar) {
    const yeniKilit = await hataliKod(istek, 'totp_dogrulama', tekrar ? 'tekrar_kullanim' : 'kod_yanlis');
    return yeniKilit ? sayfa(kilitMesaji(yeniKilit), 429) : sayfa(KOD_HATASI, 401);
  }
  await ikinciFaktoruTamamla(istek, cevap, 'totp_dogrulama');
  cevap.redirect(303, '/roller');
});

// ------------------------------------------------------------------ KURTARMA KODU
async function kurtarmaSayfasi(istek, cevap, { hata = null, durum = 200 } = {}) {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (!kullanici) return cevap.redirect('/giris');
  if (!kullanici.totp_etkin) return cevap.redirect('/totp/kayit');
  cevap.status(durum).render('totp-kurtarma', { kullanici, csrf: istek.oturum.csrf, hata });
}

totpRotalari.get('/totp/kurtarma', ikinciFaktorBekleniyor, (istek, cevap) => kurtarmaSayfasi(istek, cevap));

totpRotalari.post('/totp/kurtarma', ikinciFaktorBekleniyor, formOku, csrfDogrula, async (istek, cevap) => {
  const sayfa = (hata, durum) => kurtarmaSayfasi(istek, cevap, { hata, durum });
  const kalanSure = await kilitliMi(istek);
  if (kalanSure) return sayfa(kilitMesaji(kalanSure), 429);

  const { kullanildi, kalan } = await kurtarmaKoduKullan(istek.oturum.kullaniciId, istek.body.kod);
  if (!kullanildi) {
    const yeniKilit = await hataliKod(istek, 'kurtarma_kodu', 'kod_gecersiz_veya_kullanilmis');
    return yeniKilit ? sayfa(kilitMesaji(yeniKilit), 429) : sayfa('Kurtarma kodu geçersiz ya da daha önce kullanılmış.', 401);
  }
  await ikinciFaktoruTamamla(istek, cevap, 'kurtarma_kodu', { kalan_kod: kalan });
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  cevap.render('kurtarma-kullanildi', { kullanici, csrf: istek.oturum.csrf, kalan });
});