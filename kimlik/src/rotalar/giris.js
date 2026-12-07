// Giriş, çıkış, şifre sıfırlama ve rol yönlendirmesi.
import express from 'express';
import { randomInt } from 'node:crypto';
import { setTimeout as bekle } from 'node:timers/promises';
import { havuz } from '../veritabani.js';
import { yapilandirma } from '../yapilandirma.js';
import { sifreDogrula } from '../sifre/index.js';
import { ozetle } from '../sifre-ozeti.js';
import { hesapKimligi, kilitKontrol, hataliDeneme } from '../kaba-kuvvet.js';
import { oturumBaslat } from '../oturum.js';
import { ssoOturumunuKapat } from '../cikis.js';
import { csrfDogrula } from '../csrf.js';
import { olayYaz, istemciIp, numaraOzeti } from '../olay.js';

export const GENEL_HATA = 'E-posta adresi veya şifre hatalı.';
const EPOSTA_DESENI = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const girisRotalari = express.Router();
const formOku = express.urlencoded({ extended: false, limit: '4kb' });

export function kilitMesaji(kalanSn) {
  const dk = Math.max(1, Math.ceil(kalanSn / 60));
  return `Çok sayıda başarısız deneme yapıldı. Lütfen ${dk} dakika sonra tekrar deneyin.`;
}

function formVerisi(istek, ek = {}) {
  return {
    csrf: istek.oturum.csrf,
    eposta: '',
    hata: null,
    bilgi: null,
    ...ek,
  };
}

async function kullaniciBulEposta(eposta) {
  const { rows } = await havuz.query(
    `SELECT id, ogrenci_no, sicil_no, ad, soyad, eposta, sifre_ozeti, aktif
     FROM kullanicilar
     WHERE LOWER(eposta) = LOWER($1)`,
    [eposta],
  );
  return rows[0] ?? null;
}

girisRotalari.get('/', (istek, cevap) => {
  cevap.redirect(istek.oturum?.kullaniciId ? '/roller' : '/giris');
});

girisRotalari.get('/giris', async (istek, cevap) => {
  if (istek.oturum?.kullaniciId) return cevap.redirect('/roller');
  if (!istek.oturum) await oturumBaslat(istek, cevap);
  let bilgi = null;
  if (istek.query.cikis === '1') bilgi = 'Oturumunuz kapatıldı.';
  if (istek.query.sifre === '1') bilgi = 'Şifreniz başarıyla güncellendi. Yeni şifrenizle giriş yapabilirsiniz.';
  cevap.render('giris', formVerisi(istek, { bilgi }));
});

girisRotalari.post('/giris', formOku, csrfDogrula, async (istek, cevap) => {
  const baslangic = performance.now();
  const asgariSureyiBekle = () => bekle(Math.max(0, yapilandirma.guvenlik.asgariYanitMs - (performance.now() - baslangic)));

  const eposta = typeof istek.body.eposta === 'string' ? istek.body.eposta.trim().toLowerCase() : '';
  const sifre = typeof istek.body.sifre === 'string' ? istek.body.sifre : '';
  const bicimGecerli = eposta.length <= 120 && EPOSTA_DESENI.test(eposta);

  const bulunan = bicimGecerli ? await kullaniciBulEposta(eposta) : null;
  const kullanici = bulunan?.aktif ? bulunan : null;

  const numaraTuru = bulunan
    ? (bulunan.sicil_no ? 'sicil_no' : 'ogrenci_no')
    : (eposta.includes('@ogr.') ? 'ogrenci_no' : 'sicil_no');
  const kimlikDegeri = bulunan ? (bulunan[numaraTuru] ?? eposta) : eposta;

  const hesap = hesapKimligi(bulunan, numaraTuru, kimlikDegeri, bicimGecerli);
  const ip = istemciIp(istek);
  const kilit = await kilitKontrol({ hesap, ip });
  const sifreDogru = await sifreDogrula(kullanici, sifre);

  const girilenBilgi = !bicimGecerli ? '[biçim dışı]' : bulunan ? eposta : numaraOzeti(numaraTuru, eposta);
  const ayrinti = { numara_turu: numaraTuru, girilen_numara: girilenBilgi };
  const formuTekrarGoster = (durum, hata) => cevap.status(durum).render('giris', formVerisi(istek, {
    eposta: bicimGecerli ? eposta : '', hata,
  }));

  const kalanSn = Math.max(kilit.hesapKalanSn, kilit.ipKalanSn);
  if (kalanSn > 0) {
    await olayYaz({
      tur: 'giris_basarisiz', sonuc: 'basarisiz', kullaniciId: bulunan?.id, istek,
      ayrinti: { ...ayrinti, neden: kilit.hesapKalanSn ? 'hesap_kilitli' : 'ip_kilitli', kalan_sn: kalanSn },
    });
    await asgariSureyiBekle();
    return formuTekrarGoster(429, kilitMesaji(kalanSn));
  }

  if (!sifreDogru) {
    const neden = !bicimGecerli ? 'bicim_disi' : !bulunan ? 'kullanici_yok' : !bulunan.aktif ? 'hesap_pasif' : 'sifre_yanlis';
    await olayYaz({ tur: 'giris_basarisiz', sonuc: 'basarisiz', kullaniciId: bulunan?.id, istek, ayrinti: { ...ayrinti, neden } });

    const { hesapKilidi, ipKilidi } = await hataliDeneme({ hesap, ip });
    if (hesapKilidi) {
      await olayYaz({ tur: 'hesap_kilitlendi', sonuc: 'uyari', kullaniciId: bulunan?.id, istek, ayrinti: { ...ayrinti, kilit_sn: hesapKilidi.sure, seviye: hesapKilidi.seviye } });
    }
    if (ipKilidi) {
      await olayYaz({ tur: 'ip_kilitlendi', sonuc: 'uyari', istek, ayrinti: { kilit_sn: ipKilidi.sure, seviye: ipKilidi.seviye } });
    }
    await asgariSureyiBekle();
    const yeniKilit = hesapKilidi?.sure ?? ipKilidi?.sure;
    return yeniKilit ? formuTekrarGoster(429, kilitMesaji(yeniKilit)) : formuTekrarGoster(401, GENEL_HATA);
  }

  const bekleyenYetkilendirme = istek.oturum?.veri.bekleyenYetkilendirme;
  const oturum = await oturumBaslat(istek, cevap, {
    ...(bekleyenYetkilendirme ? { bekleyenYetkilendirme } : {}),
    kullaniciId: kullanici.id,
    girisNumaraTuru: numaraTuru,
    girisZamani: Math.floor(Date.now() / 1000),
  });
  await olayYaz({ tur: 'giris_basarili', sonuc: 'basarili', kullaniciId: kullanici.id, oturumNo: oturum.oturumNo, istek, ayrinti: { numara_turu: numaraTuru } });
  await asgariSureyiBekle();
  cevap.redirect(303, '/roller');
});

// ------------------------------------------------------------------ ŞİFREMİ UNUTTUM
girisRotalari.get('/sifremi-unuttum', async (istek, cevap) => {
  if (istek.oturum?.kullaniciId) return cevap.redirect('/roller');
  if (!istek.oturum) await oturumBaslat(istek, cevap);
  cevap.render('sifremi-unuttum', formVerisi(istek));
});

girisRotalari.post('/sifremi-unuttum', formOku, csrfDogrula, async (istek, cevap) => {
  const eposta = typeof istek.body.eposta === 'string' ? istek.body.eposta.trim().toLowerCase() : '';
  if (!EPOSTA_DESENI.test(eposta)) {
    return cevap.status(400).render('sifremi-unuttum', formVerisi(istek, {
      eposta,
      hata: 'Lütfen geçerli bir kurumsal e-posta adresi girin.',
    }));
  }

  const kullanici = await kullaniciBulEposta(eposta);
  if (!kullanici || !kullanici.aktif) {
    return cevap.status(404).render('sifremi-unuttum', formVerisi(istek, {
      eposta,
      hata: 'Bu e-posta adresine kayıtlı aktif bir hesap bulunamadı.',
    }));
  }

  const kod = String(randomInt(100000, 999999));
  istek.oturum.veri.sifreSifirlama = {
    kullaniciId: kullanici.id,
    eposta: kullanici.eposta,
    kod,
    sonGecerlilik: Date.now() + 10 * 60 * 1000,
  };
  await istek.oturum.kaydet();

  await olayYaz({
    tur: 'sifre_sifirlama_talebi', sonuc: 'bilgi', kullaniciId: kullanici.id, istek,
    ayrinti: { eposta: kullanici.eposta },
  });

  cevap.render('sifre-yenile', {
    csrf: istek.oturum.csrf,
    eposta: kullanici.eposta,
    demoKod: kod,
    hata: null,
  });
});

girisRotalari.post('/sifre-yenile', formOku, csrfDogrula, async (istek, cevap) => {
  const talep = istek.oturum?.veri?.sifreSifirlama;
  if (!talep || Date.now() > talep.sonGecerlilik) {
    return cevap.status(400).render('sifremi-unuttum', formVerisi(istek, {
      hata: 'Şifre sıfırlama oturumunuzun süresi dolmuş. Lütfen yeniden kod isteyin.',
    }));
  }

  const girilenKod = typeof istek.body.kod === 'string' ? istek.body.kod.trim() : '';
  const yeniSifre = typeof istek.body.yeniSifre === 'string' ? istek.body.yeniSifre : '';
  const yeniSifreTekrar = typeof istek.body.yeniSifreTekrar === 'string' ? istek.body.yeniSifreTekrar : '';

  const hataGoster = (hata) => cevap.status(400).render('sifre-yenile', {
    csrf: istek.oturum.csrf,
    eposta: talep.eposta,
    demoKod: talep.kod,
    hata,
  });

  if (girilenKod !== talep.kod) {
    return hataGoster('Doğrulama kodu hatalı. Lütfen 6 haneli kodu kontrol edin.');
  }
  if (yeniSifre.length < 10) {
    return hataGoster('Yeni şifreniz en az 10 karakter uzunluğunda olmalıdır.');
  }
  if (yeniSifre !== yeniSifreTekrar) {
    return hataGoster('Girdiğiniz şifreler birbiriyle eşleşmiyor.');
  }

  const yeniOzet = await ozetle(yeniSifre);
  await havuz.query('UPDATE kullanicilar SET sifre_ozeti = $1 WHERE id = $2', [yeniOzet, talep.kullaniciId]);
  delete istek.oturum.veri.sifreSifirlama;
  await istek.oturum.kaydet();

  await olayYaz({
    tur: 'sifre_degistirildi', sonuc: 'basarili', kullaniciId: talep.kullaniciId, istek,
    ayrinti: { yontem: 'sifremi_unuttum' },
  });

  cevap.redirect(303, '/giris?sifre=1');
});

girisRotalari.post('/cikis', formOku, csrfDogrula, async (istek, cevap) => {
  await ssoOturumunuKapat(istek, cevap, 'cikis');
  cevap.redirect(303, '/giris?cikis=1');
});
