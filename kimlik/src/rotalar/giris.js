// Giriş, çıkış ve (5. adıma kadar geçici) portal sayfası.
import express from 'express';
import { setTimeout as bekle } from 'node:timers/promises';
import { havuz } from '../veritabani.js';
import { yapilandirma } from '../yapilandirma.js';
import { numaraGecerliMi } from '../kimlik-bicimleri.js';
import { sifreDogrula } from '../sifre/index.js';
import { hesapKimligi, kilitKontrol, hataliDeneme } from '../kaba-kuvvet.js';
import { oturumBaslat } from '../oturum.js';
import { ssoOturumunuKapat } from '../cikis.js';
import { csrfDogrula } from '../csrf.js';
import { olayYaz, istemciIp, numaraOzeti } from '../olay.js';

export const GENEL_HATA = 'Numara veya şifre hatalı.';
const TURLER = { ogrenci: 'ogrenci_no', personel: 'sicil_no' };

export const girisRotalari = express.Router();
const formOku = express.urlencoded({ extended: false, limit: '4kb' });

export function kilitMesaji(kalanSn) {
  const dk = Math.max(1, Math.ceil(kalanSn / 60));
  return `Çok sayıda başarısız deneme yapıldı. Lütfen ${dk} dakika sonra tekrar deneyin.`;
}

function formVerisi(istek, ek = {}) {
  const bicimler = yapilandirma.kimlikBicimleri;
  const desen = (tur) => bicimler[tur].desen.source.replace(/^\^/, '').replace(/\$$/, '');
  return {
    csrf: istek.oturum.csrf,
    tur: 'ogrenci',
    numara: '',
    hata: null,
    bilgi: null,
    desenler: { ogrenci: desen('ogrenci_no'), personel: desen('sicil_no') },
    ...ek,
  };
}

async function kullaniciBul(numaraTuru, numara) {
  // numaraTuru yalnızca sabit iki değerden biridir (TURLER), kullanıcı girdisi değildir.
  const { rows } = await havuz.query(
    `SELECT id, ad, soyad, sifre_ozeti, aktif FROM kullanicilar WHERE ${numaraTuru} = $1`,
    [numara],
  );
  return rows[0] ?? null;
}

girisRotalari.get('/', (istek, cevap) => {
  cevap.redirect(istek.oturum?.kullaniciId ? '/roller' : '/giris');
});

girisRotalari.get('/giris', async (istek, cevap) => {
  if (istek.oturum?.kullaniciId) return cevap.redirect('/roller');
  if (!istek.oturum) await oturumBaslat(istek, cevap);
  const bilgi = istek.query.cikis === '1' ? 'Oturumunuz kapatıldı.' : null;
  cevap.render('giris', formVerisi(istek, { bilgi }));
});

girisRotalari.post('/giris', formOku, csrfDogrula, async (istek, cevap) => {
  const baslangic = performance.now();
  const asgariSureyiBekle = () => bekle(Math.max(0, yapilandirma.guvenlik.asgariYanitMs - (performance.now() - baslangic)));

  const turAdi = istek.body.tur === 'personel' ? 'personel' : 'ogrenci';
  const numaraTuru = TURLER[turAdi];
  const numara = typeof istek.body.numara === 'string' ? istek.body.numara.trim() : '';
  const sifre = typeof istek.body.sifre === 'string' ? istek.body.sifre : '';
  const bicimGecerli = numaraGecerliMi(yapilandirma.kimlikBicimleri, numaraTuru, numara);

  // Kişi var/yok, şifre doğru/yanlış, kilitli/değil: her durumda aynı adımlar çalışır.
  const bulunan = bicimGecerli ? await kullaniciBul(numaraTuru, numara) : null;
  const kullanici = bulunan?.aktif ? bulunan : null;
  const hesap = hesapKimligi(bulunan, numaraTuru, numara, bicimGecerli);
  const ip = istemciIp(istek);
  const kilit = await kilitKontrol({ hesap, ip });
  const sifreDogru = await sifreDogrula(kullanici, sifre);

  // Olay kaydında girilen numara:
  //  - biçim dışıysa hiç yazılmaz (numara alanına yanlışlıkla şifre yazılmış olabilir),
  //  - sistemde kayıtlı değilse HMAC-SHA256 özeti yazılır (yazım hatası, başkasının bilgisi vb. açıkta kalmasın),
  //  - kayıtlı bir kişiye aitse açık yazılır (zaten kullanici_id ile ilişkilidir).
  const girilenNumara = !bicimGecerli ? '[biçim dışı]' : bulunan ? numara : numaraOzeti(numaraTuru, numara);
  const ayrinti = { numara_turu: numaraTuru, girilen_numara: girilenNumara };
  const formuTekrarGoster = (durum, hata) => cevap.status(durum).render('giris', formVerisi(istek, {
    tur: turAdi, numara: bicimGecerli ? numara : '', hata,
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
    // Bu denemeyle kilit oluştuysa kullanıcı bunu hemen öğrensin (kişi var/yok fark etmeksizin aynı davranış).
    const yeniKilit = hesapKilidi?.sure ?? ipKilidi?.sure;
    return yeniKilit ? formuTekrarGoster(429, kilitMesaji(yeniKilit)) : formuTekrarGoster(401, GENEL_HATA);
  }

  // Şifre doğru: oturum kimliği yenilenir (oturum sabitleme saldırısına karşı).
  // Hatalı deneme sayacı burada SIFIRLANMAZ; giriş tamamlanınca (TOTP dahil) sıfırlanır (giris-tamamla.js).
  // Uygulamadan gelinmişse bekleyen OIDC isteği yeni oturuma taşınır (giriş bitince sürdürülür).
  const bekleyenYetkilendirme = istek.oturum?.veri.bekleyenYetkilendirme;
  const oturum = await oturumBaslat(istek, cevap, {
    ...(bekleyenYetkilendirme ? { bekleyenYetkilendirme } : {}),
    kullaniciId: kullanici.id,
    girisNumaraTuru: numaraTuru,
    girisZamani: Math.floor(Date.now() / 1000),
  });
  await olayYaz({ tur: 'giris_basarili', sonuc: 'basarili', kullaniciId: kullanici.id, oturumNo: oturum.oturumNo, istek, ayrinti: { numara_turu: numaraTuru } });
  await asgariSureyiBekle();
  // Roller /roller adresinde sorgulanır (tek kod yolu: girişten sonra da, "Rol değiştir"de de).
  cevap.redirect(303, '/roller');
});

girisRotalari.post('/cikis', formOku, csrfDogrula, async (istek, cevap) => {
  // Oturum kapatılır ve bu oturumda girilen uygulamalara back-channel logout bildirimi gider.
  await ssoOturumunuKapat(istek, cevap, 'cikis');
  cevap.redirect(303, '/giris?cikis=1');
});
