// Rol kartları, rol seçimi, portal ve uygulama geçişi.
import express from 'express';
import { havuz } from '../veritabani.js';
import { yapilandirma } from '../yapilandirma.js';
import { csrfDogrula } from '../csrf.js';
import { olayYaz } from '../olay.js';
import { rolleriSorgula, kartAnahtari } from '../rol-sorgu.js';
import { girisiTamamla, ikinciFaktorTamam } from '../giris-tamamla.js';
import { cikisBildir } from '../oidc/cikis-bildirimi.js';

export const rolRotalari = express.Router();
const formOku = express.urlencoded({ extended: false, limit: '2kb' });

function girisGerekli(istek, cevap, devam) {
  if (!istek.oturum?.kullaniciId) return cevap.redirect('/giris');
  devam();
}

async function kullaniciGetir(id) {
  const { rows } = await havuz.query(
    'SELECT id, ad, soyad, ogrenci_no, sicil_no, yonetici, totp_etkin FROM kullanicilar WHERE id = $1 AND aktif', [id],
  );
  return rows[0] ?? null;
}

// Bölüm Başkanı için zorunlu; diğer tüm kullanıcılar için yalnızca kendi etkinleştirdiyse (totp_etkin) gerekli
function totpNedeni(kullanici, kartlar) {
  const zorunluRol = kartlar.find((k) => k.rol === 'bolum_baskani' || yapilandirma.roller.get(k.rol)?.totp_zorunlu);
  if (zorunluRol) return `rol:${zorunluRol.rol}`;
  if (kullanici.totp_etkin) return 'kayitli';
  return null;
}

const rolSonrasiAdres = (istek) => (istek.oturum.veri.bekleyenYetkilendirme ? '/oidc/authorize/devam' : '/portal');

async function rolSec(istek, kart) {
  const oturum = istek.oturum;
  oturum.veri.aktifRol = { rol: kart.rol, birim: kart.birim, uygulamalar: kart.uygulamalar };

  const girilen = oturum.veri.girilenUygulamalar ?? [];
  const eskiRolle = girilen.filter((g) => g.rol !== kart.rol || g.birim !== kart.birim);
  oturum.veri.girilenUygulamalar = girilen.filter((g) => g.rol === kart.rol && g.birim === kart.birim);
  await oturum.kaydet();
  if (eskiRolle.length) {
    await cikisBildir({ kullaniciId: oturum.kullaniciId, oturumNo: oturum.oturumNo, girilenler: eskiRolle, neden: 'rol_degisimi', istek });
  }
  await olayYaz({
    tur: 'rol_secimi', sonuc: 'basarili', kullaniciId: istek.oturum.kullaniciId, oturumNo: istek.oturum.oturumNo, istek,
    ayrinti: { rol: kart.rol, birim: kart.birim, uygulama_sayisi: kart.uygulamalar.length },
  });
}

rolRotalari.get('/roller', girisGerekli, async (istek, cevap) => {
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (!kullanici) return cevap.redirect('/giris');

  const { kartlar } = await rolleriSorgula(kullanici, { istek, oturumNo: istek.oturum.oturumNo });
  const oturum = istek.oturum.veri;

  const neden = totpNedeni(kullanici, kartlar);
  if (neden && oturum.ikinciFaktor !== 'tamam') {
    oturum.ikinciFaktor = 'gerekli';
    delete oturum.kartlar;
    delete oturum.aktifRol;
    await istek.oturum.kaydet();
    await olayYaz({
      tur: 'totp_gerekli', sonuc: 'bilgi', kullaniciId: kullanici.id, oturumNo: istek.oturum.oturumNo, istek,
      ayrinti: { neden, kayitli: kullanici.totp_etkin },
    });
    return cevap.redirect(303, kullanici.totp_etkin ? '/totp' : '/totp/kayit');
  }
  if (!neden && !oturum.ikinciFaktor) oturum.ikinciFaktor = 'gereksiz';
  await girisiTamamla(istek, { ikinciFaktor: oturum.ikinciFaktor === 'tamam' });

  oturum.kartlar = kartlar.map(({ rol, birim, uygulamalar }) => ({ rol, birim, uygulamalar }));

  if (oturum.aktifRol) {
    const guncel = oturum.kartlar.find((k) => kartAnahtari(k.rol, k.birim) === kartAnahtari(oturum.aktifRol.rol, oturum.aktifRol.birim));
    oturum.aktifRol = guncel ? { ...guncel } : null;
  }
  await istek.oturum.kaydet();

  if (kartlar.length === 0) {
    return cevap.render('yetki-yok', { kullanici, csrf: istek.oturum.csrf });
  }
  if (kartlar.length === 1) {
    await rolSec(istek, oturum.kartlar[0]);
    return cevap.redirect(303, rolSonrasiAdres(istek));
  }
  cevap.render('roller', {
    kullanici,
    kartlar: kartlar.map((k) => ({ ...k, anahtar: kartAnahtari(k.rol, k.birim), uygulamaSayisi: k.uygulamalar.length })),
    aktifAnahtar: oturum.aktifRol ? kartAnahtari(oturum.aktifRol.rol, oturum.aktifRol.birim) : null,
    csrf: istek.oturum.csrf,
  });
});

rolRotalari.post('/roller/sec', girisGerekli, ikinciFaktorTamam, formOku, csrfDogrula, async (istek, cevap) => {
  const secilen = typeof istek.body.kart === 'string' ? istek.body.kart.slice(0, 200) : '';
  const kart = (istek.oturum.veri.kartlar ?? []).find((k) => kartAnahtari(k.rol, k.birim) === secilen);
  if (!kart) {
    await olayYaz({
      tur: 'rol_secimi', sonuc: 'basarisiz', kullaniciId: istek.oturum.kullaniciId, oturumNo: istek.oturum.oturumNo, istek,
      ayrinti: { neden: 'kartlarda_yok', istenen: secilen.slice(0, 100) },
    });
    return cevap.status(403).render('hata', {
      baslik: 'Rol seçilemedi',
      mesaj: 'Seçtiğiniz rol hesabınız için tanımlı değil. Lütfen rol listesinden seçin.',
      geriAdres: '/roller',
    });
  }
  await rolSec(istek, kart);
  cevap.redirect(303, rolSonrasiAdres(istek));
});

rolRotalari.get('/portal', girisGerekli, ikinciFaktorTamam, async (istek, cevap) => {
  const aktif = istek.oturum.veri.aktifRol;
  if (!aktif) return cevap.redirect('/roller');
  const kullanici = await kullaniciGetir(istek.oturum.kullaniciId);
  if (!kullanici) return cevap.redirect('/giris');

  const { rows: uygulamalar } = await havuz.query(
    'SELECT kod, ad, aciklama FROM uygulamalar WHERE aktif AND id = ANY($1::uuid[]) ORDER BY ad',
    [aktif.uygulamalar],
  );
  const kartlar = istek.oturum.veri.kartlar ?? [];
  const totpZorunlu = kartlar.some((k) => k.rol === 'bolum_baskani' || yapilandirma.roller.get(k.rol)?.totp_zorunlu);

  const tumRoller = kartlar.map((k) => ({
    anahtar: kartAnahtari(k.rol, k.birim),
    rolAdi: yapilandirma.roller.get(k.rol)?.ad ?? k.rol,
    birimAdi: yapilandirma.birimler.get(k.birim) ?? k.birim,
    uygulamaSayisi: k.uygulamalar.length,
    aktifMi: k.rol === aktif.rol && k.birim === aktif.birim,
  }));

  cevap.render('portal', {
    kullanici,
    totpZorunlu,
    aktifRol: { ...aktif, rolAdi: yapilandirma.roller.get(aktif.rol)?.ad ?? aktif.rol, birimAdi: yapilandirma.birimler.get(aktif.birim) ?? aktif.birim },
    birdenFazlaRol: kartlar.length > 1,
    tumRoller,
    uygulamalar,
    csrf: istek.oturum.csrf,
  });
});

rolRotalari.get('/git/:kod', girisGerekli, ikinciFaktorTamam, async (istek, cevap) => {
  const aktif = istek.oturum.veri.aktifRol;
  if (!aktif) return cevap.redirect('/roller');
  const { rows } = await havuz.query('SELECT id, kod, baslangic_url FROM uygulamalar WHERE aktif AND kod = $1', [String(istek.params.kod).slice(0, 64)]);
  const uygulama = rows[0];
  const izinli = uygulama && aktif.uygulamalar.includes(uygulama.id);
  await olayYaz({
    tur: 'uygulama_gecisi', sonuc: izinli ? 'basarili' : 'basarisiz',
    kullaniciId: istek.oturum.kullaniciId, oturumNo: istek.oturum.oturumNo, uygulamaId: uygulama?.id, istek,
    ayrinti: { uygulama: uygulama?.kod ?? String(istek.params.kod).slice(0, 64), rol: aktif.rol, birim: aktif.birim, ...(izinli ? {} : { neden: 'aktif_rolde_yok' }) },
  });
  if (!izinli) {
    return cevap.status(403).render('hata', {
      baslik: 'Erişim yok',
      mesaj: 'Bu uygulama seçili rolünüz için tanımlı değil.',
      geriAdres: '/portal',
    });
  }
  cevap.redirect(303, uygulama.baslangic_url);
});
