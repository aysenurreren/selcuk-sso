// Rol kartları, rol seçimi, portal ve uygulama geçişi.
//
// Akış: giriş -> GET /roller (roller HER SEFERİNDE uygulamalardan yeniden sorgulanır)
//   - hiç kart yok   -> "Şu an hiçbir uygulamada yetkiniz bulunamadı"
//   - tek kart       -> otomatik seçilir, doğrudan portala gidilir
//   - birden çok     -> kartlar gösterilir, kullanıcı seçer (POST /roller/sec)
//
// Güvenlik: Seçilen rol, sunucunun en son sorgulayıp oturuma yazdığı kart listesinde yoksa
// reddedilir. Portal ve uygulama geçişi de yalnızca oturumdaki aktif rolün uygulamalarına izin verir.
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

/**
 * TOTP gerekir mi? Yönetici ise, rollerinden biri totp_zorunlu ise (config/roller.json) ya da
 * kişi TOTP'yi zaten etkinleştirmişse (kayıtlı bir ikinci faktör her zaman kullanılır).
 */
function totpNedeni(kullanici, kartlar) {
  if (kullanici.yonetici) return 'yonetici';
  const zorunluRol = kartlar.find((k) => yapilandirma.roller.get(k.rol)?.totp_zorunlu);
  if (zorunluRol) return `rol:${zorunluRol.rol}`;
  if (kullanici.totp_etkin) return 'kayitli';
  return null;
}

/** Rol seçildikten sonra: uygulamadan gelen bekleyen bir OIDC isteği varsa onu sürdür, yoksa portal. */
const rolSonrasiAdres = (istek) => (istek.oturum.veri.bekleyenYetkilendirme ? '/oidc/authorize/devam' : '/portal');

async function rolSec(istek, kart) {
  const oturum = istek.oturum;
  oturum.veri.aktifRol = { rol: kart.rol, birim: kart.birim, uygulamalar: kart.uygulamalar };

  // Rol değiştiyse: BAŞKA bir rolle girilmiş uygulamalara back-channel logout gönderilir ve
  // listeden çıkarılır; hiçbir uygulamada eski rolle açık oturum kalmaz.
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

  // --- İKİNCİ FAKTÖR KAPISI: TOTP gerekiyorsa ve tamamlanmadıysa hiçbir kart/portal/uygulama açılmaz.
  // Roller her seferinde yeniden sorgulandığı için, kişi oturum sırasında dekan/bölüm başkanı olursa
  // da burada yakalanır.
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

  // Aktif rol hâlâ geçerliyse uygulama listesi tazelenir; geçersizse kaldırılır.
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
  cevap.render('portal', {
    kullanici,
    aktifRol: { ...aktif, rolAdi: yapilandirma.roller.get(aktif.rol)?.ad ?? aktif.rol, birimAdi: yapilandirma.birimler.get(aktif.birim) ?? aktif.birim },
    birdenFazlaRol: (istek.oturum.veri.kartlar?.length ?? 0) > 1,
    uygulamalar,
    csrf: istek.oturum.csrf,
  });
});

// Portaldan uygulamaya geçiş: yalnızca aktif rolün uygulamalarına izin verilir ve olay kaydına yazılır.
// (OIDC yetkilendirme akışı 7. adımda uygulamanın başlangıç adresinden başlatılacak.)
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
