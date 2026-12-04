// Tek bir sanal uygulamanın Express uygulaması.
// Rol sorgulama sözleşmesi: POST /sso/roller
import express from 'express';
import { createHash, timingSafeEqual, randomBytes } from 'node:crypto';
import { setTimeout as bekle } from 'node:timers/promises';
import { rolleriBul } from './kisi-veritabani.js';
import { createRemoteJWKSet } from 'jose';
import { yapilandirmaOlustur, yetkilendirmeBaslat, donusuIsle, client } from './oidc-istemci.js';
import { cikisTokeniDogrula, CikisTokeniHatasi, GorulenJtiler } from './cikis-token-dogrulama.js';

/** Test kaydı için: JWT'nin İMZASIZ başlık ve yükü (imza saklanmaz). */
function cozulmusParcalar(token) {
  try {
    const [b, y] = String(token).split('.');
    return { baslik: JSON.parse(Buffer.from(b, 'base64url')), iddialar: JSON.parse(Buffer.from(y, 'base64url')) };
  } catch {
    return { baslik: null, iddialar: null };
  }
}

const kacis = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function cerezOku(istek, ad) {
  for (const parca of (istek.get('cookie') ?? '').split(';')) {
    const [anahtar, ...deger] = parca.trim().split('=');
    if (anahtar === ad) return deger.join('=');
  }
  return null;
}

function sayfa(baslik, govde) {
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${kacis(baslik)}</title><style>body{font-family:system-ui,"Segoe UI",sans-serif;max-width:640px;margin:40px auto;padding:0 16px;color:#2a2a2a}
h1{font-size:22px;border-bottom:3px solid #FAC800;padding-bottom:8px}dt{font-weight:600}button,a{font:inherit}</style></head>
<body><h1>${kacis(baslik)} <small>(sanal uygulama)</small></h1>${govde}</body></html>`;
}

// Sabit süreli karşılaştırma: uzunluk farkını da gizlemek için önce SHA-256 özetleri alınır.
function anahtarEslesiyor(gelen, beklenen) {
  const a = createHash('sha256').update(gelen).digest();
  const b = createHash('sha256').update(beklenen).digest();
  return timingSafeEqual(a, b);
}

function numaraAlaniGecerli(deger) {
  return deger === undefined || deger === null || (typeof deger === 'string' && deger.length > 0 && deger.length <= 64);
}

/**
 * @param {object} p
 * @param {string} p.kod
 * @param {string} p.ad
 * @param {string} p.rolApiAnahtari
 * @param {string} p.veriDizini
 * @param {() => {durum: string, yavasGecikmeMs: number}} p.durumAl  güncel durumu döndürür
 */
export function uygulamaOlustur({ kod, ad, port, rolApiAnahtari, clientSecret, issuer, tarayiciAdresi, veriDizini, durumAl }) {
  const app = express();
  const donusAdresi = `${tarayiciAdresi}/giris-donus`;
  // OIDC yapılandırması (discovery) ilk girişte alınır ve saklanır; alınamazsa sonraki istekte yeniden denenir.
  let yapilandirmaSozu = null;
  const oidcYapilandirmasi = () => {
    yapilandirmaSozu ??= yapilandirmaOlustur({ issuer, clientId: kod, clientSecret }).catch((hata) => {
      yapilandirmaSozu = null;
      throw hata;
    });
    return yapilandirmaSozu;
  };
  app.disable('x-powered-by');
  const gunluk = (mesaj) => console.log(`[${kod}] ${mesaj}`);

  // "yavas" durumu: her isteği geciktir
  app.use(async (_istek, _cevap, devam) => {
    const { durum, yavasGecikmeMs } = durumAl();
    if (durum === 'yavas') await bekle(yavasGecikmeMs);
    devam();
  });

  app.get('/saglik', (_istek, cevap) => {
    cevap.json({ kod, durum: durumAl().durum });
  });

  app.post('/sso/roller', express.json({ limit: '4kb' }), async (istek, cevap) => {
    const baslangic = Date.now();

    const yetki = istek.get('authorization') ?? '';
    const gelenAnahtar = yetki.startsWith('Bearer ') ? yetki.slice(7) : '';
    if (!gelenAnahtar || !anahtarEslesiyor(gelenAnahtar, rolApiAnahtari)) {
      gunluk(`rol sorgusu REDDEDİLDİ: geçersiz API anahtarı (ip=${istek.ip})`);
      return cevap.status(401).json({ hata: 'yetkisiz' });
    }

    const govde = istek.body;
    if (!govde || typeof govde !== 'object' || Array.isArray(govde)
      || !numaraAlaniGecerli(govde.ogrenci_no) || !numaraAlaniGecerli(govde.sicil_no)
      || (!govde.ogrenci_no && !govde.sicil_no)) {
      return cevap.status(400).json({ hata: 'gecersiz_istek', aciklama: 'ogrenci_no ve/veya sicil_no metin ya da null olmalı; en az biri dolu olmalı' });
    }

    const roller = await rolleriBul(veriDizini, kod, { ogrenci_no: govde.ogrenci_no ?? null, sicil_no: govde.sicil_no ?? null });
    gunluk(`rol sorgusu: ogrenci_no=${govde.ogrenci_no ?? '-'} sicil_no=${govde.sicil_no ?? '-'} -> ${roller.length} rol (${Date.now() - baslangic} ms)`);
    cevap.json({ roller });
  });

  // ---------------------------------------------------------------- OIDC istemci sayfaları
  // Oturum sunucu tarafında (bellekte) tutulur; çerezde yalnızca rastgele bir oturum kimliği vardır.
  // Çerez adı uygulamaya özgüdür: localhost'ta çerezler port ayırt etmez.
  const CEREZ = `uyg_${kod}_oturum`;
  const oturumlar = new Map();
  // Yerel oturum süresi SSO oturumundan UZUN OLMAZ: 30 dk hareketsizlik, en fazla auth_time + 8 saat.
  const BOSTA_MS = 30 * 60 * 1000;
  const AZAMI_SN = 8 * 60 * 60;
  function oturumAl(istek) {
    const kimlik = cerezOku(istek, CEREZ);
    const oturum = kimlik ? oturumlar.get(kimlik) : null;
    if (!oturum) return null;
    const simdi = Date.now();
    const authTime = oturum.kullanici?.auth_time;
    if (simdi - oturum.sonErisim > BOSTA_MS || (authTime && simdi / 1000 - authTime > AZAMI_SN)) {
      oturumlar.delete(kimlik);
      return null;
    }
    oturum.sonErisim = simdi;
    return oturum;
  }
  function oturumOlustur(cevap, veri) {
    const kimlik = randomBytes(32).toString('base64url');
    oturumlar.set(kimlik, { ...veri, olusturma: Date.now(), sonErisim: Date.now() });
    cevap.cookie(CEREZ, kimlik, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' });
    return kimlik;
  }
  /** Back-channel logout: verilen sid'e (yoksa sub'a) ait tüm yerel oturumları kapatır. */
  function sidOturumlariniKapat({ sid, sub }) {
    let adet = 0;
    for (const [kimlik, oturum] of oturumlar) {
      const k = oturum.kullanici;
      if (!k) continue;
      if ((sid && k.sid === sid) || (!sid && sub && k.sub === sub)) {
        oturumlar.delete(kimlik);
        adet++;
      }
    }
    return adet;
  }

  // Logout token doğrulaması için JWKS (discovery'deki jwks_uri), tekrar koruması ve test kayıtları
  let jwksKumesi = null;
  const jwksAl = async () => (jwksKumesi ??= createRemoteJWKSet(new URL((await oidcYapilandirmasi()).serverMetadata().jwks_uri)));
  const gorulenJtiler = new GorulenJtiler();
  const sonBildirimler = []; // YALNIZCA sanal uygulama (test aracı): imzasız başlık/yük, en fazla 50
  const guvenlikBasliklari = (_istek, cevap, devam) => {
    cevap.set({
      'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
      // form-action: "Çıkış yap" formu kimlik servisinin end_session adresine yönlendirir.
      'Content-Security-Policy': `default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self' ${new URL(issuer).origin}; frame-ancestors 'none'; base-uri 'none'`,
    });
    devam();
  };
  // Tarayıcıların kendiliğinden istediği simge: boş cevap (CSP ihlali ya da 404 gürültüsü olmasın).
  app.get('/favicon.ico', (_istek, cevap) => cevap.status(204).end());

  app.get('/', guvenlikBasliklari, (istek, cevap) => {
    // Rol ve kimlik YALNIZCA doğrulanmış ID token'dan (sunucu tarafı oturumdan) gelir;
    // URL'deki ya da formdaki hiçbir değer dikkate alınmaz.
    const oturum = oturumAl(istek);
    cevap.type('html').send(sayfa(ad, oturum?.kullanici
      ? `<p id="hosgeldiniz">Hoş geldiniz, ${kacis(oturum.kullanici.name)}. Rolünüz: ${kacis(oturum.kullanici.aktif_rol)}</p>
         <dl><dt>Birim</dt><dd id="birim">${kacis(oturum.kullanici.birim)}</dd>
         <dt>Numara</dt><dd id="numara">${kacis(oturum.kullanici.ogrenci_no ?? oturum.kullanici.sicil_no ?? '')}</dd></dl>
         <form method="post" action="/cikis"><button type="submit" id="cikis-dugmesi">Çıkış yap</button></form>`
      : `<p id="giris-yok">Bu uygulamaya giriş yapmadınız.</p><p><a href="/giris" id="giris-baglantisi">Tek Şifre ile giriş yap</a></p>`));
  });

  app.get('/giris', guvenlikBasliklari, async (_istek, cevap) => {
    const yapilandirma = await oidcYapilandirmasi();
    const { url, bekleyen } = await yetkilendirmeBaslat(yapilandirma, donusAdresi);
    oturumOlustur(cevap, { bekleyen });
    cevap.redirect(303, url.href);
  });

  app.get('/giris-donus', guvenlikBasliklari, async (istek, cevap) => {
    const oturum = oturumAl(istek);
    if (!oturum?.bekleyen) return cevap.status(400).type('html').send(sayfa(ad, '<p id="hata">Giriş isteği bulunamadı. Lütfen yeniden deneyin.</p><p><a href="/giris">Giriş yap</a></p>'));
    const bekleyen = oturum.bekleyen;
    delete oturum.bekleyen; // state/nonce/PKCE tek kullanımlık
    // Gelen adres, Host başlığından değil kayıtlı dönüş adresinden kurulur.
    const gelenUrl = new URL(donusAdresi);
    gelenUrl.search = new URL(istek.originalUrl, donusAdresi).search;
    try {
      const { iddialar, idToken } = await donusuIsle(await oidcYapilandirmasi(), gelenUrl, bekleyen);
      const { sub, name, aktif_rol, birim, ogrenci_no, sicil_no, sid, auth_time } = iddialar;
      oturumlar.delete(cerezOku(istek, CEREZ));
      // idToken yalnızca sunucu tarafında, çıkışta id_token_hint olarak kullanılmak üzere tutulur.
      oturumOlustur(cevap, { kullanici: { sub, name, aktif_rol, birim, ogrenci_no, sicil_no, sid, auth_time }, idToken });
      gunluk(`giriş: ${aktif_rol}@${birim}`);
      cevap.redirect(303, '/');
    } catch (hata) {
      const yetkiYok = hata?.error === 'access_denied';
      gunluk(`giriş reddedildi: ${hata?.error ?? hata?.code ?? hata?.name}`);
      cevap.status(yetkiYok ? 403 : 400).type('html').send(sayfa(ad, yetkiYok
        ? '<p id="hata">Bu uygulamaya aktif rolünüzle erişim yetkiniz yok. Tek Şifre portalından rolünüzü değiştirebilirsiniz.</p>'
        : '<p id="hata">Giriş doğrulanamadı.</p><p><a href="/giris">Yeniden dene</a></p>'));
    }
  });

  // "Çıkış yap": yerel oturum kapatılır, ardından kimlik servisinin end_session adresine gidilir
  // (id_token_hint ile); kimlik servisi SSO oturumunu kapatır, girilen diğer uygulamalara back-channel
  // logout gönderir ve kayıtlı post_logout_redirect_uri'ye (bu uygulamanın ana sayfası) döner.
  app.post('/cikis', guvenlikBasliklari, async (istek, cevap) => {
    const oturum = oturumAl(istek);
    oturumlar.delete(cerezOku(istek, CEREZ));
    cevap.clearCookie(CEREZ, { path: '/' });
    if (!oturum?.idToken) return cevap.redirect(303, '/');
    const url = client.buildEndSessionUrl(await oidcYapilandirmasi(), {
      id_token_hint: oturum.idToken,
      post_logout_redirect_uri: `${tarayiciAdresi}/`,
      state: randomBytes(16).toString('base64url'),
    });
    cevap.redirect(303, url.href);
  });

  // Back-channel logout alıcısı (kimlik servisi sunucudan sunucuya POST eder).
  app.post('/sso/cikis', express.urlencoded({ extended: false, limit: '8kb' }), async (istek, cevap) => {
    cevap.set({ 'Cache-Control': 'no-store' });
    const token = istek.body?.logout_token;
    const kayit = { zaman: new Date().toISOString(), ...cozulmusParcalar(token) };
    try {
      const { sid, sub } = await cikisTokeniDogrula(token, { issuer, clientId: kod, jwks: await jwksAl(), gorulenler: gorulenJtiler });
      kayit.gecerli = true;
      kayit.kapatilan = sidOturumlariniKapat({ sid, sub });
      gunluk(`çıkış bildirimi: ${kayit.kapatilan} yerel oturum kapatıldı`);
      cevap.status(200).end();
    } catch (hata) {
      kayit.gecerli = false;
      kayit.hata = hata instanceof CikisTokeniHatasi ? hata.message : 'doğrulama hatası';
      gunluk(`çıkış bildirimi REDDEDİLDİ: ${kayit.hata}`);
      cevap.status(400).json({ error: 'invalid_request' });
    } finally {
      sonBildirimler.push(kayit);
      if (sonBildirimler.length > 50) sonBildirimler.shift();
    }
  });

  // YALNIZCA SANAL UYGULAMA (test aracı): son alınan çıkış bildirimlerinin İMZASIZ başlık ve yükü.
  // Gerçek uygulamalarda böyle bir uç nokta olmaz. İmza saklanmadığı için token'lar yeniden kullanılamaz.
  app.get('/_sanal/cikis-bildirimleri', (istek, cevap) => {
    const anahtar = istek.get('x-sanal-test-anahtari') ?? '';
    if (!anahtar || !anahtarEslesiyor(anahtar, rolApiAnahtari)) return cevap.status(401).json({ hata: 'yetkisiz' });
    cevap.set('Cache-Control', 'no-store').json({ bildirimler: sonBildirimler, acik_oturum: [...oturumlar.values()].filter((o) => o.kullanici).length });
  });

  app.use((hata, _istek, cevap, _devam) => {
    if (hata.type === 'entity.parse.failed') return cevap.status(400).json({ hata: 'gecersiz_json' });
    gunluk(`HATA: ${hata.message}`);
    cevap.status(500).json({ hata: 'sunucu_hatasi' });
  });

  return app;
}
