// OpenID Connect sağlayıcı uç noktaları (Authorization Code + PKCE).
//
//   GET  /.well-known/openid-configuration   Discovery (OpenID Connect Discovery 1.0)
//   GET  /.well-known/jwks.json              Açık imza anahtarı (RFC 7517)
//   GET  /oidc/authorize                     Yetkilendirme (RFC 6749 §4.1, PKCE RFC 7636, iss RFC 9207)
//   GET  /oidc/authorize/devam               Girişten/rol seçiminden sonra bekleyen isteği sürdürür
//   POST /oidc/token                         Kodu token'larla değiştirir
//   GET|POST /oidc/userinfo                  Erişim token'ı ile kişi bilgisi
//
// Güvenlik kuralları:
//  - PKCE (S256) ZORUNLU; "plain" ya da PKCE'siz istek reddedilir. state ve nonce zorunlu.
//  - Uygulama tanınmıyorsa ya da redirect_uri kayıtlı adreslerden biriyle BİREBİR eşleşmiyorsa
//    hata sayfası gösterilir, hiçbir yere YÖNLENDİRİLMEZ (açık yönlendirme yok).
//  - Kod 60 sn geçerli, tek kullanımlık (atomik GETDEL); yalnızca üretildiği uygulama + dönüş adresi +
//    PKCE doğrulayıcı ile kullanılabilir. Kullanılmış kod yeniden denenirse o koddan verilen
//    erişim token'ları iptal edilir.
//  - Kod yalnızca AKTİF rolün erişebildiği uygulamalar için verilir.
//  - Kodlar, token'lar ve secret'lar hiçbir zaman olay kaydına ya da günlüğe yazılmaz;
//    Redis'te kodun/token'ın kendisi değil SHA-256 özeti anahtar olarak tutulur.
import express from 'express';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { havuz } from '../veritabani.js';
import { redis } from '../redis.js';
import { yapilandirma } from '../yapilandirma.js';
import { olayYaz } from '../olay.js';
import { oturumBaslat } from '../oturum.js';
import { ozetDogrula } from '../sifre-ozeti.js';
import { jwks, imzala, imzaDogrula, ALGORITMA } from './anahtarlar.js';
import { ssoOturumunuKapat } from '../cikis.js';

export const oidcRotalari = express.Router();

const ISS = yapilandirma.issuer;
const UC = {
  authorization_endpoint: `${ISS}/oidc/authorize`,
  token_endpoint: `${ISS}/oidc/token`,
  userinfo_endpoint: `${ISS}/oidc/userinfo`,
  jwks_uri: `${ISS}/.well-known/jwks.json`,
  end_session_endpoint: `${ISS}/oidc/logout`,
};
const KAPSAMLAR = ['openid', 'profile', 'rol'];
const IDDIALAR = ['iss', 'sub', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'sid', 'amr', 'jti', 'name', 'aktif_rol', 'birim', 'ogrenci_no', 'sicil_no'];
const BEKLEYEN_OMUR_MS = 10 * 60 * 1000;

const ozet = (deger) => createHash('sha256').update(deger).digest('base64url');
const kodAnahtari = (kod) => `oidc:kod:${ozet(kod)}`;
const kullanilmisKodAnahtari = (kod) => `oidc:kullanilmis-kod:${ozet(kod)}`;
const erisimAnahtari = (token) => `oidc:erisim:${ozet(token)}`;

async function uygulamaBul(clientId) {
  if (typeof clientId !== 'string' || clientId.length > 100) return null;
  const { rows } = await havuz.query(
    'SELECT id, kod, ad, client_id, client_secret_ozeti, yonlendirme_urileri, cikis_yonlendirme_urileri FROM uygulamalar WHERE client_id = $1 AND aktif',
    [clientId],
  );
  return rows[0] ?? null;
}

// ------------------------------------------------------------------ DISCOVERY + JWKS
oidcRotalari.get('/.well-known/openid-configuration', (_istek, cevap) => {
  cevap.set('Cache-Control', 'public, max-age=3600').json({
    issuer: ISS,
    ...UC,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: [ALGORITMA],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: KAPSAMLAR,
    claims_supported: IDDIALAR,
    claims_parameter_supported: false,
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    authorization_response_iss_parameter_supported: true,
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: true,
    frontchannel_logout_supported: false,
    ui_locales_supported: ['tr-TR'],
  });
});

oidcRotalari.get('/.well-known/jwks.json', (_istek, cevap) => {
  cevap.set('Cache-Control', 'public, max-age=3600').type('application/jwk-set+json').send(JSON.stringify(jwks));
});

// ------------------------------------------------------------------ AUTHORIZE
function hataSayfasi(cevap, durum, mesaj) {
  return cevap.status(durum).render('hata', { baslik: 'Uygulamaya giriş yapılamadı', mesaj, geriAdres: '/' });
}

function hataylaYonlendir(cevap, { redirect_uri: adres, state }, error, aciklama, { araSayfa = false } = {}) {
  const url = new URL(adres);
  url.searchParams.set('error', error);
  if (aciklama) url.searchParams.set('error_description', aciklama);
  if (state) url.searchParams.set('state', state);
  url.searchParams.set('iss', ISS);
  if (araSayfa) return cevap.render('yonlendiriliyor', { adres: url.toString() });
  return cevap.redirect(303, url.toString());
}

const tekDeger = (d) => (typeof d === 'string' ? d : undefined); // tekrarlanan parametre (dizi) kabul edilmez

/**
 * İsteği doğrular. Dönüş: { sayfa: mesaj } (yönlendirme YOK) | { yonlendir: [error, aciklama], istek } | { istek }
 */
async function istegiDogrula(sorgu) {
  const clientId = tekDeger(sorgu.client_id);
  const redirectUri = tekDeger(sorgu.redirect_uri);
  const uygulama = clientId ? await uygulamaBul(clientId) : null;
  if (!uygulama) return { sayfa: 'Uygulama tanınmıyor.', neden: 'bilinmeyen_istemci', clientId };
  // Birebir eşleşme: önek, büyük/küçük harf, sondaki "/", ek sorgu parametresi... hiçbiri kabul edilmez.
  if (!redirectUri || !uygulama.yonlendirme_urileri.includes(redirectUri)) {
    return { sayfa: 'Uygulamanın dönüş adresi kayıtlı değil.', neden: 'yonlendirme_uyusmuyor', uygulama };
  }
  const istek = {
    uygulamaId: uygulama.id, uygulamaKodu: uygulama.kod, client_id: clientId, redirect_uri: redirectUri,
    state: tekDeger(sorgu.state), nonce: tekDeger(sorgu.nonce), scope: tekDeger(sorgu.scope),
    code_challenge: tekDeger(sorgu.code_challenge), code_challenge_method: tekDeger(sorgu.code_challenge_method),
  };
  const kapsamlar = (istek.scope ?? '').split(' ').filter(Boolean);
  const hata = (error, aciklama) => ({ yonlendir: [error, aciklama], istek, uygulama });

  if (sorgu.request !== undefined || sorgu.request_uri !== undefined) return hata('request_not_supported', 'request / request_uri desteklenmez');
  if (tekDeger(sorgu.response_type) !== 'code') return hata('unsupported_response_type', 'Yalnızca response_type=code desteklenir');
  if (sorgu.response_mode !== undefined && sorgu.response_mode !== 'query') return hata('invalid_request', 'Yalnızca response_mode=query desteklenir');
  if (!kapsamlar.includes('openid') || kapsamlar.some((k) => !KAPSAMLAR.includes(k))) return hata('invalid_scope', 'scope "openid" içermeli; desteklenenler: openid profile rol');
  if (!istek.state || istek.state.length > 512) return hata('invalid_request', 'state zorunludur');
  if (!istek.nonce || istek.nonce.length > 512) return hata('invalid_request', 'nonce zorunludur');
  if (!istek.code_challenge) return hata('invalid_request', 'PKCE zorunludur (code_challenge)');
  if (istek.code_challenge_method !== 'S256') return hata('invalid_request', 'Yalnızca code_challenge_method=S256 desteklenir');
  if (!/^[A-Za-z0-9_-]{43}$/.test(istek.code_challenge)) return hata('invalid_request', 'code_challenge biçimi geçersiz');
  return { istek, uygulama };
}

const girisHazirMi = (oturum) => Boolean(
  oturum?.kullaniciId && ['tamam', 'gereksiz'].includes(oturum.veri.ikinciFaktor) && oturum.veri.aktifRol,
);

/** Kodu üretir ve uygulamaya döner. araSayfa: form gönderiminden sonra (CSP form-action) ara sayfa ile. */
async function kodVer(istek, cevap, yetki, { araSayfa }) {
  const oturum = istek.oturum;
  const aktif = oturum.veri.aktifRol;
  const ortak = { kullaniciId: oturum.kullaniciId, oturumNo: oturum.oturumNo, uygulamaId: yetki.uygulamaId, istek };

  if (!aktif.uygulamalar.includes(yetki.uygulamaId)) {
    await olayYaz({ ...ortak, tur: 'yetkilendirme_reddedildi', sonuc: 'basarisiz', ayrinti: { uygulama: yetki.uygulamaKodu, neden: 'aktif_rolde_yok', rol: aktif.rol, birim: aktif.birim } });
    return hataylaYonlendir(cevap, yetki, 'access_denied', 'Bu uygulama aktif rolünüz için tanımlı değil', { araSayfa });
  }

  const kod = randomBytes(32).toString('base64url');
  await redis.set(kodAnahtari(kod), JSON.stringify({
    client_id: yetki.client_id, redirect_uri: yetki.redirect_uri, code_challenge: yetki.code_challenge,
    nonce: yetki.nonce, scope: yetki.scope, kullaniciId: oturum.kullaniciId, oturumNo: oturum.oturumNo,
    rol: aktif.rol, birim: aktif.birim, auth_time: oturum.veri.girisZamani,
    amr: oturum.veri.ikinciFaktor === 'tamam' ? ['pwd', 'otp'] : ['pwd'],
  }), { EX: yapilandirma.guvenlik.kodOmruSn, NX: true });

  // Oturumda girilen uygulamalar (8. adımda çıkış bildirimi için)
  const girilen = oturum.veri.girilenUygulamalar ?? [];
  girilen.push({ uygulamaId: yetki.uygulamaId, kod: yetki.uygulamaKodu, rol: aktif.rol, birim: aktif.birim, zaman: Date.now() });
  oturum.veri.girilenUygulamalar = girilen.slice(-50);
  await oturum.kaydet();
  await olayYaz({ ...ortak, tur: 'yetkilendirme_kodu_verildi', sonuc: 'basarili', ayrinti: { uygulama: yetki.uygulamaKodu, rol: aktif.rol, birim: aktif.birim } });

  const donus = new URL(yetki.redirect_uri);
  donus.searchParams.set('code', kod);
  donus.searchParams.set('state', yetki.state);
  donus.searchParams.set('iss', ISS);
  if (araSayfa) return cevap.render('yonlendiriliyor', { adres: donus.toString() });
  return cevap.redirect(303, donus.toString());
}

oidcRotalari.get('/oidc/authorize', async (istek, cevap) => {
  const sonuc = await istegiDogrula(istek.query);
  if (sonuc.sayfa) {
    await olayYaz({
      tur: 'yetkilendirme_reddedildi', sonuc: 'basarisiz', kullaniciId: istek.oturum?.kullaniciId, uygulamaId: sonuc.uygulama?.id, istek,
      ayrinti: { neden: sonuc.neden, uygulama: sonuc.uygulama?.kod ?? String(sonuc.clientId ?? '').slice(0, 64) },
    });
    return hataSayfasi(cevap, 400, sonuc.sayfa);
  }
  if (sonuc.yonlendir) {
    await olayYaz({
      tur: 'yetkilendirme_reddedildi', sonuc: 'basarisiz', kullaniciId: istek.oturum?.kullaniciId, uygulamaId: sonuc.uygulama.id, istek,
      ayrinti: { neden: sonuc.yonlendir[0], uygulama: sonuc.uygulama.kod },
    });
    return hataylaYonlendir(cevap, sonuc.istek, ...sonuc.yonlendir);
  }

  if (girisHazirMi(istek.oturum)) return kodVer(istek, cevap, sonuc.istek, { araSayfa: false });

  // Giriş / TOTP / rol seçimi tamamlanmamış: isteği oturumda beklet, tamamlanınca /oidc/authorize/devam ile sürdür.
  const oturum = istek.oturum ?? await oturumBaslat(istek, cevap);
  oturum.veri.bekleyenYetkilendirme = { ...sonuc.istek, zaman: Date.now() };
  await oturum.kaydet();
  cevap.redirect(303, oturum.kullaniciId ? '/roller' : '/giris');
});

oidcRotalari.get('/oidc/authorize/devam', async (istek, cevap) => {
  const oturum = istek.oturum;
  const bekleyen = oturum?.veri.bekleyenYetkilendirme;
  if (!bekleyen) return cevap.redirect(oturum?.kullaniciId ? '/portal' : '/giris');
  if (!girisHazirMi(oturum)) return cevap.redirect(oturum.kullaniciId ? '/roller' : '/giris');
  delete oturum.veri.bekleyenYetkilendirme;
  await oturum.kaydet();
  if (Date.now() - bekleyen.zaman > BEKLEYEN_OMUR_MS) {
    return hataSayfasi(cevap, 400, 'Uygulamanın giriş isteğinin süresi doldu. Lütfen uygulamaya yeniden girin.');
  }
  // Uygulama ve dönüş adresi hâlâ geçerli mi (beklerken kaydı değişmiş olabilir)?
  const uygulama = await uygulamaBul(bekleyen.client_id);
  if (!uygulama || !uygulama.yonlendirme_urileri.includes(bekleyen.redirect_uri)) {
    return hataSayfasi(cevap, 400, 'Uygulama ya da dönüş adresi artık kayıtlı değil.');
  }
  return kodVer(istek, cevap, bekleyen, { araSayfa: true });
});

// ------------------------------------------------------------------ TOKEN
function tokenHatasi(cevap, durum, error, aciklama) {
  if (durum === 401) cevap.set('WWW-Authenticate', 'Basic realm="selcuk-sso"');
  return cevap.status(durum).json({ error, ...(aciklama ? { error_description: aciklama } : {}) });
}

/** client_secret_basic ya da client_secret_post. { clientId, secret } | { hata } */
function istemciBilgisi(istek) {
  const basic = istek.get('authorization');
  const postId = istek.body?.client_id;
  const postSecret = istek.body?.client_secret;
  if (basic && postSecret !== undefined) return { hata: 'birden fazla istemci doğrulama yöntemi' };
  if (basic) {
    if (!basic.startsWith('Basic ')) return { hata: 'desteklenmeyen doğrulama' };
    const cozulmus = Buffer.from(basic.slice(6), 'base64').toString('utf8');
    const ayrac = cozulmus.indexOf(':');
    if (ayrac < 0) return { hata: 'Basic biçimi geçersiz' };
    try {
      return { clientId: decodeURIComponent(cozulmus.slice(0, ayrac)), secret: decodeURIComponent(cozulmus.slice(ayrac + 1)) };
    } catch {
      return { hata: 'Basic biçimi geçersiz' };
    }
  }
  if (typeof postId === 'string' && typeof postSecret === 'string') return { clientId: postId, secret: postSecret };
  return { hata: 'istemci doğrulaması yok' };
}

oidcRotalari.post('/oidc/token', express.urlencoded({ extended: false, limit: '8kb' }), async (istek, cevap) => {
  cevap.set('Cache-Control', 'no-store').set('Pragma', 'no-cache');

  const bilgi = istemciBilgisi(istek);
  const uygulama = bilgi.clientId ? await uygulamaBul(bilgi.clientId) : null;
  const dogru = uygulama && typeof bilgi.secret === 'string' && await ozetDogrula(uygulama.client_secret_ozeti, bilgi.secret);
  if (!dogru) {
    await olayYaz({ tur: 'token_reddedildi', sonuc: 'basarisiz', uygulamaId: uygulama?.id, istek, ayrinti: { neden: 'istemci_dogrulanamadi', uygulama: uygulama?.kod ?? null } });
    return tokenHatasi(cevap, 401, 'invalid_client');
  }
  const reddet = async (neden, error = 'invalid_grant', aciklama) => {
    await olayYaz({ tur: 'token_reddedildi', sonuc: 'basarisiz', uygulamaId: uygulama.id, istek, ayrinti: { neden, uygulama: uygulama.kod } });
    return tokenHatasi(cevap, 400, error, aciklama);
  };

  if (istek.body.grant_type !== 'authorization_code') return reddet('desteklenmeyen_grant', 'unsupported_grant_type');
  const kod = typeof istek.body.code === 'string' ? istek.body.code : '';
  if (!kod || kod.length > 200) return reddet('kod_yok');

  // Tek kullanım: kod atomik olarak alınır ve silinir.
  const ham = await redis.getDel(kodAnahtari(kod));
  if (!ham) {
    const kullanilmis = await redis.get(kullanilmisKodAnahtari(kod));
    if (kullanilmis) {
      // KOD TEKRAR KULLANIMI: bu koddan verilmiş erişim token'ları iptal edilir.
      const { erisimTokenOzetleri = [], kullaniciId } = JSON.parse(kullanilmis);
      if (erisimTokenOzetleri.length) await redis.del(erisimTokenOzetleri.map((o) => `oidc:erisim:${o}`));
      await olayYaz({
        tur: 'kod_tekrar_kullanimi', sonuc: 'uyari', kullaniciId, uygulamaId: uygulama.id, istek,
        ayrinti: { uygulama: uygulama.kod, iptal_edilen_erisim_sayisi: erisimTokenOzetleri.length },
      });
      return tokenHatasi(cevap, 400, 'invalid_grant', 'kod daha önce kullanılmış');
    }
    return reddet('kod_gecersiz_veya_suresi_dolmus');
  }
  const veri = JSON.parse(ham);
  const kullanilmisKayit = { client_id: veri.client_id, kullaniciId: veri.kullaniciId, erisimTokenOzetleri: [] };
  const kullanildiOlarakIsaretle = () => redis.set(kullanilmisKodAnahtari(kod), JSON.stringify(kullanilmisKayit), { EX: yapilandirma.guvenlik.kodTekrarIzlemeSn });
  await kullanildiOlarakIsaretle();

  // Kod yalnızca üretildiği uygulama, dönüş adresi ve PKCE doğrulayıcı ile kullanılabilir.
  if (veri.client_id !== uygulama.client_id) return reddet('baska_uygulamanin_kodu');
  if (istek.body.redirect_uri !== veri.redirect_uri) return reddet('yonlendirme_uyusmuyor');
  const dogrulayici = istek.body.code_verifier;
  if (typeof dogrulayici !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(dogrulayici)) return reddet('pkce_dogrulayici_yok', 'invalid_grant', 'code_verifier zorunludur');
  if (ozet(dogrulayici) !== veri.code_challenge) return reddet('pkce_uyusmuyor');

  const { rows } = await havuz.query('SELECT id, ad, soyad, ogrenci_no, sicil_no FROM kullanicilar WHERE id = $1 AND aktif', [veri.kullaniciId]);
  const kisi = rows[0];
  if (!kisi) return reddet('kullanici_pasif');

  // Role göre ilgili numara: öğrenci rolünde öğrenci no, diğer rollerde sicil no (yalnızca biri).
  const numara = veri.rol === 'ogrenci' ? { ogrenci_no: kisi.ogrenci_no } : { sicil_no: kisi.sicil_no };
  const kisiBilgisi = { name: `${kisi.ad} ${kisi.soyad}`, aktif_rol: veri.rol, birim: veri.birim, ...numara };
  const simdi = Math.floor(Date.now() / 1000);
  const idToken = await imzala({
    iss: ISS, sub: kisi.id, aud: uygulama.client_id, exp: simdi + yapilandirma.guvenlik.idTokenOmruSn, iat: simdi,
    auth_time: veri.auth_time, nonce: veri.nonce, sid: veri.oturumNo, amr: veri.amr, jti: randomUUID(),
    ...kisiBilgisi,
  });
  const erisimToken = randomBytes(32).toString('base64url');
  await redis.set(erisimAnahtari(erisimToken), JSON.stringify({
    sub: kisi.id, client_id: uygulama.client_id, scope: veri.scope, sid: veri.oturumNo, ...kisiBilgisi,
  }), { EX: yapilandirma.guvenlik.erisimTokenOmruSn });
  kullanilmisKayit.erisimTokenOzetleri.push(ozet(erisimToken));
  await kullanildiOlarakIsaretle();

  await olayYaz({
    tur: 'token_verildi', sonuc: 'basarili', kullaniciId: kisi.id, oturumNo: veri.oturumNo, uygulamaId: uygulama.id, istek,
    ayrinti: { uygulama: uygulama.kod, rol: veri.rol, birim: veri.birim },
  });
  cevap.json({
    access_token: erisimToken, token_type: 'Bearer', expires_in: yapilandirma.guvenlik.erisimTokenOmruSn,
    id_token: idToken, scope: veri.scope,
  });
});

// ------------------------------------------------------------------ END SESSION (RP-Initiated Logout 1.0)
// Uygulamanın "Çıkış" düğmesi buraya yönlendirir. id_token_hint bu sunucunun imzasıyla doğrulanır
// (süresi dolmuş olabilir: ID token 5 dk, kullanıcı saatler sonra çıkabilir). post_logout_redirect_uri
// YALNIZCA ipucunun ait olduğu uygulamanın kayıtlı adreslerinden biriyle BİREBİR eşleşirse kullanılır.
// İpucu yoksa/geçersizse/başka kişiye aitse açık oturum kapatılmaz; onay sayfası gösterilir
// (başka bir sitenin kullanıcıyı habersizce çıkarmasına karşı) ve hiçbir yere yönlendirilmez.
oidcRotalari.get('/oidc/logout', async (istek, cevap) => {
  const ipucu = tekDeger(istek.query.id_token_hint);
  const donusAdresi = tekDeger(istek.query.post_logout_redirect_uri);
  const state = tekDeger(istek.query.state);
  const clientIdParam = tekDeger(istek.query.client_id);

  let ipucuIddialari = null;
  if (ipucu && ipucu.length < 4096) {
    try {
      const yuk = await imzaDogrula(ipucu);
      if (yuk.iss === ISS && typeof yuk.aud === 'string' && typeof yuk.sub === 'string') ipucuIddialari = yuk;
    } catch { /* imza/biçim geçersiz: ipucu yok sayılır */ }
  }
  const uygulama = ipucuIddialari ? await uygulamaBul(ipucuIddialari.aud) : null;
  const istemciTutarli = !clientIdParam || clientIdParam === ipucuIddialari?.aud;
  const donusGecerli = Boolean(uygulama && istemciTutarli && donusAdresi && uygulama.cikis_yonlendirme_urileri.includes(donusAdresi));

  const oturum = istek.oturum;
  const ayniKisi = Boolean(oturum?.kullaniciId && ipucuIddialari && ipucuIddialari.sub === oturum.kullaniciId);
  const ayrinti = { uygulama: uygulama?.kod ?? null, ipucu_gecerli: Boolean(ipucuIddialari), donus_gecerli: donusGecerli, donus_istendi: Boolean(donusAdresi) };

  if (oturum?.kullaniciId && !ayniKisi) {
    await olayYaz({ tur: 'end_session', sonuc: 'bilgi', kullaniciId: oturum.kullaniciId, oturumNo: oturum.oturumNo, istek, ayrinti: { ...ayrinti, sonuc: 'onay_istendi' } });
    return cevap.render('cikis-onay', { csrf: oturum.csrf });
  }
  if (ayniKisi) {
    await ssoOturumunuKapat(istek, cevap, 'end_session', { uygulama: uygulama?.kod ?? null });
  } else {
    await olayYaz({ tur: 'end_session', sonuc: 'bilgi', istek, ayrinti: { ...ayrinti, sonuc: 'oturum_yoktu' } });
  }

  if (donusGecerli) {
    const url = new URL(donusAdresi);
    if (state) url.searchParams.set('state', state);
    return cevap.redirect(303, url.toString());
  }
  if (donusAdresi) {
    await olayYaz({ tur: 'end_session_yonlendirme_reddedildi', sonuc: 'basarisiz', istek, ayrinti });
    return cevap.status(400).render('cikis-tamam', { mesaj: 'Oturumunuz kapatıldı. Uygulamanın dönüş adresi kayıtlı olmadığı için yönlendirme yapılmadı.' });
  }
  cevap.render('cikis-tamam', { mesaj: 'Oturumunuz kapatıldı.' });
});

// ------------------------------------------------------------------ USERINFO
async function kisiBilgisi(istek, cevap) {
  cevap.set('Cache-Control', 'no-store');
  const baslik = istek.get('authorization') ?? '';
  const token = baslik.startsWith('Bearer ') ? baslik.slice(7).trim() : '';
  const ham = token && token.length < 200 ? await redis.get(erisimAnahtari(token)) : null;
  if (!ham) {
    cevap.set('WWW-Authenticate', 'Bearer realm="selcuk-sso", error="invalid_token"');
    return cevap.status(401).json({ error: 'invalid_token' });
  }
  const { sub, name, aktif_rol, birim, ogrenci_no, sicil_no } = JSON.parse(ham);
  cevap.json({ sub, name, aktif_rol, birim, ...(ogrenci_no !== undefined ? { ogrenci_no } : { sicil_no }) });
}
oidcRotalari.get('/oidc/userinfo', kisiBilgisi);
oidcRotalari.post('/oidc/userinfo', kisiBilgisi);
