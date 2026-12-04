// 7. adım kabul testleri: OIDC (Authorization Code + PKCE), token'lar ve uygulama tarafı doğrulama.
// Uygulama tarafı, sanal uygulamaların kullandığı AYNI modülle (openid-client) sınanır.
// Yalnızca TEST hesapları kullanılır.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, createHmac } from 'node:crypto';
import { SignJWT, importPKCS8, jwtVerify, createLocalJWKSet } from 'jose';
import { Tarayici } from './lib/tarayici.mjs';
import { envOku, psql, kilitleriTemizle, kullaniciId, redisCli, sanalDurumlariAyarla } from './lib/altyapi.mjs';
import {
  ISSUER, UYGULAMALAR, clientSecret, kodAnahtari, uygulamaYapilandirmasi, girisliTarayici, yetkilendirmeAdresi,
  kodAl, tokenIstegi, kisiBilgisiIstegi, tokenDegistirenFetch, jwtParcala, donusuIsle,
} from './lib/oidc.mjs';

// Bu dosyanın kullandığı test hesapları: her başlangıçta yalnızca bunların kilit sayaçları temizlenir.
const KILIT_HESAPLARI = ['990100001', '990100002', 'T90001', 'T90002'];

const ENV = envOku();
const ELIF = { tur: 'ogrenci', numara: '990100001' };       // tek rol: ogrenci|BM
const ZEYNEP = { tur: 'personel', numara: 'T90002' };       // danisman|BM, akademik_personel|BM, danisman|FEN
const MERT_O = { tur: 'ogrenci', numara: '990100002' };     // ogrenci|FEN, akademik_personel|BM (aynı kişi)
const MERT_P = { tur: 'personel', numara: 'T90001' };
const OBS = UYGULAMALAR.obs;

const simdi = () => psql('SELECT coalesce(max(id), 0) FROM olaylar')[0];
const olaylar = (tur, sonra) => psql(`SELECT ayrinti::text FROM olaylar WHERE tur = '${tur}' AND id > ${sonra} ORDER BY id`).map((s) => JSON.parse(s));
const gecerliParametreler = (ek = {}) => ({
  response_type: 'code', client_id: 'obs', redirect_uri: OBS.donus, scope: 'openid profile rol',
  state: 'durum-123', nonce: 'nonce-456', code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256', ...ek,
});

before(async () => { kilitleriTemizle(KILIT_HESAPLARI); await sanalDurumlariAyarla({}); });
after(() => kilitleriTemizle(KILIT_HESAPLARI));

// ---------------------------------------------------------------------------
describe('Discovery ve JWKS (standart uyumluluk)', () => {
  let belge;
  before(async () => { belge = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json(); });

  test('discovery zorunlu alanları içeriyor ve adresler issuer altında', () => {
    for (const alan of ['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri', 'response_types_supported', 'subject_types_supported', 'id_token_signing_alg_values_supported']) {
      assert.ok(belge[alan], `${alan} yok`);
    }
    assert.equal(belge.issuer, ISSUER);
    for (const alan of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri']) assert.ok(belge[alan].startsWith(`${ISSUER}/`), alan);
    assert.deepEqual(belge.response_types_supported, ['code']);
    assert.deepEqual(belge.id_token_signing_alg_values_supported, ['ES256']);
    assert.deepEqual(belge.code_challenge_methods_supported, ['S256']);
    assert.equal(belge.authorization_response_iss_parameter_supported, true);
    assert.ok(!JSON.stringify(belge).includes('"none"'), 'alg none ilan edilmiş');
  });

  test('standart kütüphane (openid-client) discovery ile yapılandırılabiliyor', async () => {
    const y = await uygulamaYapilandirmasi('obs');
    assert.equal(y.serverMetadata().issuer, ISSUER);
  });

  test('JWKS: yalnızca açık EC P-256 anahtarı (alg ES256, use sig, kid); özel bileşen yok', async () => {
    const c = await fetch(`${ISSUER}/.well-known/jwks.json`);
    assert.equal(c.status, 200);
    assert.match(c.headers.get('content-type'), /application\/(jwk-set\+)?json/);
    const { keys } = await c.json();
    assert.equal(keys.length, 1);
    const [k] = keys;
    assert.deepEqual({ kty: k.kty, crv: k.crv, alg: k.alg, use: k.use }, { kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' });
    assert.equal(k.kid, ENV.OIDC_IMZA_ANAHTARI_KID);
    assert.equal(k.d, undefined, 'özel anahtar bileşeni yayınlanmış');
    // Yayınlanan açık anahtar .env'deki özel anahtarın gerçekten eşi mi?
    const beklenen = createPublicKey(Buffer.from(ENV.OIDC_IMZA_ANAHTARI_B64, 'base64').toString('utf8')).export({ format: 'jwk' });
    assert.deepEqual({ x: k.x, y: k.y }, { x: beklenen.x, y: beklenen.y });
  });
});

// ---------------------------------------------------------------------------
describe('Dönüş adresi ve istemci: açık yönlendirme yok', () => {
  let t;
  before(async () => { t = await girisliTarayici(ELIF); });

  const kayitsizAdresler = [
    ['sondaki /', `${OBS.donus}/`], ['ek sorgu', `${OBS.donus}?x=1`], ['parça', `${OBS.donus}#x`],
    ['büyük harf ana bilgisayar', OBS.donus.replace('localhost', 'LOCALHOST')], ['http', OBS.donus.replace('https:', 'http:')],
    ['başka uygulamanın adresi', UYGULAMALAR.pbs.donus], ['başka site', 'https://kotu.example/giris-donus'],
    ['protokolsüz', '//kotu.example/giris-donus'], ['önek eşleşmesi', `${OBS.donus}-kotu`], ['boş', ''],
  ];
  for (const [ad, adres] of kayitsizAdresler) {
    test(`kayıtsız dönüş adresi (${ad}) reddediliyor ve YÖNLENDİRİLMİYOR`, async () => {
      const c = await t.istek(yetkilendirmeAdresi(gecerliParametreler({ redirect_uri: adres })));
      assert.equal(c.durum, 400);
      assert.equal(c.konum, null, `Location başlığı var: ${c.konum}`);
      assert.match(c.govde, /dönüş adresi kayıtlı değil/);
    });
  }

  test('aynı parametre iki kez verilirse (redirect_uri) reddediliyor, yönlendirilmiyor', async () => {
    const c = await t.istek(yetkilendirmeAdresi(gecerliParametreler({ redirect_uri: [OBS.donus, 'https://kotu.example/'] })));
    assert.equal(c.durum, 400);
    assert.equal(c.konum, null);
  });

  test('tanınmayan uygulama reddediliyor, yönlendirilmiyor', async () => {
    const c = await t.istek(yetkilendirmeAdresi(gecerliParametreler({ client_id: 'olmayan-uygulama' })));
    assert.equal(c.durum, 400);
    assert.equal(c.konum, null);
  });
});

// ---------------------------------------------------------------------------
describe('PKCE (S256 zorunlu), state ve nonce', () => {
  let t;
  before(async () => { t = await girisliTarayici(ELIF); });

  const hataBekle = (c, beklenen) => {
    assert.equal(c.durum, 303);
    const u = new URL(c.konum);
    assert.equal(`${u.origin}${u.pathname}`, OBS.donus, 'hata kayıtlı dönüş adresine gitmeli');
    assert.equal(u.searchParams.get('error'), beklenen);
    assert.equal(u.searchParams.get('code'), null, 'hata durumunda kod verildi');
    return u;
  };

  for (const [ad, ek] of [
    ['PKCE yok', { code_challenge: undefined, code_challenge_method: undefined }],
    ['code_challenge_method=plain', { code_challenge_method: 'plain' }],
    ['code_challenge_method yok (varsayılan plain)', { code_challenge_method: undefined }],
    ['code_challenge biçimi bozuk', { code_challenge: 'kisa' }],
    ['state yok', { state: undefined }],
    ['nonce yok', { nonce: undefined }],
  ]) {
    test(`${ad}: istek reddediliyor (invalid_request), kod verilmiyor`, async () => {
      const u = hataBekle(await t.istek(yetkilendirmeAdresi(gecerliParametreler(ek))), 'invalid_request');
      // state gönderildiyse hata yanıtında geri döner (uygulama isteği eşleştirebilsin)
      if (!('state' in ek)) assert.equal(u.searchParams.get('state'), 'durum-123');
    });
  }

  test('scope "openid" içermiyorsa invalid_scope; response_type=token ise unsupported_response_type', async () => {
    hataBekle(await t.istek(yetkilendirmeAdresi(gecerliParametreler({ scope: 'profile' }))), 'invalid_scope');
    hataBekle(await t.istek(yetkilendirmeAdresi(gecerliParametreler({ response_type: 'token' }))), 'unsupported_response_type');
  });

  test('yanlış ya da eksik code_verifier ile kod token\'a çevrilemiyor', async () => {
    for (const dogrulayici of ['b'.repeat(43), undefined]) {
      const { kod } = await kodAl(t, 'obs');
      const c = await tokenIstegi({ kod, dogrulayici, redirectUri: OBS.donus, clientId: 'obs', secret: clientSecret('obs') });
      assert.equal(c.durum, 400);
      assert.equal(c.govde.error, 'invalid_grant');
    }
  });

  test('nonce ID token\'da dönüyor; uygulama yanlış nonce\'u ve yanlış state\'i reddediyor', async () => {
    const a = await kodAl(t, 'obs');
    const { iddialar } = await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen);
    assert.equal(iddialar.nonce, a.bekleyen.nonce);

    const b = await kodAl(t, 'obs');
    await assert.rejects(() => donusuIsle(b.yapilandirma, b.gelenUrl, { ...b.bekleyen, nonce: 'baska-nonce' }), 'yanlış nonce kabul edildi');
    const c = await kodAl(t, 'obs');
    await assert.rejects(() => donusuIsle(c.yapilandirma, c.gelenUrl, { ...c.bekleyen, state: 'baska-state' }), 'yanlış state kabul edildi');
  });

  test('dönüşte "iss" parametresi var (RFC 9207) ve yanlış iss reddediliyor', async () => {
    const a = await kodAl(t, 'obs');
    assert.equal(a.gelenUrl.searchParams.get('iss'), ISSUER);
    a.gelenUrl.searchParams.set('iss', 'https://kotu.example');
    await assert.rejects(() => donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen));
  });
});

// ---------------------------------------------------------------------------
describe('Yetkilendirme kodu: 60 sn, tek kullanım, uygulamaya/dönüş adresine/PKCE\'ye bağlı', () => {
  let t;
  before(async () => { t = await girisliTarayici(ELIF); });

  test('kod Redis\'te en fazla 60 sn yaşıyor (kodun kendisi değil özeti saklanıyor)', async () => {
    const { kod } = await kodAl(t, 'obs');
    const ttl = Number(redisCli('TTL', kodAnahtari(kod)));
    assert.ok(ttl > 55 && ttl <= 60, `TTL ${ttl}`);
    assert.equal(redisCli('EXISTS', `oidc:kod:${kod}`), '0', 'kod Redis\'te açık anahtar olarak duruyor');
  });

  test('kod ikinci kez kullanılamıyor; tekrar denenince o koddan verilen erişim token\'ı İPTAL ediliyor', async () => {
    const oncesi = simdi();
    const a = await kodAl(t, 'obs');
    const { erisimToken } = await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen);
    assert.equal((await kisiBilgisiIstegi(erisimToken)).durum, 200, 'erişim token\'ı ilk başta çalışmalı');
    const ikinci = await tokenIstegi({ kod: a.kod, dogrulayici: a.bekleyen.kodDogrulayici, redirectUri: OBS.donus, clientId: 'obs', secret: clientSecret('obs') });
    assert.equal(ikinci.durum, 400);
    assert.equal(ikinci.govde.error, 'invalid_grant');
    const sonra = await kisiBilgisiIstegi(erisimToken);
    assert.equal(sonra.durum, 401, 'tekrar kullanım sonrası erişim token\'ı hâlâ geçerli');
    assert.match(sonra.basliklar.get('www-authenticate'), /invalid_token/);
    const kayit = olaylar('kod_tekrar_kullanimi', oncesi);
    assert.equal(kayit.length, 1);
    assert.equal(kayit[0].iptal_edilen_erisim_sayisi, 1);
  });

  test('kod başka bir uygulamanın kimlik bilgileriyle kullanılamıyor', async () => {
    const { kod, bekleyen } = await kodAl(t, 'obs');
    const c = await tokenIstegi({ kod, dogrulayici: bekleyen.kodDogrulayici, redirectUri: OBS.donus, clientId: 'pbs', secret: clientSecret('pbs') });
    assert.equal(c.durum, 400);
    assert.equal(c.govde.error, 'invalid_grant');
  });

  test('kod farklı bir dönüş adresiyle kullanılamıyor', async () => {
    const { kod, bekleyen } = await kodAl(t, 'obs');
    const c = await tokenIstegi({ kod, dogrulayici: bekleyen.kodDogrulayici, redirectUri: `${OBS.donus}?x=1`, clientId: 'obs', secret: clientSecret('obs') });
    assert.equal(c.durum, 400);
    assert.equal(c.govde.error, 'invalid_grant');
  });

  test('60 sn geçince kod geçersiz (gerçek bekleme: 61 sn)', { timeout: 90_000 }, async () => {
    const { kod, bekleyen } = await kodAl(t, 'obs');
    await new Promise((r) => setTimeout(r, 61_000));
    const c = await tokenIstegi({ kod, dogrulayici: bekleyen.kodDogrulayici, redirectUri: OBS.donus, clientId: 'obs', secret: clientSecret('obs') });
    assert.equal(c.durum, 400);
    assert.equal(c.govde.error, 'invalid_grant');
  });
});

// ---------------------------------------------------------------------------
describe('Token uç noktası istemci doğrulaması', () => {
  let t;
  before(async () => { t = await girisliTarayici(ELIF); });

  test('yanlış client_secret: 401 invalid_client', async () => {
    const { kod, bekleyen } = await kodAl(t, 'obs');
    const c = await tokenIstegi({ kod, dogrulayici: bekleyen.kodDogrulayici, redirectUri: OBS.donus, clientId: 'obs', secret: 'yanlis' });
    assert.equal(c.durum, 401);
    assert.equal(c.govde.error, 'invalid_client');
    assert.match(c.basliklar.get('www-authenticate'), /^Basic/);
  });

  test('istemci doğrulaması olmadan: 401', async () => {
    const { kod, bekleyen } = await kodAl(t, 'obs');
    const c = await tokenIstegi({ kod, dogrulayici: bekleyen.kodDogrulayici, redirectUri: OBS.donus, clientId: 'obs', secret: '', yontem: 'yok' });
    assert.equal(c.durum, 401);
  });

  test('client_secret_post da destekleniyor; token cevabı önbelleğe alınmıyor', async () => {
    const { kod, bekleyen } = await kodAl(t, 'obs');
    const c = await tokenIstegi({ kod, dogrulayici: bekleyen.kodDogrulayici, redirectUri: OBS.donus, clientId: 'obs', secret: clientSecret('obs'), yontem: 'post' });
    assert.equal(c.durum, 200);
    assert.equal(c.govde.token_type, 'Bearer');
    assert.equal(c.basliklar.get('cache-control'), 'no-store');
  });

  test('desteklenmeyen grant_type reddediliyor', async () => {
    const c = await tokenIstegi({ kod: 'x', redirectUri: OBS.donus, clientId: 'obs', secret: clientSecret('obs'), ek: { grant_type: 'password' } });
    assert.equal(c.govde.error, 'unsupported_grant_type');
  });
});

// ---------------------------------------------------------------------------
describe('Kod yalnızca aktif rolün uygulamaları için', () => {
  test('Zeynep danışman@BM iken PBS için kod alamıyor (access_denied); rol değiştirince alabiliyor', async () => {
    const oncesi = simdi();
    const t = await girisliTarayici(ZEYNEP, 'danisman|BM');
    const pbs = await kodAl(t, 'pbs');
    assert.equal(pbs.kod, null, 'aktif rolde olmayan uygulamaya kod verildi');
    assert.equal(new URL(pbs.cevap.konum).searchParams.get('error'), 'access_denied');
    assert.ok((await kodAl(t, 'obs')).kod, 'aktif roldeki uygulamaya kod verilmedi');

    await t.istek('/roller');
    await t.istek('/roller/sec', { method: 'POST', form: { _csrf: t.sonCsrf, kart: 'akademik_personel|BM' } });
    assert.ok((await kodAl(t, 'pbs')).kod, 'rol değiştikten sonra PBS kodu verilmedi');
    assert.equal((await kodAl(t, 'obs')).kod, null, 'eski rolün uygulamasına kod verildi');

    const reddedilen = olaylar('yetkilendirme_reddedildi', oncesi).filter((o) => o.neden === 'aktif_rolde_yok');
    assert.equal(reddedilen.length, 2);
  });
});

// ---------------------------------------------------------------------------
describe('ID token içeriği', () => {
  const IZINLI = ['iss', 'sub', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'sid', 'amr', 'jti', 'name', 'aktif_rol', 'birim'];

  test('Mert öğrenci rolüyle: yalnızca izin verilen alanlar + ogrenci_no; sicil_no YOK', async () => {
    const t = await girisliTarayici(MERT_O, 'ogrenci|FEN');
    const a = await kodAl(t, 'lisansustu');
    const { iddialar, idToken } = await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen);
    assert.deepEqual(Object.keys(iddialar).sort(), [...IZINLI, 'ogrenci_no'].sort());
    assert.equal(iddialar.ogrenci_no, MERT_O.numara);
    assert.equal(iddialar.aktif_rol, 'ogrenci');
    assert.equal(iddialar.birim, 'FEN');
    assert.equal(iddialar.name, 'Mert Kaya (Test)');
    assert.equal(iddialar.iss, ISSUER);
    assert.equal(iddialar.aud, 'lisansustu');
    assert.equal(iddialar.exp - iddialar.iat, 300);
    const { baslik } = jwtParcala(idToken);
    assert.deepEqual({ alg: baslik.alg, kid: baslik.kid }, { alg: 'ES256', kid: ENV.OIDC_IMZA_ANAHTARI_KID });
  });

  test('aynı kişi personel rolüyle: sicil_no var, ogrenci_no YOK; sub (UUID) iki rolde aynı ve değişmiyor', async () => {
    const t1 = await girisliTarayici(MERT_O, 'ogrenci|FEN');
    const a = await kodAl(t1, 'uzem');
    const ogrenci = (await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen)).iddialar;
    const t2 = await girisliTarayici(MERT_P, 'akademik_personel|BM');
    const b = await kodAl(t2, 'uzem');
    const personel = (await donusuIsle(b.yapilandirma, b.gelenUrl, b.bekleyen)).iddialar;
    assert.equal(personel.sicil_no, MERT_P.numara);
    assert.equal(personel.ogrenci_no, undefined);
    assert.equal(personel.aktif_rol, 'akademik_personel');
    assert.equal(personel.sub, ogrenci.sub, 'sub role/numaraya göre değişti');
    assert.match(personel.sub, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    assert.equal(personel.sub, kullaniciId('sicil_no', MERT_P.numara));
    assert.notEqual(personel.sid, ogrenci.sid);
  });

  test('ID token jose ile JWKS\'e karşı bağımsız olarak da doğrulanıyor', async () => {
    const t = await girisliTarayici(ELIF);
    const a = await kodAl(t, 'obs');
    const { idToken } = await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen);
    const jwks = await (await fetch(`${ISSUER}/.well-known/jwks.json`)).json();
    const { payload } = await jwtVerify(idToken, createLocalJWKSet(jwks), { issuer: ISSUER, audience: 'obs', algorithms: ['ES256'] });
    assert.equal(payload.aktif_rol, 'ogrenci');
  });

  test('userinfo aynı kişi bilgisini döndürüyor (başka kişisel bilgi yok)', async () => {
    const t = await girisliTarayici(ELIF);
    const a = await kodAl(t, 'obs');
    const { erisimToken, iddialar } = await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen);
    const c = await kisiBilgisiIstegi(erisimToken);
    assert.equal(c.durum, 200);
    assert.deepEqual(c.govde, { sub: iddialar.sub, name: iddialar.name, aktif_rol: 'ogrenci', birim: 'BM', ogrenci_no: ELIF.numara });
    assert.equal((await kisiBilgisiIstegi('sahte-token')).durum, 401);
  });
});

// ---------------------------------------------------------------------------
describe('Uygulama tarafı: sahte token denemeleri reddediliyor (openid-client)', () => {
  let t;
  let ozelAnahtar;
  before(async () => {
    t = await girisliTarayici(ELIF);
    ozelAnahtar = await importPKCS8(Buffer.from(ENV.OIDC_IMZA_ANAHTARI_B64, 'base64').toString('utf8'), 'ES256');
  });

  /** Sahte cevapla akışı dener; tek değişiklik: id_token'a uygulanan "degistir". */
  async function dene(degistir) {
    const y = await uygulamaYapilandirmasi('obs', tokenDegistirenFetch(degistir));
    const a = await kodAl(t, 'obs', { yapilandirma: y });
    return donusuIsle(y, a.gelenUrl, a.bekleyen);
  }
  const yenidenImzala = (jwt, degisiklik, anahtar = ozelAnahtar, baslik = {}) => {
    const { baslik: b, yuk } = jwtParcala(jwt);
    return new SignJWT({ ...yuk, ...degisiklik }).setProtectedHeader({ ...b, ...baslik }).sign(anahtar);
  };
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

  test('KONTROL: değiştirilmemiş token kabul ediliyor (test düzeneği doğru çalışıyor)', async () => {
    const { iddialar } = await dene((jwt) => jwt);
    assert.equal(iddialar.aktif_rol, 'ogrenci');
  });

  test('KONTROL: aynı içerik gerçek anahtarla yeniden imzalanınca kabul ediliyor', async () => {
    const { iddialar } = await dene((jwt) => yenidenImzala(jwt, {}));
    assert.equal(iddialar.aktif_rol, 'ogrenci');
  });

  test('imzası bozulmuş token reddediliyor', async () => {
    await assert.rejects(() => dene((jwt) => {
      const [b, y, i] = jwt.split('.');
      const imza = Buffer.from(i, 'base64url');
      imza[10] ^= 0xff;
      return `${b}.${y}.${imza.toString('base64url')}`;
    }));
  });

  test('aktif_rol alanı değiştirilmiş token (imza aynı) reddediliyor', async () => {
    await assert.rejects(() => dene((jwt) => {
      const [b, , i] = jwt.split('.');
      return `${b}.${b64({ ...jwtParcala(jwt).yuk, aktif_rol: 'dekan' })}.${i}`;
    }));
  });

  test('başka uygulama için üretilmiş token (aud farklı, gerçek anahtarla imzalı) reddediliyor', async () => {
    await assert.rejects(() => dene((jwt) => yenidenImzala(jwt, { aud: 'pbs' })));
  });

  test('süresi dolmuş token (gerçek anahtarla imzalı) reddediliyor', async () => {
    const s = Math.floor(Date.now() / 1000);
    await assert.rejects(() => dene((jwt) => yenidenImzala(jwt, { iat: s - 900, exp: s - 600 })));
  });

  test('alg: none token reddediliyor', async () => {
    await assert.rejects(() => dene((jwt) => `${b64({ alg: 'none', typ: 'JWT' })}.${jwt.split('.')[1]}.`));
  });

  test('alg karışıklığı: HS256, açık anahtarla imzalı token reddediliyor', async () => {
    await assert.rejects(() => dene(async (jwt) => {
      const { yuk } = jwtParcala(jwt);
      const acik = createPublicKey(Buffer.from(ENV.OIDC_IMZA_ANAHTARI_B64, 'base64').toString('utf8')).export({ type: 'spki', format: 'pem' });
      const b = `${b64({ alg: 'HS256', typ: 'JWT', kid: ENV.OIDC_IMZA_ANAHTARI_KID })}.${b64(yuk)}`;
      return `${b}.${createHmac('sha256', acik).update(b).digest('base64url')}`;
    }));
  });

  test('başka bir anahtarla (aynı kid) imzalanmış token reddediliyor', async () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    await assert.rejects(() => dene((jwt) => yenidenImzala(jwt, {}, privateKey)));
  });

  test('başka issuer adına üretilmiş token (gerçek anahtarla imzalı) reddediliyor', async () => {
    await assert.rejects(() => dene((jwt) => yenidenImzala(jwt, { iss: 'https://kotu.example' })));
  });
});

// ---------------------------------------------------------------------------
describe('Sanal uygulama: portaldan geçiş ve rolün yalnızca token\'dan alınması', () => {
  test('portalda uygulamaya tıklayınca şifre sorulmadan "Hoş geldiniz, [ad]. Rolünüz: [aktif_rol]"', async () => {
    const t = await girisliTarayici(ELIF);
    const oncesi = simdi();
    const son = await t.takipEt(await t.istek('/git/obs'));
    assert.equal(son.durum, 200);
    assert.match(son.govde, /id="hosgeldiniz">Hoş geldiniz, Elif Demirtaş \(Test\)\. Rolünüz: ogrenci</);
    // Akışta kimlik servisinin giriş sayfasına hiç uğranmadı (şifre sorulmadı)
    assert.ok(!son.yollar.some((y) => y.startsWith(`${ISSUER}/giris`)), son.yollar.join(' -> '));
    assert.equal(son.yollar.at(-1), `${OBS.adres}/`, 'son durak uygulamanın ana sayfası olmalı');
    assert.ok(son.yollar.some((y) => y.startsWith(`${ISSUER}/oidc/authorize`)), 'OIDC akışı çalışmadı');
    assert.equal(olaylar('token_verildi', oncesi).length, 1);
  });

  test('uygulama URL\'deki ya da formdaki rol bilgisini YOK SAYIYOR', async () => {
    const t = await girisliTarayici(ELIF);
    await t.takipEt(await t.istek('/git/obs'));
    const sahte = await t.istek(`${OBS.adres}/?aktif_rol=dekan&name=Sahte&rol=dekan`);
    assert.match(sahte.govde, /Rolünüz: ogrenci</);
    assert.doesNotMatch(sahte.govde, /dekan|Sahte/);
    const form = await t.istek(`${OBS.adres}/`, { method: 'POST', form: { aktif_rol: 'dekan' } });
    assert.notEqual(form.durum, 200);
    const yeniOturum = new Tarayici();
    const girissiz = await yeniOturum.istek(`${OBS.adres}/?aktif_rol=dekan`);
    assert.match(girissiz.govde, /id="giris-yok"/);
  });

  test('giriş yapmamış kullanıcı uygulamadan gelir: giriş + rol seçimi sonrası uygulamaya döner', async () => {
    const t = new Tarayici();
    const basla = await t.takipEt(await t.istek(`${OBS.adres}/giris`));
    assert.equal(basla.yollar.at(-1), `${ISSUER}/giris`, basla.yollar.join(' -> '));
    await t.girisYap({ ...ZEYNEP, sifre: ENV.TOHUM_TEST_SIFRESI });
    const kartlar = await t.istek('/roller');
    assert.equal(kartlar.durum, 200);
    const sec = await t.istek('/roller/sec', { method: 'POST', form: { _csrf: t.sonCsrf, kart: 'danisman|BM' } });
    assert.equal(sec.konum, '/oidc/authorize/devam');
    const son = await t.takipEt(sec);
    assert.match(son.govde, /Hoş geldiniz, Zeynep Arslan \(Test\)\. Rolünüz: danisman</);
  });

  test('giriş sonrası seçilen rol uygulamayı kapsamıyorsa uygulama "erişim yetkiniz yok" diyor', async () => {
    const t = new Tarayici();
    await t.takipEt(await t.istek(`${OBS.adres}/giris`));
    await t.girisYap({ ...ZEYNEP, sifre: ENV.TOHUM_TEST_SIFRESI });
    await t.istek('/roller');
    const son = await t.takipEt(await t.istek('/roller/sec', { method: 'POST', form: { _csrf: t.sonCsrf, kart: 'akademik_personel|BM' } }));
    assert.equal(son.durum, 403);
    assert.match(son.govde, /aktif rolünüzle erişim yetkiniz yok/);
  });
});
