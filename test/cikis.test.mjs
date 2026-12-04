// 8. adım kabul testleri: back-channel logout, rol değişiminde bildirim, yönetici işleminde bildirim,
// uygulama tarafı logout token doğrulaması ve end_session. Yalnızca TEST hesapları.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, generateKeyPairSync } from 'node:crypto';
import { SignJWT, importPKCS8 } from 'jose';
import { Tarayici } from './lib/tarayici.mjs';
import { envOku, psql, kilitleriTemizle, kullaniciId, sanalDurumlariAyarla, dockerCompose } from './lib/altyapi.mjs';
import { ISSUER, UYGULAMALAR, girisliTarayici, kodAl, donusuIsle, jwtParcala } from './lib/oidc.mjs';
import { totpSifirla, totpKaydiTamamla, totpliOturumAc, siradakiKod } from './lib/totp.mjs';

// Bu dosyanın kullandığı test hesapları: her başlangıçta yalnızca bunların kilit sayaçları temizlenir.
const KILIT_HESAPLARI = ['990100001', 'T90002', 'T90003', 'T90099'];

const ENV = envOku();
const ELIF = { tur: 'ogrenci', numara: '990100001' };
const ZEYNEP = { tur: 'personel', numara: 'T90002' };
const KEREM = { tur: 'personel', numara: 'T90003' };
// İşlemi yapan test yöneticisi (yönetici şifresi ayrıdır: TOHUM_YONETICI_SIFRESI).
const YONETICI = { tur: 'personel', numara: 'T90099', sifre: ENV.TOHUM_YONETICI_SIFRESI };
const CIKIS_OLAYI = 'http://schemas.openid.net/event/backchannel-logout';

const enBuyukId = () => Number(psql('SELECT coalesce(max(id), 0) FROM olaylar')[0]);
const olaylar = (tur, sonra) => psql(`SELECT sonuc || '|' || ayrinti::text FROM olaylar WHERE tur = '${tur}' AND id > ${sonra} ORDER BY id`)
  .map((s) => { const i = s.indexOf('|'); return { sonuc: s.slice(0, i), ...JSON.parse(s.slice(i + 1)) }; });

/** Sanal uygulamanın aldığı çıkış bildirimleri (yalnızca sanal uygulamada bulunan test uç noktası). */
async function bildirimler(kod) {
  const c = await fetch(`${UYGULAMALAR[kod].adres}/_sanal/cikis-bildirimleri`, { headers: { 'x-sanal-test-anahtari': ENV[`SANAL_${kod.toUpperCase()}_ROL_API_ANAHTARI`] } });
  assert.equal(c.status, 200, `${kod} bildirim kaydı okunamadı`);
  return (await c.json()).bildirimler;
}
const bildirimSayilari = async (kodlar) => Object.fromEntries(await Promise.all(kodlar.map(async (k) => [k, (await bildirimler(k)).length])));
const yeniBildirimler = async (kod, onceki) => (await bildirimler(kod)).slice(onceki);

async function uygulamayaGir(t, kod) {
  const son = await t.takipEt(await t.istek(`/git/${kod}`));
  assert.match(son.govde, /id="hosgeldiniz"/, `${kod} uygulamasına girilemedi`);
}
const uygulamaOturumuVar = async (t, kod) => /id="hosgeldiniz"/.test((await t.istek(`${UYGULAMALAR[kod].adres}/`)).govde);

async function ssoCikis(t) {
  await t.istek('/portal'); // CSRF token'ı
  const baslangic = performance.now();
  const c = await t.istek('/cikis', { method: 'POST', form: { _csrf: t.sonCsrf } });
  return { c, sure: performance.now() - baslangic };
}

before(async () => { kilitleriTemizle(KILIT_HESAPLARI); await sanalDurumlariAyarla({}); });
after(async () => { await sanalDurumlariAyarla({}); kilitleriTemizle(KILIT_HESAPLARI); });

// ---------------------------------------------------------------------------
describe('Logout token biçimi ve yalnızca girilen uygulamalara bildirim', () => {
  const IZLENEN = ['obs', 'kutuphane', 'uzem', 'kart', 'danismanlik', 'pbs'];

  test('çıkışta yalnızca girilen uygulamalara (obs, kutuphane) standart logout token gidiyor; yerel oturumları kapanıyor', async () => {
    const t = await girisliTarayici(ELIF);
    await uygulamayaGir(t, 'obs');
    await uygulamayaGir(t, 'kutuphane');
    const once = await bildirimSayilari(IZLENEN);
    const oncesiId = enBuyukId();
    const { c } = await ssoCikis(t);
    assert.equal(c.durum, 303);
    assert.equal(c.konum, '/giris?cikis=1');

    const sub = kullaniciId('ogrenci_no', ELIF.numara);
    const [cikisOlayi] = psql(`SELECT oturum_no FROM olaylar WHERE tur = 'cikis' AND id > ${oncesiId}`);
    const jtiler = new Set();
    for (const kod of ['obs', 'kutuphane']) {
      const yeni = await yeniBildirimler(kod, once[kod]);
      assert.equal(yeni.length, 1, `${kod}: ${yeni.length} bildirim`);
      const [b] = yeni;
      assert.equal(b.gecerli, true, `${kod} token'ı reddetti: ${b.hata}`);
      assert.ok(b.kapatilan >= 1, `${kod}: yerel oturum kapatılmadı`);
      assert.deepEqual({ alg: b.baslik.alg, typ: b.baslik.typ, kid: b.baslik.kid }, { alg: 'ES256', typ: 'logout+jwt', kid: ENV.OIDC_IMZA_ANAHTARI_KID });
      assert.deepEqual(Object.keys(b.iddialar).sort(), ['aud', 'events', 'exp', 'iat', 'iss', 'jti', 'sid', 'sub']);
      assert.equal(b.iddialar.nonce, undefined);
      assert.equal(b.iddialar.iss, ISSUER);
      assert.equal(b.iddialar.aud, kod);
      assert.equal(b.iddialar.sub, sub);
      assert.equal(b.iddialar.sid, cikisOlayi, 'sid oturum numarası değil');
      assert.ok(b.iddialar.exp - b.iddialar.iat <= 120, 'logout token kısa ömürlü değil');
      assert.deepEqual(b.iddialar.events, { [CIKIS_OLAYI]: {} });
      jtiler.add(b.iddialar.jti);
      assert.equal(await uygulamaOturumuVar(t, kod), false, `${kod} yerel oturumu açık kaldı`);
    }
    assert.equal(jtiler.size, 2, 'jti benzersiz değil');
    for (const kod of ['uzem', 'kart', 'danismanlik', 'pbs']) {
      assert.equal((await yeniBildirimler(kod, once[kod])).length, 0, `girilmeyen ${kod} uygulamasına bildirim gitti`);
    }
    const kayit = olaylar('cikis_bildirimi', oncesiId);
    assert.deepEqual(kayit.map((o) => `${o.uygulama}:${o.sonuc}:${o.neden}`).sort(), ['kutuphane:basarili:cikis', 'obs:basarili:cikis']);
  });

  test('yavaş/kapalı uygulamalar: bildirimler PARALEL, 2 sn sınırı; çıkış yine tamamlanıyor; durum kayda geçiyor', async () => {
    const t = await girisliTarayici(ELIF);
    for (const kod of ['obs', 'kutuphane', 'uzem', 'kart']) await uygulamayaGir(t, kod);
    await sanalDurumlariAyarla({ kutuphane: 'yavas', uzem: 'yavas', kart: 'kapali' });
    try {
      const oncesiId = enBuyukId();
      const { c, sure } = await ssoCikis(t);
      assert.equal(c.konum, '/giris?cikis=1', 'çıkış tamamlanmadı');
      // İki yavaş uygulama SIRAYLA beklenseydi en az 4 sn sürerdi
      assert.ok(sure >= 1900 && sure < 3500, `çıkış ${sure.toFixed(0)} ms sürdü`);
      assert.equal((await t.istek('/portal')).konum, '/giris', 'SSO oturumu kapanmadı');
      const kayit = Object.fromEntries(olaylar('cikis_bildirimi', oncesiId).map((o) => [o.uygulama, `${o.sonuc}:${o.durum}`]));
      assert.deepEqual(kayit, {
        obs: 'basarili:http_200', kutuphane: 'uyari:zaman_asimi', uzem: 'uyari:zaman_asimi', kart: 'uyari:baglanti_hatasi',
      });
    } finally {
      await sanalDurumlariAyarla({});
    }
  });
});

// ---------------------------------------------------------------------------
describe('Rol değiştirildiğinde eski rolle girilen uygulamalara bildirim', () => {
  test('Zeynep: danışman rolüyle obs; akademik personele geçince obs bildirim alıyor; geri dönünce pbs', async () => {
    const t = await girisliTarayici(ZEYNEP, 'danisman|BM');
    await uygulamayaGir(t, 'obs');
    let once = await bildirimSayilari(['obs', 'pbs']);
    let oncesiId = enBuyukId();

    const secim = async (kart) => {
      await t.istek('/roller');
      assert.equal((await t.istek('/roller/sec', { method: 'POST', form: { _csrf: t.sonCsrf, kart } })).durum, 303);
    };
    await secim('akademik_personel|BM');
    const obsYeni = await yeniBildirimler('obs', once.obs);
    assert.equal(obsYeni.length, 1);
    assert.equal(obsYeni[0].gecerli, true);
    assert.equal(await uygulamaOturumuVar(t, 'obs'), false, 'obs\'ta eski rolle oturum açık kaldı');
    assert.deepEqual(olaylar('cikis_bildirimi', oncesiId).map((o) => `${o.uygulama}:${o.neden}`), ['obs:rol_degisimi']);

    await uygulamayaGir(t, 'pbs');
    once = await bildirimSayilari(['obs', 'pbs']);
    oncesiId = enBuyukId();
    await secim('danisman|BM');
    assert.equal((await yeniBildirimler('pbs', once.pbs)).length, 1, 'pbs bildirim almadı');
    assert.equal((await yeniBildirimler('obs', once.obs)).length, 0, 'obs ikinci kez bildirim aldı');
    assert.equal(await uygulamaOturumuVar(t, 'pbs'), false);

    // Aynı rolü yeniden seçmek bildirim göndermez
    await uygulamayaGir(t, 'obs');
    oncesiId = enBuyukId();
    await secim('danisman|BM');
    assert.equal(olaylar('cikis_bildirimi', oncesiId).length, 0);
    assert.equal(await uygulamaOturumuVar(t, 'obs'), true);
  });
});

// ---------------------------------------------------------------------------
describe('Yönetici işlemi (totp-sifirla) ile kapatılan oturumlar için bildirim', () => {
  let yoneticiTotp;
  before(async () => { ({ durum: yoneticiTotp } = await totpliOturumAc(Tarayici, YONETICI)); });
  after(() => totpSifirla('sicil_no', YONETICI.numara));

  test('Kerem bölüm başkanı rolüyle bolum uygulamasında; TOTP sıfırlanınca bolum bildirim alıyor', async () => {
    totpSifirla('sicil_no', KEREM.numara);
    const t = new Tarayici();
    await t.girisYap({ ...KEREM, sifre: ENV.TOHUM_TEST_SIFRESI });
    await t.istek('/roller');
    await totpKaydiTamamla(t);
    await t.istek('/roller');
    await t.istek('/roller/sec', { method: 'POST', form: { _csrf: t.sonCsrf, kart: 'bolum_baskani|EEM' } });
    await uygulamayaGir(t, 'bolum');
    const once = await bildirimSayilari(['bolum']);
    const oncesiId = enBuyukId();

    // Komut önce yöneticinin KENDİ güncel TOTP kodunu, sonra onayı ister.
    const girdi = `${await siradakiKod(yoneticiTotp)}\nevet\n`;
    const { kod, cikti } = dockerCompose(['exec', '-T', 'kimlik', 'node', 'src/komutlar/totp-sifirla.js', '--sicil', KEREM.numara, '--yapan', YONETICI.numara], { girdi });
    assert.equal(kod, 0, cikti);
    assert.match(cikti, /TOTP ile doğrulandı/);
    assert.match(cikti, /çıkış bildirimi gönderilen uygulama: 1/);
    const yeni = await yeniBildirimler('bolum', once.bolum);
    assert.equal(yeni.length, 1);
    assert.equal(yeni[0].gecerli, true);
    assert.equal(await uygulamaOturumuVar(t, 'bolum'), false);
    assert.deepEqual(olaylar('cikis_bildirimi', oncesiId).map((o) => `${o.uygulama}:${o.neden}`), ['bolum:yonetici_islemi']);
    totpSifirla('sicil_no', KEREM.numara);
  });
});

// ---------------------------------------------------------------------------
describe('Uygulama tarafı: logout token doğrulaması (sahte token denemeleri)', () => {
  let anahtar;
  let t;
  let sid;
  let sub;
  before(async () => {
    anahtar = await importPKCS8(Buffer.from(ENV.OIDC_IMZA_ANAHTARI_B64, 'base64').toString('utf8'), 'ES256');
    t = await girisliTarayici(ELIF);
    await uygulamayaGir(t, 'obs');
    sub = kullaniciId('ogrenci_no', ELIF.numara);
    [sid] = psql(`SELECT oturum_no FROM olaylar WHERE tur = 'token_verildi' AND kullanici_id = '${sub}' ORDER BY id DESC LIMIT 1`);
  });

  const s = () => Math.floor(Date.now() / 1000);
  const yuk = (ek = {}) => ({ iss: ISSUER, aud: 'obs', iat: s(), exp: s() + 120, jti: randomUUID(), sid, sub, events: { [CIKIS_OLAYI]: {} }, ...ek });
  const imzala = (y, { baslik = {}, a = anahtar } = {}) => new SignJWT(y).setProtectedHeader({ alg: 'ES256', typ: 'logout+jwt', kid: ENV.OIDC_IMZA_ANAHTARI_KID, ...baslik }).sign(a);
  const gonder = async (token, kod = 'obs') => (await fetch(`${UYGULAMALAR[kod].adres}/sso/cikis`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ logout_token: token }),
  })).status;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

  /**
   * Sahte token reddedilmeli, oturum açık kalmalı VE ret nedeni beklenen olmalı
   * (başka bir nedenle reddedilip testin yanlışlıkla geçmesini önlemek için).
   */
  async function reddedilmeli(token, beklenenNeden) {
    if (!(await uygulamaOturumuVar(t, 'obs'))) await uygulamayaGir(t, 'obs');
    assert.equal(await gonder(await token), 400);
    assert.equal(await uygulamaOturumuVar(t, 'obs'), true, 'sahte token oturumu kapattı');
    const son = (await bildirimler('obs')).at(-1);
    assert.equal(son.gecerli, false);
    assert.match(son.hata, beklenenNeden, `ret nedeni beklenen değil: ${son.hata}`);
  }

  test('KONTROL: geçerli token kabul ediliyor (200) ve o sid\'in yerel oturumu kapanıyor', async () => {
    assert.equal(await gonder(await imzala(yuk())), 200);
    assert.equal(await uygulamaOturumuVar(t, 'obs'), false);
  });

  test('imzası bozulmuş token', async () => {
    const [b, y, i] = (await imzala(yuk())).split('.');
    const imza = Buffer.from(i, 'base64url');
    imza[5] ^= 0xff;
    await reddedilmeli(`${b}.${y}.${imza.toString('base64url')}`, /SIGNATURE_VERIFICATION_FAILED/);
  });

  test('başka uygulamanın aud değeri (pbs için üretilmiş token obs\'a)', () => reddedilmeli(imzala(yuk({ aud: 'pbs' })), /CLAIM_VALIDATION_FAILED/));

  test('TEKRAR: aynı token ikinci kez gönderiliyor (jti daha önce kullanılmış)', async () => {
    await uygulamayaGir(t, 'obs');
    const token = await imzala(yuk());
    assert.equal(await gonder(token), 200, 'ilk gönderim kabul edilmeli');
    await reddedilmeli(token, /tekrar/);
  });

  test('nonce içeren token', () => reddedilmeli(imzala(yuk({ nonce: 'abc' })), /nonce/));
  test('events alanı yok', () => { const y = yuk(); delete y.events; return reddedilmeli(imzala(y), /CLAIM_VALIDATION_FAILED/); });
  test('events alanında back-channel logout olayı yok', () => reddedilmeli(imzala(yuk({ events: { 'http://baska.olay': {} } })), /events/));
  test('alg: none', () => reddedilmeli(`${b64({ alg: 'none', typ: 'logout+jwt' })}.${b64(yuk())}.`, /ALG_NOT_ALLOWED|NOT_SUPPORTED|INVALID/));
  test('başka issuer', () => reddedilmeli(imzala(yuk({ iss: 'https://kotu.example' })), /CLAIM_VALIDATION_FAILED/));
  test('süresi dolmuş', () => reddedilmeli(imzala(yuk({ iat: s() - 900, exp: s() - 600 })), /EXPIRED/));
  test('uzun ömürlü (1 saat)', () => reddedilmeli(imzala(yuk({ exp: s() + 3600 })), /ömrü çok uzun/));
  test('sid ve sub yok', () => { const y = yuk(); delete y.sid; delete y.sub; return reddedilmeli(imzala(y), /sid ya da sub/); });
  test('typ logout+jwt değil (ID token gibi "JWT")', () => reddedilmeli(imzala(yuk(), { baslik: { typ: 'JWT' } }), /CLAIM_VALIDATION_FAILED/));
  test('başka bir anahtarla (aynı kid) imzalanmış', () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return reddedilmeli(imzala(yuk(), { a: privateKey }), /SIGNATURE_VERIFICATION_FAILED/);
  });
  test('gerçek bir ID token logout token yerine gönderiliyor', async () => {
    const a = await kodAl(t, 'obs');
    const { idToken } = await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen);
    await reddedilmeli(idToken, /CLAIM_VALIDATION_FAILED/);
  });
});

// ---------------------------------------------------------------------------
describe('End session (uygulamadaki "Çıkış yap")', () => {
  test('discovery end_session_endpoint ve back-channel logout desteğini ilan ediyor', async () => {
    const d = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json();
    assert.equal(d.end_session_endpoint, `${ISSUER}/oidc/logout`);
    assert.equal(d.backchannel_logout_supported, true);
    assert.equal(d.backchannel_logout_session_supported, true);
  });

  test('uygulamadan çıkınca: SSO oturumu, portal ve DİĞER uygulamadaki oturum kapanıyor; yeniden girişte şifre soruluyor', async () => {
    const t = await girisliTarayici(ELIF);
    await uygulamayaGir(t, 'obs');
    await uygulamayaGir(t, 'kutuphane');
    const son = await t.takipEt(await t.istek(`${UYGULAMALAR.obs.adres}/cikis`, { method: 'POST', form: {} }));
    assert.ok(son.yollar.some((y) => y.startsWith(`${ISSUER}/oidc/logout?`)), son.yollar.join(' -> '));
    assert.match(son.yollar.at(-1), /^https:\/\/localhost:4001\/\?state=/);
    assert.match(son.govde, /id="giris-yok"/);
    assert.equal((await t.istek('/portal')).konum, '/giris', 'portal oturumu açık kaldı');
    assert.equal(await uygulamaOturumuVar(t, 'kutuphane'), false, 'diğer uygulamadaki oturum açık kaldı');
    // Uygulamada yeniden "Tek Şifre ile giriş": kimlik servisinin GİRİŞ sayfası açılmalı
    const yeniden = await t.takipEt(await t.istek(`${UYGULAMALAR.obs.adres}/giris`));
    assert.equal(yeniden.yollar.at(-1), `${ISSUER}/giris`, 'şifre sorulmadan yeniden girildi');
  });

  /** Elif adına geçerli bir id_token_hint (obs için) üretir. */
  async function ipucuAl(kisi = ELIF, kod = 'obs', kart) {
    const t = await girisliTarayici(kisi, kart);
    const a = await kodAl(t, kod);
    const { idToken } = await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen);
    return { t, idToken };
  }
  const cikisAdresi = (p) => {
    const u = new URL('/oidc/logout', ISSUER);
    for (const [k, v] of Object.entries(p)) if (v !== undefined) u.searchParams.set(k, v);
    return u.href;
  };
  const OBS_DONUS = `${UYGULAMALAR.obs.adres}/`;

  test('geçerli id_token_hint + kayıtlı post_logout_redirect_uri: yönlendiriliyor (state geri dönüyor)', async () => {
    const { t, idToken } = await ipucuAl();
    const c = await t.istek(cikisAdresi({ id_token_hint: idToken, post_logout_redirect_uri: OBS_DONUS, state: 'st-1' }));
    assert.equal(c.durum, 303);
    assert.equal(c.konum, `${OBS_DONUS}?state=st-1`);
    assert.equal((await t.istek('/portal')).konum, '/giris');
  });

  const kayitsizAdresler = [
    ['sondaki fazlalık', `${OBS_DONUS}x`], ['ek sorgu', `${OBS_DONUS}?x=1`], ['parça', `${OBS_DONUS}#x`],
    ['büyük harf', OBS_DONUS.replace('localhost', 'LOCALHOST')], ['http', OBS_DONUS.replace('https:', 'http:')],
    ['başka uygulamanın adresi', `${UYGULAMALAR.pbs.adres}/`], ['başka site', 'https://kotu.example/'],
    ['protokolsüz', '//kotu.example/'], ['önek', `${UYGULAMALAR.obs.adres}`], ['giriş dönüş adresi', UYGULAMALAR.obs.donus],
  ];
  for (const [ad, adres] of kayitsizAdresler) {
    test(`kayıtsız post_logout_redirect_uri (${ad}): YÖNLENDİRİLMİYOR`, async () => {
      const { t, idToken } = await ipucuAl();
      const c = await t.istek(cikisAdresi({ id_token_hint: idToken, post_logout_redirect_uri: adres, state: 's' }));
      assert.equal(c.durum, 400);
      assert.equal(c.konum, null, `Location: ${c.konum}`);
      assert.match(c.govde, /yönlendirme yapılmadı/);
    });
  }

  test('başka uygulamanın ID token\'ı (pbs) ile obs dönüş adresi: yönlendirilmiyor', async () => {
    const { t, idToken } = await ipucuAl(ZEYNEP, 'pbs', 'akademik_personel|BM');
    const c = await t.istek(cikisAdresi({ id_token_hint: idToken, post_logout_redirect_uri: OBS_DONUS }));
    assert.equal(c.konum, null);
  });

  test('client_id parametresi ipucundaki uygulamayla uyuşmuyorsa yönlendirilmiyor', async () => {
    const { t, idToken } = await ipucuAl();
    const c = await t.istek(cikisAdresi({ id_token_hint: idToken, post_logout_redirect_uri: OBS_DONUS, client_id: 'pbs' }));
    assert.equal(c.konum, null);
  });

  test('id_token_hint YOK: oturum kapatılmıyor, onay sayfası, yönlendirme yok', async () => {
    const t = await girisliTarayici(ELIF);
    const c = await t.istek(cikisAdresi({ post_logout_redirect_uri: OBS_DONUS }));
    assert.equal(c.durum, 200);
    assert.equal(c.konum, null);
    assert.match(c.govde, /id="cikis-onay"/);
    assert.equal((await t.istek('/portal')).durum, 200, 'ipucusuz istekle oturum kapandı');
  });

  test('imzası bozulmuş id_token_hint: oturum kapatılmıyor, yönlendirme yok', async () => {
    const { t, idToken } = await ipucuAl();
    const [b, y, i] = idToken.split('.');
    const imza = Buffer.from(i, 'base64url');
    imza[3] ^= 0xff;
    const c = await t.istek(cikisAdresi({ id_token_hint: `${b}.${y}.${imza.toString('base64url')}`, post_logout_redirect_uri: OBS_DONUS }));
    assert.equal(c.konum, null);
    assert.match(c.govde, /id="cikis-onay"/);
    assert.equal((await t.istek('/portal')).durum, 200);
  });

  test('BAŞKA kişinin id_token_hint\'i: açık oturum kapatılmıyor', async () => {
    const { idToken: zeynepIpucu } = await ipucuAl(ZEYNEP, 'obs', 'danisman|BM');
    const t = await girisliTarayici(ELIF);
    const c = await t.istek(cikisAdresi({ id_token_hint: zeynepIpucu, post_logout_redirect_uri: OBS_DONUS }));
    assert.equal(c.konum, null);
    assert.match(c.govde, /id="cikis-onay"/);
    assert.equal((await t.istek('/portal')).durum, 200);
  });

  test('süresi dolmuş (ama geçerli imzalı) id_token_hint kabul ediliyor (kullanıcı saatler sonra çıkabilir)', async () => {
    const { t, idToken } = await ipucuAl();
    const anahtar = await importPKCS8(Buffer.from(ENV.OIDC_IMZA_ANAHTARI_B64, 'base64').toString('utf8'), 'ES256');
    const { baslik, yuk } = jwtParcala(idToken);
    const s = Math.floor(Date.now() / 1000);
    const eski = await new SignJWT({ ...yuk, iat: s - 7200, exp: s - 6900 }).setProtectedHeader(baslik).sign(anahtar);
    const c = await t.istek(cikisAdresi({ id_token_hint: eski, post_logout_redirect_uri: OBS_DONUS }));
    assert.equal(c.konum, OBS_DONUS);
  });
});
