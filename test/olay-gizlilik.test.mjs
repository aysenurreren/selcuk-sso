// Kabul 3: Olay kayıtlarına (ve kimlik servisinin günlüğüne) hiçbir koşulda şifre, client secret,
// API anahtarı, TOTP sırrı/kodu, kurtarma kodu, oturum kimliği veya token yazılmaz.
//
// KAPSAM (kullanıcı kararı, 2026-11-28 — "C"):
//  - Test, BU TEST ÇALIŞTIRMASININ ürettiği kayıtları tarar: scripts/test-calistir.mjs çalıştırma başında
//    olaylar tablosundaki en büyük id'yi TEST_BASLANGIC_OLAY_ID olarak verir; id > bu değer taranır.
//    (Saat değil id kullanılır: bilgisayar ile veritabanı saati arasındaki farktan etkilenmez.)
//    Test tek başına çalıştırılırsa kendi başlangıcındaki en büyük id kullanılır.
//  - Tablonun TAMAMI ayrı bir komutla denetlenir: npm run denetim:olaylar
//  - Kayıtlar 1000'erlik parçalar halinde okunur.
//
// Test önce sızıntı olabilecek senaryoları kendisi çalıştırır (yanlış şifre, numara alanına şifre,
// kayıtsız numaralar, CSRF hatası, giriş/çıkış, rol seçimi, TOTP kaydı/girişi/hatalı kod, kurtarma kodu).
import { describe, test, before } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import { SignJWT, importPKCS8 } from 'jose';
import { Tarayici, gorulenGizliler } from './lib/tarayici.mjs';
import { envOku, psql, kimlikGunlukleri, kilitleriTemizle, olmayanOgrenciNo, olmayanSicilNo } from './lib/altyapi.mjs';
import { envGizlileri, veritabaniGizlileri, olaylariTara, metinTara, enBuyukOlayId, YASAK_DESENLER } from './lib/gizli-tarama.mjs';
import { kodUret, totpSifirla, totpKaydiTamamla } from './lib/totp.mjs';
import { girisliTarayici, kodAl, donusuIsle, kisiBilgisiIstegi, tokenIstegi, clientSecret } from './lib/oidc.mjs';
import { sanalUygulamaGunlukleri } from './lib/altyapi.mjs';

// Bu dosyanın kullandığı test hesapları: her başlangıçta yalnızca bunların kilit sayaçları temizlenir.
const KILIT_HESAPLARI = ['990100001', 'T90002', 'T90004'];

const env = envOku();
const SIFRE = env.TOHUM_TEST_SIFRESI;
const KAYITSIZ_NUMARALAR = [
  { tur: 'ogrenci', numaraTuru: 'ogrenci_no', numara: olmayanOgrenciNo() },
  { tur: 'personel', numaraTuru: 'sicil_no', numara: olmayanSicilNo() },
];
const PARCA = 1000;

// Senaryoda görülen TOTP gizlileri
const totpGizlileri = [];
const totpKodlari = [];

describe('Kabul 3: olay kayıtlarında gizli bilgi yok', () => {
  let basId;
  let senaryoBasId;

  before(async () => {
    kilitleriTemizle(KILIT_HESAPLARI);
    senaryoBasId = enBuyukOlayId();
    basId = process.env.TEST_BASLANGIC_OLAY_ID !== undefined ? Number(process.env.TEST_BASLANGIC_OLAY_ID) : senaryoBasId;

    // 1) Yanlış şifre
    await new Tarayici().girisYap({ tur: 'personel', numara: 'T90002', sifre: 'Yanlis-Sifre-123' });
    // 2) Numara alanına şifre yazılması (her iki giriş türüyle) — en sık rastlanan sızıntı yolu
    await new Tarayici().girisYap({ tur: 'ogrenci', numara: SIFRE, sifre: SIFRE });
    await new Tarayici().girisYap({ tur: 'personel', numara: SIFRE, sifre: '' });
    // 2b) Sistemde kayıtlı olmayan (biçimi geçerli) numaralar
    for (const k of KAYITSIZ_NUMARALAR) await new Tarayici().girisYap({ ...k, sifre: 'Yanlis-Sifre-123' });
    // 3) CSRF hatalı istek, gövdesinde şifreyle
    const t3 = new Tarayici();
    await t3.istek('/giris');
    await t3.istek('/giris', { method: 'POST', form: { _csrf: 'gecersiz', tur: 'ogrenci', numara: '990100001', sifre: SIFRE } });
    // 4) Başarılı giriş + portal + çıkış
    const t4 = new Tarayici();
    const giris = await t4.girisYap({ tur: 'ogrenci', numara: '990100001', sifre: SIFRE });
    assert.equal(giris.durum, 303, 'senaryo: başarılı giriş olmadı');
    const portal = await t4.takipEt(await t4.istek('/roller'));
    assert.equal(portal.durum, 200, 'senaryo: portala ulaşılamadı');
    await t4.istek('/cikis', { method: 'POST', form: { _csrf: t4.sonCsrf } });
    // 5) Çok rollü kullanıcı: rol sorgusu (API anahtarları), rol seçimi, uygulama geçişi
    const t5 = new Tarayici();
    await t5.girisYap({ tur: 'personel', numara: 'T90002', sifre: SIFRE });
    await t5.istek('/roller');
    await t5.istek('/roller/sec', { method: 'POST', form: { _csrf: t5.sonCsrf, kart: 'danisman|BM' } });
    await t5.istek('/git/obs');
    // 6) TOTP: kayıt (yanlış + doğru kod), kurtarma kodları, TOTP ile giriş, hatalı kod, kurtarma koduyla giriş
    totpSifirla('sicil_no', 'T90004');
    const t6 = new Tarayici();
    await t6.girisYap({ tur: 'personel', numara: 'T90004', sifre: SIFRE });
    await t6.istek('/roller');
    await t6.istek('/totp/kayit');
    await t6.istek('/totp/kayit', { method: 'POST', form: { _csrf: t6.sonCsrf, kod: '123456' } });
    totpKodlari.push('123456');
    const { sir, kurtarmaKodlari } = await totpKaydiTamamla(t6);
    totpGizlileri.push({ tur: 'TOTP sırrı', deger: sir });
    kurtarmaKodlari.forEach((k, i) => {
      totpGizlileri.push({ tur: `kurtarma kodu #${i + 1}`, deger: k }, { tur: `kurtarma kodu #${i + 1} (tiresiz)`, deger: k.replace('-', '') });
    });
    totpKodlari.push(kodUret(sir), kodUret(sir, 30), kodUret(sir, -30));
    const t7 = new Tarayici();
    await t7.girisYap({ tur: 'personel', numara: 'T90004', sifre: SIFRE });
    await t7.istek('/roller');
    await t7.istek('/totp');
    await t7.istek('/totp', { method: 'POST', form: { _csrf: t7.sonCsrf, kod: '654321' } });
    totpKodlari.push('654321');
    const kullanilanKod = kodUret(sir, 30);
    await t7.istek('/totp', { method: 'POST', form: { _csrf: t7.sonCsrf, kod: kullanilanKod } });
    // Tekrar saldırısı: aynı kod YENİ bir oturumda yeniden gönderilir
    const t7b = new Tarayici();
    await t7b.girisYap({ tur: 'personel', numara: 'T90004', sifre: SIFRE });
    await t7b.istek('/roller');
    await t7b.istek('/totp');
    await t7b.istek('/totp', { method: 'POST', form: { _csrf: t7b.sonCsrf, kod: kullanilanKod } });
    const t8 = new Tarayici();
    await t8.girisYap({ tur: 'personel', numara: 'T90004', sifre: SIFRE });
    await t8.istek('/roller');
    await t8.istek('/totp/kurtarma');
    await t8.istek('/totp/kurtarma', { method: 'POST', form: { _csrf: t8.sonCsrf, kod: 'ZZZZZ-ZZZZZ' } });
    totpGizlileri.push({ tur: 'yanlış kurtarma kodu', deger: 'ZZZZZ-ZZZZZ' });
    await t8.istek('/totp/kurtarma', { method: 'POST', form: { _csrf: t8.sonCsrf, kod: kurtarmaKodlari[0] } });
    totpSifirla('sicil_no', 'T90004');

    // 9) OIDC: kod + token (openid-client), userinfo, kod tekrar denemesi, portaldan sanal uygulamaya geçiş
    const t9 = await girisliTarayici({ tur: 'ogrenci', numara: '990100001' });
    const a = await kodAl(t9, 'obs');
    const { idToken, erisimToken } = await donusuIsle(a.yapilandirma, a.gelenUrl, a.bekleyen);
    await kisiBilgisiIstegi(erisimToken);
    await tokenIstegi({ kod: a.kod, dogrulayici: a.bekleyen.kodDogrulayici, redirectUri: a.bekleyen.redirectUri, clientId: 'obs', secret: clientSecret('obs') });
    const b = await kodAl(t9, 'obs');
    await tokenIstegi({ kod: b.kod, dogrulayici: b.bekleyen.kodDogrulayici, redirectUri: b.bekleyen.redirectUri, clientId: 'obs', secret: 'yanlis-secret' });
    await t9.takipEt(await t9.istek('/git/obs'));
    // 10) Çıkış: uygulamaya girilmiş oturumda end_session (id_token_hint) -> back-channel logout;
    //     ayrıca uygulamaya elle geçerli bir logout token gönderilir.
    const t10 = await girisliTarayici({ tur: 'ogrenci', numara: '990100001' });
    await t10.takipEt(await t10.istek('/git/kutuphane'));
    const c10 = await kodAl(t10, 'obs');
    const { idToken: ipucu } = await donusuIsle(c10.yapilandirma, c10.gelenUrl, c10.bekleyen);
    await t10.istek(`/oidc/logout?${new URLSearchParams({ id_token_hint: ipucu, post_logout_redirect_uri: 'https://localhost:4001/' })}`);
    const imzaAnahtari = await importPKCS8(Buffer.from(env.OIDC_IMZA_ANAHTARI_B64, 'base64').toString('utf8'), 'ES256');
    const sn = Math.floor(Date.now() / 1000);
    const cikisToken = await new SignJWT({
      iss: 'https://localhost:3000', aud: 'obs', iat: sn, exp: sn + 60, jti: randomUUID(), sid: randomUUID(), sub: randomUUID(),
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    }).setProtectedHeader({ alg: 'ES256', typ: 'logout+jwt', kid: env.OIDC_IMZA_ANAHTARI_KID }).sign(imzaAnahtari);
    await fetch('https://localhost:4001/sso/cikis', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ logout_token: cikisToken }) });

    for (const [tur, deger] of [
      ['id_token_hint', ipucu], ['logout token', cikisToken],
      ['yetkilendirme kodu', a.kod], ['yetkilendirme kodu (2)', b.kod], ['ID token', idToken], ['erişim token\'ı', erisimToken],
      ['PKCE doğrulayıcı', a.bekleyen.kodDogrulayici], ['PKCE doğrulayıcı (2)', b.bekleyen.kodDogrulayici],
      ['state', a.bekleyen.state], ['nonce', a.bekleyen.nonce], ['yanlış client secret', 'yanlis-secret'],
    ]) totpGizlileri.push({ tur, deger });
  });

  const tumGizliler = () => [
    ...envGizlileri(env), ...veritabaniGizlileri(), ...totpGizlileri,
    ...[...gorulenGizliler].map((deger, i) => ({ tur: `testte görülen çerez/CSRF #${i + 1}`, deger })),
  ];
  const kisaKodlar = () => totpKodlari.map((deger) => ({ tur: 'TOTP kodu', deger }));
  const turleri = (sonra) => psql(`SELECT tur || ':' || coalesce(ayrinti->>'neden', '') FROM olaylar WHERE id > ${sonra} ORDER BY id`);

  test('senaryo olayları gerçekten kaydedildi (test boş veriyle geçmiyor)', () => {
    const turler = turleri(senaryoBasId);
    for (const beklenen of ['giris_basarisiz:sifre_yanlis', 'giris_basarisiz:bicim_disi', 'giris_basarili:', 'cikis:cikis',
      'rol_secimi:', 'uygulama_gecisi:', 'totp_kayit:kod_yanlis', 'totp_kayit:', 'totp_dogrulama:kod_yanlis',
      'totp_dogrulama:', 'totp_dogrulama:tekrar_kullanim', 'kurtarma_kodu:kod_gecersiz_veya_kullanilmis', 'kurtarma_kodu:',
      'yetkilendirme_kodu_verildi:', 'token_verildi:', 'kod_tekrar_kullanimi:', 'token_reddedildi:istemci_dogrulanamadi',
      'cikis:end_session', 'cikis_bildirimi:end_session']) {
      assert.ok(turler.includes(beklenen), `"${beklenen}" olayı yok`);
    }
  });

  test('numara alanına yazılan şifre olayda "[biçim dışı]" olarak görünür', () => {
    const numaralar = psql(`SELECT ayrinti->>'girilen_numara' FROM olaylar WHERE id > ${senaryoBasId} AND ayrinti->>'neden' = 'bicim_disi'`);
    assert.ok(numaralar.length >= 2);
    assert.ok(numaralar.every((n) => n === '[biçim dışı]'), numaralar.join(', '));
  });

  test('kayıtlı olmayan numaralar açık değil, HMAC-SHA256 özeti olarak yazılıyor', () => {
    const tumOlaylar = psql(`SELECT row_to_json(o)::text FROM olaylar o WHERE id > ${senaryoBasId}`).join('\n');
    const kayitli = psql(`SELECT ayrinti->>'girilen_numara' FROM olaylar WHERE id > ${senaryoBasId} AND ayrinti->>'neden' = 'kullanici_yok'`);
    for (const { numara, numaraTuru } of KAYITSIZ_NUMARALAR) {
      assert.ok(!tumOlaylar.includes(numara), `kayıtsız numara "${numara}" olay kaydında açık hâliyle geçiyor`);
      const beklenen = `hmac-sha256:${createHmac('sha256', env.GUNLUK_HMAC_ANAHTARI).update(`${numaraTuru}:${numara}`).digest('hex')}`;
      assert.ok(kayitli.includes(beklenen), `"${numara}" için beklenen HMAC özeti kayıtta yok`);
    }
  });

  test('kayıtlı kişinin numarası (kullanıcıyla ilişkili) açık yazılmaya devam ediyor', () => {
    const numaralar = psql(`SELECT ayrinti->>'girilen_numara' FROM olaylar WHERE id > ${senaryoBasId} AND ayrinti->>'neden' = 'sifre_yanlis'`);
    assert.ok(numaralar.includes('T90002'), numaralar.join(', '));
  });

  test('tarama gerçekten çalışıyor: gizli değer içeren örnek kaydı yakalıyor, değeri raporlamıyor', async () => {
    const { kayitTara } = await import('./lib/gizli-tarama.mjs');
    const ornek = { id: 1, zaman: '2026-11-28T10:00:00.123456+00:00', ayrinti: { not: `kod ${totpKodlari[0]} sir ${totpGizlileri[0].deger}` } };
    const bulunan = kayitTara(ornek, totpGizlileri, kisaKodlar());
    assert.deepEqual(bulunan.map((b) => `${b.tur}@${b.alan}`).sort(), ['TOTP kodu@ayrinti', 'TOTP sırrı@ayrinti']);
    assert.ok(!JSON.stringify(bulunan).includes(totpGizlileri[0].deger), 'ihlal raporu gizli değeri içeriyor');
    // Zaman damgasındaki rakamlar TOTP kodu sayılmaz
    assert.deepEqual(kayitTara({ zaman: '2026-11-28T10:00:00.123456+00:00' }, [], [{ tur: 'TOTP kodu', deger: '123456' }]), []);
  });

  test('BU ÇALIŞTIRMANIN tüm olay kayıtlarında (id > başlangıç) gizli bilgi geçmiyor', (t) => {
    const gizliler = tumGizliler();
    const { taranan, ihlaller } = olaylariTara({ basId, parca: PARCA, gizliler, kisaKodlar: kisaKodlar() });
    t.diagnostic(`kapsam: id > ${basId} (${process.env.TEST_BASLANGIC_OLAY_ID !== undefined ? 'test çalıştırmasının başı' : 'bu testin başı'}) | ${taranan} olay kaydı, ${PARCA}'erlik parçalar`);
    t.diagnostic(`${gizliler.length} gizli değer, ${totpKodlari.length} TOTP kodu, ${YASAK_DESENLER.length} yasak desen tarandı`);
    assert.ok(taranan > 0, 'hiç kayıt taranmadı');
    // İhlal raporunda değer yok: yalnızca olay id'si, tür ve alan
    assert.deepEqual(ihlaller.map(({ id, tur, alan }) => `olay ${id}: ${tur} — alan "${alan}"`), []);
  });

  test('kimlik servisinin konteyner günlüğünde de gizli bilgi geçmiyor', (t) => {
    const gunluk = kimlikGunlukleri();
    t.diagnostic(`${gunluk.split('\n').length} günlük satırı tarandı`);
    assert.deepEqual(metinTara(gunluk, tumGizliler(), kisaKodlar()), []);
  });

  test('sanal uygulamaların konteyner günlüğünde de gizli bilgi (kod, token, client secret) geçmiyor', (t) => {
    const gunluk = sanalUygulamaGunlukleri();
    t.diagnostic(`${gunluk.split('\n').length} günlük satırı tarandı`);
    assert.deepEqual(metinTara(gunluk, tumGizliler(), kisaKodlar()), []);
  });
});
