// 9. adım — Yönetim paneli (/yonetim).
// Yalnızca TEST hesaplarıyla: yönetici T90099, yönetici olmayan T90002, TOTP'si sıfırlanan T90004.
//
// Testin kaydettiği uygulama ("test-xxxxxx") kayıtlar silinemediği için sonunda PASİF bırakılır;
// pasif uygulamaya rol sorgusu yapılmaz, diğer testleri etkilemez.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { compactDecrypt } from 'jose';
import { Tarayici, KIMLIK } from './lib/tarayici.mjs';
import { envOku, psql, kilitleriTemizle, kullaniciId, kimlikGunlukleri } from './lib/altyapi.mjs';
import { totpSifirla, totpKaydiTamamla, totpEtkinMi, totpliOturumAc } from './lib/totp.mjs';
import { olaylariTara, metinTara, enBuyukOlayId } from './lib/gizli-tarama.mjs';

// Bu dosyanın kullandığı test hesapları: her başlangıçta yalnızca bunların kilit sayaçları temizlenir.
const KILIT_HESAPLARI = ['T90002', 'T90004', 'T90099'];

const ENV = envOku();
const SIFRE = ENV.TOHUM_TEST_SIFRESI;
// Yönetici hesaplarının şifresi ayrıdır (tohum.js: TOHUM_YONETICI_SIFRESI).
const YONETICI = { tur: 'personel', numara: 'T90099', sifre: ENV.TOHUM_YONETICI_SIFRESI };
const HEDEF = { tur: 'personel', numara: 'T90004', sifre: SIFRE, ad: 'Ayla Şahin (Test)' };
const KOD = `test-${randomBytes(3).toString('hex')}`;
const PORT = 4099; // hiçbir sanal uygulamanın kullanmadığı port

const GECERLI_FORM = Object.freeze({
  kod: KOD,
  ad: 'Panel Testi Uygulaması',
  aciklama: 'Otomatik test kaydı',
  baslangic_url: `https://localhost:${PORT}/giris`,
  yonlendirme_urileri: `https://localhost:${PORT}/giris-donus`,
  cikis_yonlendirme_urileri: `https://localhost:${PORT}/`,
  rol_sorgu_url: `https://sanal-uygulamalar:${PORT}/sso/roller`,
  backchannel_logout_uri: `https://sanal-uygulamalar:${PORT}/sso/cikis`,
});

const ayrintiOku = (sql) => psql(sql).map((s) => JSON.parse(s));
const govdedenAl = (html, id) => html.match(new RegExp(`id="${id}">([^<]+)<`))?.[1] ?? null;
const panelGizlileri = [];

/** İstemci doğrulaması: geçerli secret + olmayan kod -> 400 invalid_grant; geçersiz secret -> 401 invalid_client. */
async function tokenDurumu(clientId, secret) {
  const cevap = await fetch(new URL('/oidc/token', KIMLIK), {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: 'olmayan-kod', redirect_uri: GECERLI_FORM.yonlendirme_urileri, client_id: clientId, client_secret: secret }),
  });
  return { durum: cevap.status, hata: (await cevap.json()).error };
}

async function rolAnahtariniCoz(kod) {
  const [sifreli] = psql(`SELECT rol_api_anahtari_sifreli FROM uygulamalar WHERE kod = '${kod}'`);
  const { plaintext } = await compactDecrypt(sifreli, Buffer.from(ENV.VERI_SIFRELEME_ANAHTARI, 'base64url'));
  return new TextDecoder().decode(plaintext);
}

describe('Yönetim paneli', () => {
  let basId;
  let yonetici;
  let yoneticiId;

  before(async () => {
    kilitleriTemizle(KILIT_HESAPLARI);
    basId = enBuyukOlayId();
    ({ tarayici: yonetici } = await totpliOturumAc(Tarayici, YONETICI));
    yoneticiId = kullaniciId('sicil_no', YONETICI.numara);
  });
  after(() => {
    psql(`UPDATE uygulamalar SET aktif = false WHERE kod = '${KOD}'`);
    totpSifirla('sicil_no', YONETICI.numara);
    totpSifirla('sicil_no', HEDEF.numara);
    kilitleriTemizle(KILIT_HESAPLARI);
  });

  const gonder = (yol, form) => yonetici.istek(yol, { method: 'POST', form: { _csrf: yonetici.sonCsrf, ...form } });

  describe('erişim', () => {
    test('oturum açmamış kişi giriş sayfasına yönlendiriliyor', async () => {
      const c = await new Tarayici().istek('/yonetim/uygulamalar');
      assert.equal(c.durum, 302);
      assert.equal(c.konum, '/giris');
    });

    test('yönetici olmayan kişi 403 alıyor (GET ve POST), "Yönetim" bağlantısını görmüyor ve deneme olay kaydına yazılıyor', async () => {
      const t = new Tarayici();
      await t.girisYap({ tur: 'personel', numara: 'T90002', sifre: SIFRE });
      const roller = await t.istek('/roller');
      assert.equal(roller.durum, 200);
      assert.doesNotMatch(roller.govde, /id="yonetim-baglantisi"/);
      const oncesi = enBuyukOlayId();
      assert.equal((await t.istek('/yonetim/uygulamalar')).durum, 403);
      const post = await t.istek('/yonetim/uygulamalar', { method: 'POST', form: { _csrf: t.sonCsrf, ...GECERLI_FORM, kod: 'test-yetkisiz' } });
      assert.equal(post.durum, 403);
      assert.equal(psql("SELECT count(*) FROM uygulamalar WHERE kod = 'test-yetkisiz'")[0], '0');
      const olaylar = psql(`SELECT kullanici_id || '|' || (ayrinti->>'yol') FROM olaylar WHERE id > ${oncesi} AND tur = 'yonetim_yetkisiz_erisim'`);
      const t2Id = kullaniciId('sicil_no', 'T90002');
      assert.deepEqual(olaylar, [`${t2Id}|/yonetim/uygulamalar`, `${t2Id}|/yonetim/uygulamalar`]);
    });

    test('ikinci faktörü (TOTP) tamamlamamış yönetici panele giremiyor, rol ekranına gönderiliyor', async () => {
      const t = new Tarayici();
      await t.girisYap(YONETICI);
      const c = await t.istek('/yonetim/kullanicilar');
      assert.equal(c.durum, 302);
      assert.equal(c.konum, '/roller');
      assert.equal((await t.istek('/roller')).konum, '/totp', 'rol ekranı TOTP istemedi');
    });

    test('TOTP ile girmiş yönetici paneli ve "Yönetim" bağlantısını görüyor', async () => {
      const c = await yonetici.istek('/yonetim/uygulamalar');
      assert.equal(c.durum, 200);
      assert.match(c.govde, /id="yonetim-baglantisi"/);
      assert.match(c.govde, /data-uygulama="obs"/);
    });

    test('CSRF token\'ı geçersiz POST reddediliyor ve hiçbir şey kaydedilmiyor', async () => {
      const c = await yonetici.istek('/yonetim/uygulamalar', { method: 'POST', form: { _csrf: 'gecersiz', ...GECERLI_FORM } });
      assert.equal(c.durum, 403);
      assert.equal(psql(`SELECT count(*) FROM uygulamalar WHERE kod = '${KOD}'`)[0], '0');
    });
  });

  describe('uygulama kaydı, düzenleme ve anahtar yenileme', () => {
    let ilkSecret;
    let ilkRolAnahtari;

    test('geçersiz form kaydedilmiyor; her alan için açık hata mesajı veriliyor', async () => {
      const c = await gonder('/yonetim/uygulamalar', {
        ...GECERLI_FORM,
        rol_sorgu_url: `http://sanal-uygulamalar:${PORT}/sso/roller`,
        yonlendirme_urileri: `https://localhost:${PORT}/donus#parca`,
        baslangic_url: `https://LOCALHOST:${PORT}/giris`,
        backchannel_logout_uri: `https://kullanici:sifre@sanal-uygulamalar:${PORT}/sso/cikis`,
      });
      assert.equal(c.durum, 400);
      assert.match(govdedenAl(c.govde, 'hata-rol_sorgu_url'), /https:\/\/ ile başlamalı/);
      assert.match(govdedenAl(c.govde, 'hata-yonlendirme_urileri'), /&#34;#&#34; ile başlayan parça içeremez/); // EJS çift tırnağı &#34; olarak kaçışlar
      assert.match(govdedenAl(c.govde, 'hata-baslangic_url'), /standart biçimde yazılmalı: https:\/\/localhost:4099\/giris/);
      assert.match(govdedenAl(c.govde, 'hata-backchannel_logout_uri'), /kullanıcı adı veya şifre/);
      assert.equal(psql(`SELECT count(*) FROM uygulamalar WHERE kod = '${KOD}'`)[0], '0');
    });

    test('var olan bir kodla (obs) yeni kayıt yapılamıyor; obs\'nin kaydı değişmiyor', async () => {
      const once = psql("SELECT client_secret_ozeti || rol_api_anahtari_sifreli || ad FROM uygulamalar WHERE kod = 'obs'")[0];
      const c = await gonder('/yonetim/uygulamalar', { ...GECERLI_FORM, kod: 'obs' });
      assert.equal(c.durum, 409);
      assert.match(govdedenAl(c.govde, 'hata-kod'), /zaten kayıtlı/);
      assert.equal(psql("SELECT client_secret_ozeti || rol_api_anahtari_sifreli || ad FROM uygulamalar WHERE kod = 'obs'")[0], once);
    });

    test('yeni uygulama kaydediliyor; client secret ve rol API anahtarı bir kez gösteriliyor, düz hâlleri saklanmıyor', async () => {
      const c = await gonder('/yonetim/uygulamalar', GECERLI_FORM); // "aktif" işaretsiz: pasif kaydedilir
      assert.equal(c.durum, 200, c.govde.slice(0, 500));
      ilkSecret = govdedenAl(c.govde, 'yeni-client-secret');
      ilkRolAnahtari = govdedenAl(c.govde, 'yeni-rol-api-anahtari');
      assert.match(ilkSecret ?? '', /^[A-Za-z0-9_-]{43}$/);
      assert.match(ilkRolAnahtari ?? '', /^[A-Za-z0-9_-]{43}$/);
      assert.notEqual(ilkSecret, ilkRolAnahtari);
      panelGizlileri.push({ tur: 'panelde üretilen client secret', deger: ilkSecret }, { tur: 'panelde üretilen rol API anahtarı', deger: ilkRolAnahtari });
      assert.equal(c.basliklar.get('cache-control'), 'no-store');

      const [satir] = psql(`SELECT client_id || '|' || aktif || '|' || client_secret_ozeti || '|' || array_to_string(yonlendirme_urileri, ',') FROM uygulamalar WHERE kod = '${KOD}'`);
      const [clientId, aktif, ozet, yonlendirme] = satir.split('|');
      assert.equal(clientId, KOD);
      assert.equal(aktif, 'false'); // boolean metinle birleştirilince 'true'/'false' olur
      assert.match(ozet, /^\$argon2id\$/);
      assert.ok(!satir.includes(ilkSecret), 'client secret düz hâliyle saklanmış');
      assert.equal(yonlendirme, GECERLI_FORM.yonlendirme_urileri);
      assert.equal(await rolAnahtariniCoz(KOD), ilkRolAnahtari, 'rol API anahtarı şifreli saklanmamış ya da yanlış');

      // Aynı sayfa ikinci kez açılamaz: düzenleme sayfasında anahtarlar yok
      const duzenle = await yonetici.istek(`/yonetim/uygulamalar/${KOD}`);
      assert.equal(duzenle.durum, 200);
      assert.ok(!duzenle.govde.includes(ilkSecret) && !duzenle.govde.includes(ilkRolAnahtari));
    });

    test('düzenleme: değişen alanlar önce/sonra değerleriyle, yapan kişiyle olay kaydına yazılıyor; değişiklik yoksa hiçbir şey yazılmıyor', async () => {
      const oncesi = enBuyukOlayId();
      const c = await gonder(`/yonetim/uygulamalar/${KOD}`, { ...GECERLI_FORM, kod: 'baska-kod', ad: 'Panel Testi (düzenlendi)', aktif: '1' });
      assert.equal(c.durum, 200);
      assert.match(govdedenAl(c.govde, 'yonetim-bilgi'), /2 alan güncellendi/);
      assert.equal(psql(`SELECT ad || '|' || aktif FROM uygulamalar WHERE kod = '${KOD}'`)[0], 'Panel Testi (düzenlendi)|true');
      assert.equal(psql("SELECT count(*) FROM uygulamalar WHERE kod = 'baska-kod'")[0], '0', 'kod değiştirilebildi');

      const [a] = ayrintiOku(`SELECT ayrinti::text FROM olaylar WHERE id > ${oncesi} AND tur = 'yonetim_uygulama_duzenleme' AND yapan_id = '${yoneticiId}'`);
      assert.ok(a, 'düzenleme olayı (yapan_id ile) yazılmadı');
      assert.equal(a.uygulama, KOD);
      assert.equal(a.yapan_sicil, YONETICI.numara);
      assert.deepEqual(a.degisiklikler, {
        ad: { once: GECERLI_FORM.ad, sonra: 'Panel Testi (düzenlendi)' },
        aktif: { once: false, sonra: true },
      });

      const ayni = await gonder(`/yonetim/uygulamalar/${KOD}`, { ...GECERLI_FORM, ad: 'Panel Testi (düzenlendi)', aktif: '1' });
      assert.match(govdedenAl(ayni.govde, 'yonetim-bilgi'), /Değişiklik yok/);
      assert.equal(psql(`SELECT count(*) FROM olaylar WHERE id > ${oncesi} AND tur = 'yonetim_uygulama_duzenleme'`)[0], '1');
    });

    test('client secret yenileme: önce onay isteniyor; yenilenince eski secret HEMEN geçersiz, yenisi geçerli', async () => {
      assert.deepEqual(await tokenDurumu(KOD, ilkSecret), { durum: 400, hata: 'invalid_grant' }, 'ilk secret ile istemci doğrulanamadı');

      const onay = await yonetici.istek(`/yonetim/uygulamalar/${KOD}/anahtar/client-secret`);
      assert.equal(onay.durum, 200);
      assert.match(onay.govde, /id="anahtar-uyari">[^<]*HEMEN geçersiz/);
      assert.deepEqual(await tokenDurumu(KOD, ilkSecret), { durum: 400, hata: 'invalid_grant' }, 'onay sayfasını açmak secret\'ı değiştirdi');

      const c = await gonder(`/yonetim/uygulamalar/${KOD}/anahtar/client-secret`, {});
      assert.equal(c.durum, 200);
      const yeni = govdedenAl(c.govde, 'yeni-client-secret');
      assert.match(yeni ?? '', /^[A-Za-z0-9_-]{43}$/);
      assert.doesNotMatch(c.govde, /id="yeni-rol-api-anahtari"/, 'istenmeyen anahtar da gösterildi');
      panelGizlileri.push({ tur: 'panelde yenilenen client secret', deger: yeni });

      assert.deepEqual(await tokenDurumu(KOD, ilkSecret), { durum: 401, hata: 'invalid_client' }, 'eski secret hâlâ geçerli');
      assert.deepEqual(await tokenDurumu(KOD, yeni), { durum: 400, hata: 'invalid_grant' }, 'yeni secret geçerli değil');
      assert.equal(await rolAnahtariniCoz(KOD), ilkRolAnahtari, 'secret yenilemesi rol anahtarını da değiştirdi');
    });

    test('rol API anahtarı yenileme: yeni anahtar şifreli saklanıyor ve öncekinden farklı', async () => {
      const c = await gonder(`/yonetim/uygulamalar/${KOD}/anahtar/rol-api`, {});
      assert.equal(c.durum, 200);
      const yeni = govdedenAl(c.govde, 'yeni-rol-api-anahtari');
      assert.match(yeni ?? '', /^[A-Za-z0-9_-]{43}$/);
      panelGizlileri.push({ tur: 'panelde yenilenen rol API anahtarı', deger: yeni });
      assert.notEqual(yeni, ilkRolAnahtari);
      assert.equal(await rolAnahtariniCoz(KOD), yeni);
    });

    test('bilinmeyen anahtar türü ve olmayan uygulama 404 veriyor', async () => {
      assert.equal((await yonetici.istek(`/yonetim/uygulamalar/${KOD}/anahtar/baska`)).durum, 404);
      assert.equal((await yonetici.istek('/yonetim/uygulamalar/olmayan-uygulama')).durum, 404);
    });

    test('uygulama yeniden pasif yapılıyor; pasif uygulama token alamıyor', async () => {
      const yeniSecret = panelGizlileri.at(-2).deger;
      const c = await gonder(`/yonetim/uygulamalar/${KOD}`, { ...GECERLI_FORM, ad: 'Panel Testi (düzenlendi)' }); // aktif işaretsiz
      assert.match(govdedenAl(c.govde, 'yonetim-bilgi'), /1 alan güncellendi/);
      assert.equal(psql(`SELECT aktif FROM uygulamalar WHERE kod = '${KOD}'`)[0], 'f');
      assert.deepEqual(await tokenDurumu(KOD, yeniSecret), { durum: 401, hata: 'invalid_client' });
    });

    test('eklemeler, düzenlemeler ve anahtar yenilemeler (başarısız denemeler dahil) yapan kişiyle olay kaydında', () => {
      const satirlar = psql(`SELECT tur || '|' || sonuc || '|' || coalesce(yapan_id::text, '-') || '|' || coalesce(ayrinti->>'yapan_sicil', '-') || '|' || coalesce(ayrinti->>'yenilenen', '')
        FROM olaylar WHERE id > ${basId} AND tur IN ('yonetim_uygulama_ekleme', 'yonetim_uygulama_duzenleme', 'yonetim_anahtar_yenileme') ORDER BY id`);
      const y = `${yoneticiId}|${YONETICI.numara}`;
      assert.deepEqual(satirlar, [
        `yonetim_uygulama_ekleme|basarisiz|${y}|`, // geçersiz form
        `yonetim_uygulama_ekleme|basarisiz|${y}|`, // var olan kod
        `yonetim_uygulama_ekleme|basarili|${y}|`,
        `yonetim_uygulama_duzenleme|basarili|${y}|`,
        `yonetim_anahtar_yenileme|basarili|${y}|client_secret`,
        `yonetim_anahtar_yenileme|basarili|${y}|rol_api`,
        `yonetim_uygulama_duzenleme|basarili|${y}|`,
      ]);
      const hatalilar = psql(`SELECT ayrinti->>'hatali_alanlar' FROM olaylar WHERE id > ${basId} AND tur = 'yonetim_uygulama_ekleme' AND sonuc = 'basarisiz' ORDER BY id`);
      assert.deepEqual(hatalilar.map((h) => JSON.parse(h).sort()), [
        ['backchannel_logout_uri', 'baslangic_url', 'rol_sorgu_url', 'yonlendirme_urileri'],
        ['kod'],
      ]);
    });
  });

  describe('kullanıcılar ve "TOTP sıfırla"', () => {
    let hedefOturumu;
    let hedefId;

    before(async () => {
      totpSifirla('sicil_no', HEDEF.numara);
      hedefOturumu = new Tarayici();
      await hedefOturumu.girisYap(HEDEF);
      await hedefOturumu.istek('/roller');
      await totpKaydiTamamla(hedefOturumu);
      assert.equal((await hedefOturumu.istek('/roller')).durum, 200, 'kurulum: hedefin oturumu açılamadı');
      hedefId = kullaniciId('sicil_no', HEDEF.numara);
    });

    test('arama sonucunda kişinin satırında "TOTP sıfırla" düğmesi var; LIKE joker karakterleri her şeyle eşleşmiyor', async () => {
      const c = await yonetici.istek(`/yonetim/kullanicilar?ara=${HEDEF.numara}`);
      assert.equal(c.durum, 200);
      const satir = c.govde.match(new RegExp(`<tr data-kisi="${hedefId}"[\\s\\S]*?</tr>`))?.[0];
      assert.ok(satir, 'kişinin satırı yok');
      assert.match(satir, /Kayıtlı · 10 kurtarma kodu/);
      assert.match(satir, new RegExp(`href="/yonetim/kullanicilar/${hedefId}/totp-sifirla"`));
      const joker = await yonetici.istek(`/yonetim/kullanicilar?ara=${encodeURIComponent('%')}`);
      assert.match(joker.govde, /id="sonuc-yok"/);
    });

    test('onay sayfası kişinin adını ve durumunu gösteriyor; sayfayı açmak hiçbir şeyi değiştirmiyor', async () => {
      const c = await yonetici.istek(`/yonetim/kullanicilar/${hedefId}/totp-sifirla`);
      assert.equal(c.durum, 200);
      assert.equal(govdedenAl(c.govde, 'onay-kisi').trim(), HEDEF.ad);
      assert.equal(govdedenAl(c.govde, 'onay-totp'), 'Var');
      assert.equal(govdedenAl(c.govde, 'onay-kurtarma'), '10');
      assert.match(govdedenAl(c.govde, 'onay-oturum'), /^[1-9]/);
      assert.equal(totpEtkinMi('sicil_no', HEDEF.numara), true);
    });

    test('onaylanınca TOTP sıfırlanıyor, kişinin açık oturumu kapanıyor; olay kaydında kanal "yonetim_paneli" ve yapan yönetici', async () => {
      const oncesi = enBuyukOlayId();
      const c = await gonder(`/yonetim/kullanicilar/${hedefId}/totp-sifirla`, {});
      assert.equal(c.durum, 200);
      assert.match(c.govde, /id="totp-sifirlandi"/);
      assert.equal(totpEtkinMi('sicil_no', HEDEF.numara), false);
      assert.equal(psql(`SELECT count(*) FROM totp_kurtarma_kodlari WHERE kullanici_id = '${hedefId}'`)[0], '0');
      assert.equal((await hedefOturumu.istek('/roller')).konum, '/giris', 'kişinin açık oturumu kapanmadı');

      const [satir] = psql(`SELECT kullanici_id || '|' || yapan_id || '|' || ayrinti::text FROM olaylar WHERE id > ${oncesi} AND tur = 'totp_sifirlandi'`);
      assert.ok(satir, 'totp_sifirlandi olayı yazılmadı');
      const [kimin, kim, ayrinti] = satir.split('|');
      assert.equal(kimin, hedefId);
      assert.equal(kim, yoneticiId);
      const a = JSON.parse(ayrinti);
      assert.equal(a.kanal, 'yonetim_paneli');
      assert.equal(a.yapan_sicil, YONETICI.numara);
      assert.equal(a.yapan_dogrulama, 'oturum_totp');
      assert.equal(a.silinen_kurtarma_kodu, 10);
      assert.ok(a.kapatilan_oturum >= 1);
    });

    test('yönetici kendi TOTP kaydını panelden sıfırlayamıyor (GET ve POST)', async () => {
      assert.equal((await yonetici.istek(`/yonetim/kullanicilar/${yoneticiId}/totp-sifirla`)).durum, 403);
      assert.equal((await gonder(`/yonetim/kullanicilar/${yoneticiId}/totp-sifirla`, {})).durum, 403);
      assert.equal(totpEtkinMi('sicil_no', YONETICI.numara), true);
      const liste = await yonetici.istek(`/yonetim/kullanicilar?ara=${YONETICI.numara}`);
      assert.doesNotMatch(liste.govde, new RegExp(`/yonetim/kullanicilar/${yoneticiId}/totp-sifirla`));
    });

    test('geçersiz ya da olmayan kişi kimliği 404 veriyor', async () => {
      assert.equal((await yonetici.istek('/yonetim/kullanicilar/gecersiz/totp-sifirla')).durum, 404);
      assert.equal((await yonetici.istek('/yonetim/kullanicilar/00000000-0000-4000-8000-000000000000/totp-sifirla')).durum, 404);
    });
  });

  describe('gizlilik', () => {
    test('panelde üretilen anahtarlar olay kayıtlarına ve kimlik servisinin günlüğüne yazılmadı', () => {
      assert.equal(panelGizlileri.length, 4, 'anahtar testleri çalışmadı');
      const { taranan, ihlaller } = olaylariTara({ basId, parca: 1000, gizliler: panelGizlileri, kisaKodlar: [] });
      assert.ok(taranan > 0);
      assert.deepEqual(ihlaller.map(({ id, tur, alan }) => `olay ${id}: ${tur} — alan "${alan}"`), []);
      assert.deepEqual(metinTara(kimlikGunlukleri(), panelGizlileri), []);
    });
  });
});
