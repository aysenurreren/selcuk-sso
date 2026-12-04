// GERÇEK TARAYICI ile iki adımlı doğrulama (TOTP): kayıt, giriş ve kurtarma kodu.
// Her tarayıcı ayrı bir TOTP kullanıcısıyla çalışır (kodlar birbirini "tekrar kullanım" saymasın).
// Kullanıcıların TOTP kaydı testten önce scripts/e2e-hazirla.mjs ile sıfırlanır.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import otplib from 'otplib';
import { SECILENLER, yonlendiricileriBaslat, tarayiciAc, girisYap, cikisYap } from './ortak.mjs';

const KULLANICILAR = {
  chromium: { ad: 'Kerem Aydın (Test) — bölüm başkanı', numara: 'T90003', sifre: process.env.TOHUM_TEST_SIFRESI, kartlar: true },
  firefox: { ad: 'Ayla Şahin (Test) — dekan', numara: 'T90004', sifre: process.env.TOHUM_TEST_SIFRESI, kartlar: true },
  webkit: { ad: 'Deniz Yönetici (Test)', numara: 'T90099', sifre: process.env.TOHUM_YONETICI_SIFRESI, kartlar: false },
};

const totp = otplib.authenticator.clone({ step: 30, window: 0, digits: 6 });
const kodUret = (sir, kaydirmaSn = 0) => totp.clone({ epoch: Date.now() + kaydirmaSn * 1000 }).generate(sir);
async function adimSinirindanUzaklas(pay = 8000) {
  const adimIci = Date.now() % 30_000;
  if (30_000 - adimIci < pay) await new Promise((r) => setTimeout(r, 30_000 - adimIci + 1500));
}

let yonlendiriciler = [];
before(async () => { yonlendiriciler = await yonlendiricileriBaslat(); });
after(() => yonlendiriciler.forEach((s) => s.close()));

const yol = (sayfa) => new URL(sayfa.url()).pathname;

for (const ad of SECILENLER) {
  const k = KULLANICILAR[ad];
  describe(`Tarayıcı: ${ad} — ${k.ad}`, () => {
    let t;
    let sir;
    let kurtarmaKodlari;
    before(async () => { t = await tarayiciAc(ad); });
    after(async () => { await t?.kapat(); });

    async function kodGir(kod) {
      await t.sayfa.locator('#kod').fill(kod);
      // Yalnızca kod alanını içeren formun düğmesi (üst banttaki "Çıkış" formu değil)
      await Promise.all([t.sayfa.waitForLoadState('load'), t.sayfa.locator('form:has(#kod) button[type="submit"]').click()]);
      await t.sayfa.waitForLoadState('load');
    }

    test('şifreden sonra TOTP kayıt ekranı geliyor; QR kod görünüyor; kartlar görünmüyor', async () => {
      await girisYap(t.sayfa, 'Personel', k.numara, k.sifre);
      assert.equal(yol(t.sayfa), '/totp/kayit');
      assert.equal(await t.sayfa.locator('[data-kart]').count(), 0);
      const qr = await t.sayfa.locator('#totp-qr svg').boundingBox();
      assert.ok(qr && qr.width >= 150 && qr.height >= 150, `QR kod görünmüyor (${JSON.stringify(qr)})`);
    });

    test('"QR kodu tarayamıyorum" açılınca elle giriş anahtarı görünüyor', async () => {
      await t.sayfa.getByText('QR kodu tarayamıyorum').click();
      await t.sayfa.locator('#totp-sir').waitFor({ state: 'visible' });
      sir = (await t.sayfa.locator('#totp-sir').textContent()).replace(/\s+/g, '');
      assert.match(sir, /^[A-Z2-7]{32}$/);
    });

    test('yanlış kod reddediliyor', async () => {
      await kodGir('000000');
      assert.equal(yol(t.sayfa), '/totp/kayit');
      assert.match(await t.sayfa.locator('#totp-hatasi').textContent(), /Kod hatalı/);
    });

    test('doğru kodla kayıt tamamlanıyor; 10 kurtarma kodu gösteriliyor', async () => {
      await adimSinirindanUzaklas();
      await kodGir(kodUret(sir));
      kurtarmaKodlari = (await t.sayfa.locator('#kurtarma-kodlari code').allTextContents()).map((s) => s.trim());
      assert.equal(kurtarmaKodlari.length, 10);
      await Promise.all([t.sayfa.waitForLoadState('load'), t.sayfa.locator('#kodlari-kaydettim').click()]);
      assert.equal(yol(t.sayfa), k.kartlar ? '/roller' : '/portal');
      await cikisYap(t.sayfa);
    });

    test('sonraki girişte TOTP kodu isteniyor ve kabul ediliyor', async () => {
      await girisYap(t.sayfa, 'Personel', k.numara, k.sifre);
      assert.equal(yol(t.sayfa), '/totp');
      await kodGir(kodUret(sir, 30)); // kayıtta kullanılan adımdan sonraki adım
      assert.equal(yol(t.sayfa), k.kartlar ? '/roller' : '/portal');
      await cikisYap(t.sayfa);
    });

    test('kurtarma koduyla giriş: kalan 9 kod', async () => {
      await girisYap(t.sayfa, 'Personel', k.numara, k.sifre);
      assert.equal(yol(t.sayfa), '/totp');
      await Promise.all([t.sayfa.waitForURL(/\/totp\/kurtarma$/), t.sayfa.locator('#kurtarma-baglantisi').click()]);
      await kodGir(kurtarmaKodlari[0]);
      assert.equal((await t.sayfa.locator('#kalan-kod').textContent()).trim(), '9');
      await Promise.all([t.sayfa.waitForLoadState('load'), t.sayfa.locator('#devam-et').click()]);
      assert.equal(yol(t.sayfa), k.kartlar ? '/roller' : '/portal');
      await cikisYap(t.sayfa);
    });

    test('TOTP ekranları telefon genişliğinde (375 px) taşmıyor', async () => {
      await t.sayfa.setViewportSize({ width: 375, height: 800 });
      await girisYap(t.sayfa, 'Personel', k.numara, k.sifre);
      const tasma = await t.sayfa.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(tasma <= 0, `${tasma} px taşıyor`);
      await t.sayfa.setViewportSize({ width: 1280, height: 800 });
    });

    test('konsolda hata yok (CSP ihlalleri dahil; QR SVG satır içi stil kullanmıyor)', () => {
      assert.deepEqual(t.konsolHatalari.filter((h) => !/status of 40[13]/.test(h)), []);
    });
  });
}
