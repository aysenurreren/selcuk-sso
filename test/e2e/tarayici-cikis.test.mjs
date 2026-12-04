// GERÇEK TARAYICI ile çıkış: bir uygulamadan "Çıkış yap" -> end_session -> back-channel logout.
// Diğer uygulamadaki ve portaldaki oturum da kapanmalı; yeniden girişte şifre sorulmalı.
// Yalnızca TEST hesapları.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { ADRES, SECILENLER, yonlendiricileriBaslat, tarayiciAc, girisYap } from './ortak.mjs';

let yonlendiriciler = [];
before(async () => { yonlendiriciler = await yonlendiricileriBaslat(); });
after(() => yonlendiriciler.forEach((s) => s.close()));

const OBS = 'https://localhost:4001';
const KUTUPHANE = 'https://localhost:4006';

for (const ad of SECILENLER) {
  describe(`Tarayıcı: ${ad}`, () => {
    let t;
    before(async () => { t = await tarayiciAc(ad); });
    after(async () => { await t?.kapat(); });

    test('iki uygulamaya portaldan giriliyor', async () => {
      await girisYap(t.sayfa, 'Öğrenci', '990100001');
      for (const [adres, ad2] of [[OBS, /Öğrenci Bilgi Sistemi/], [KUTUPHANE, /Kütüphane Sistemi/]]) {
        await t.sayfa.goto(`${ADRES}/portal`);
        await Promise.all([t.sayfa.waitForURL(`${adres}/`), t.sayfa.getByRole('link', { name: ad2 }).click()]);
        assert.match(await t.sayfa.locator('#hosgeldiniz').textContent(), /Hoş geldiniz, Elif Demirtaş \(Test\)/);
      }
    });

    test('obs\'ta "Çıkış yap": uygulamaya dönülüyor ve "giriş yapmadınız" görünüyor', async () => {
      await t.sayfa.goto(`${OBS}/`);
      await Promise.all([t.sayfa.waitForURL(/^https:\/\/localhost:4001\/\?state=/), t.sayfa.locator('#cikis-dugmesi').click()]);
      assert.equal(await t.sayfa.locator('#giris-yok').count(), 1);
    });

    test('diğer uygulamadaki (kütüphane) oturum da kapandı (back-channel logout)', async () => {
      await t.sayfa.goto(`${KUTUPHANE}/`);
      assert.equal(await t.sayfa.locator('#giris-yok').count(), 1, 'kütüphane oturumu açık kaldı');
    });

    test('portal oturumu kapandı: portal giriş sayfasına yönlendiriyor', async () => {
      await t.sayfa.goto(`${ADRES}/portal`);
      assert.equal(new URL(t.sayfa.url()).pathname, '/giris');
    });

    test('uygulamada yeniden "Tek Şifre ile giriş": ŞİFRE soruluyor (giriş ekranı açılıyor)', async () => {
      await t.sayfa.goto(`${OBS}/`);
      await Promise.all([t.sayfa.waitForURL(`${ADRES}/giris`), t.sayfa.locator('#giris-baglantisi').click()]);
      assert.equal(await t.sayfa.locator('#sifre').count(), 1, 'şifre alanı yok');
    });

    test('konsolda hata yok (CSP ihlalleri dahil)', () => {
      assert.deepEqual(t.konsolHatalari.filter((h) => !/status of 40[13]/.test(h)), []);
    });
  });
}
