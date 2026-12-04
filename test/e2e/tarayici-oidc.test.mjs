// GERÇEK TARAYICI ile OIDC: portaldan sanal uygulamaya geçiş ve uygulamadan başlayan giriş.
// Sanal uygulamalar openid-client kullanır; akış tamamen gerçektir (kod, PKCE, token, ID token doğrulaması).
// Yalnızca TEST hesapları.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { ADRES, SECILENLER, yonlendiricileriBaslat, tarayiciAc, girisYap, cikisYap } from './ortak.mjs';

let yonlendiriciler = [];
before(async () => { yonlendiriciler = await yonlendiricileriBaslat(); });
after(() => yonlendiriciler.forEach((s) => s.close()));

const hosgeldiniz = (sayfa) => sayfa.locator('#hosgeldiniz').textContent().then((s) => s.trim());

for (const ad of SECILENLER) {
  describe(`Tarayıcı: ${ad}`, () => {
    let t;
    before(async () => { t = await tarayiciAc(ad); });
    after(async () => { await t?.kapat(); });

    test('portaldan uygulamaya tıklayınca şifre sorulmadan "Hoş geldiniz" sayfası açılıyor', async () => {
      await girisYap(t.sayfa, 'Öğrenci', '990100001');
      assert.equal(new URL(t.sayfa.url()).pathname, '/portal');
      const girisSayfasi = [];
      t.sayfa.on('framenavigated', (c) => { if (c === t.sayfa.mainFrame() && c.url().startsWith(`${ADRES}/giris`)) girisSayfasi.push(c.url()); });
      await Promise.all([
        t.sayfa.waitForURL('https://localhost:4001/'),
        t.sayfa.getByRole('link', { name: /Öğrenci Bilgi Sistemi/ }).click(),
      ]);
      assert.equal(await hosgeldiniz(t.sayfa), 'Hoş geldiniz, Elif Demirtaş (Test). Rolünüz: ogrenci');
      assert.deepEqual(girisSayfasi, [], 'akış sırasında giriş sayfası açıldı (şifre soruldu)');
      await t.sayfa.goto(`${ADRES}/portal`);
      await cikisYap(t.sayfa);
    });

    test('uygulamadan başlayan giriş: giriş + rol seçimi sonrası uygulamaya dönülüyor (ara sayfa/CSP)', async () => {
      await t.sayfa.goto('https://localhost:4002/');
      await Promise.all([t.sayfa.waitForURL(`${ADRES}/giris`), t.sayfa.locator('#giris-baglantisi').click()]);
      await t.sayfa.getByText('Personel', { exact: true }).click();
      await t.sayfa.locator('#numara').fill('T90002');
      await t.sayfa.locator('#sifre').fill(process.env.TOHUM_TEST_SIFRESI);
      await Promise.all([t.sayfa.waitForURL(`${ADRES}/roller`), t.sayfa.getByRole('button', { name: 'Giriş yap' }).click()]);
      await Promise.all([
        t.sayfa.waitForURL('https://localhost:4002/'),
        t.sayfa.locator('button[data-kart="danisman|BM"]').click(),
      ]);
      assert.equal(await hosgeldiniz(t.sayfa), 'Hoş geldiniz, Zeynep Arslan (Test). Rolünüz: danisman');
    });

    test('rol değiştirip başka role ait uygulamaya geçince token\'da yeni rol var', async () => {
      await t.sayfa.goto(`${ADRES}/roller`);
      await Promise.all([t.sayfa.waitForURL(`${ADRES}/portal`), t.sayfa.locator('button[data-kart="akademik_personel|BM"]').click()]);
      await Promise.all([
        t.sayfa.waitForURL('https://localhost:4004/'),
        t.sayfa.getByRole('link', { name: /Personel Bilgi Sistemi/ }).click(),
      ]);
      assert.equal(await hosgeldiniz(t.sayfa), 'Hoş geldiniz, Zeynep Arslan (Test). Rolünüz: akademik_personel');
      await t.sayfa.goto(`${ADRES}/portal`);
      await cikisYap(t.sayfa);
    });

    test('konsolda hata yok (CSP ihlalleri dahil)', () => {
      assert.deepEqual(t.konsolHatalari.filter((h) => !/status of 40[13]/.test(h)), []);
    });
  });
}
