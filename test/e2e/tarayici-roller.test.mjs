// GERÇEK TARAYICI ile rol kartları ve portal (Chromium, Firefox, WebKit).
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { ADRES, SECILENLER, yonlendiricileriBaslat, tarayiciAc, girisYap, cikisYap } from './ortak.mjs';

let yonlendiriciler = [];
before(async () => { yonlendiriciler = await yonlendiricileriBaslat(); });
after(() => yonlendiriciler.forEach((s) => s.close()));

const yol = (sayfa) => new URL(sayfa.url()).pathname;
const kartlar = (sayfa) => sayfa.locator('#rol-kartlari button[data-kart]');
const uygulamaAdlari = async (sayfa) => (await sayfa.locator('#uygulamalar .uygulama-ad').allTextContents()).map((s) => s.trim()).sort();

for (const ad of SECILENLER) {
  describe(`Tarayıcı: ${ad}`, () => {
    let t;
    before(async () => { t = await tarayiciAc(ad); });
    after(async () => { await t?.kapat(); });

    test('çok rollü kullanıcı (Zeynep): kart ekranı, her (rol, birim) için tek kart', async () => {
      await girisYap(t.sayfa, 'Personel', 'T90002');
      assert.equal(yol(t.sayfa), '/roller');
      assert.deepEqual(
        (await kartlar(t.sayfa).evaluateAll((d) => d.map((e) => e.dataset.kart))).sort(),
        ['akademik_personel|BM', 'danisman|BM', 'danisman|FEN'],
      );
      const ilk = t.sayfa.locator('button[data-kart="akademik_personel|BM"]');
      assert.equal((await ilk.locator('.rol-karti-rol').textContent()).trim(), 'Akademik Personel');
      assert.equal((await ilk.locator('.rol-karti-birim').textContent()).trim(), 'Bilgisayar Mühendisliği');
    });

    test('kart seçilince portal yalnızca o rolün uygulamalarını listeliyor', async () => {
      await Promise.all([t.sayfa.waitForURL(/\/portal$/), t.sayfa.locator('button[data-kart="danisman|BM"]').click()]);
      assert.equal((await t.sayfa.locator('#aktif-rol .aktif-rol-ad').textContent()).trim(), 'Danışman');
      assert.deepEqual(await uygulamaAdlari(t.sayfa), ['Akademik Danışmanlık', 'Öğrenci Bilgi Sistemi']);
    });

    test('"Rol değiştir" kart ekranına döndürüyor; şu anki rol işaretli; başka rol seçilebiliyor', async () => {
      await Promise.all([t.sayfa.waitForURL(/\/roller$/), t.sayfa.getByRole('link', { name: 'Rol değiştir' }).click()]);
      assert.equal(await t.sayfa.locator('button.rol-karti-aktif').getAttribute('data-kart'), 'danisman|BM');
      await Promise.all([t.sayfa.waitForURL(/\/portal$/), t.sayfa.locator('button[data-kart="akademik_personel|BM"]').click()]);
      assert.deepEqual(await uygulamaAdlari(t.sayfa), [
        'Elektronik Belge Yönetim Sistemi', 'Kütüphane Sistemi', 'Personel Bilgi Sistemi',
        'Uzaktan Eğitim Sistemi', 'Yemekhane ve Kart Sistemi',
      ]);
    });

    test('portal uygulama bağlantıları kimlik servisinin geçiş adresine gidiyor', async () => {
      const hrefler = await t.sayfa.locator('#uygulamalar a').evaluateAll((d) => d.map((e) => e.getAttribute('href')));
      assert.ok(hrefler.length > 0 && hrefler.every((h) => /^\/git\/[a-z0-9_-]+$/.test(h)), hrefler.join(', '));
      await cikisYap(t.sayfa);
    });

    test('tek rollü kullanıcı (Elif): kart ekranı görülmeden portal; "Rol değiştir" yok', async () => {
      // /roller sunucu tarafında 303 ile /portal'a yönlendirir; kart sayfası hiç oluşturulmaz.
      await girisYap(t.sayfa, 'Öğrenci', '990100001');
      assert.equal(yol(t.sayfa), '/portal');
      assert.equal(await t.sayfa.locator('#rol-kartlari').count(), 0);
      assert.equal(await t.sayfa.getByRole('link', { name: 'Rol değiştir' }).count(), 0);
      assert.equal((await t.sayfa.locator('#aktif-rol .aktif-rol-ad').textContent()).trim(), 'Öğrenci');
      assert.equal((await uygulamaAdlari(t.sayfa)).length, 5);
      await cikisYap(t.sayfa);
    });

    test('rolü olmayan kullanıcı (Can Yıldız): "yetkiniz bulunamadı" ekranı', async () => {
      await girisYap(t.sayfa, 'Personel', 'T90097');
      assert.equal((await t.sayfa.locator('#yetki-yok').textContent()).trim(), 'Şu an hiçbir uygulamada yetkiniz bulunamadı');
      await cikisYap(t.sayfa);
    });

    test('kart ekranı ve portal telefon genişliğinde (375 px) yatay kaydırma olmadan sığıyor', async () => {
      await t.sayfa.setViewportSize({ width: 375, height: 800 });
      await girisYap(t.sayfa, 'Personel', 'T90002');
      const tasma = () => t.sayfa.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok((await tasma()) <= 0, `kart ekranı ${await tasma()} px taşıyor`);
      await Promise.all([t.sayfa.waitForURL(/\/portal$/), t.sayfa.locator('button[data-kart="akademik_personel|BM"]').click()]);
      assert.ok((await tasma()) <= 0, `portal ${await tasma()} px taşıyor`);
      await cikisYap(t.sayfa);
      await t.sayfa.setViewportSize({ width: 1280, height: 800 });
    });

    test('konsolda hata yok (CSP ihlalleri dahil)', () => {
      assert.deepEqual(t.konsolHatalari.filter((h) => !/status of 40[13]/.test(h)), []);
    });
  });
}
