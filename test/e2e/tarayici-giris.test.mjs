// GERÇEK TARAYICI ile uçtan uca giriş testleri (Chromium = Chrome/Edge, Firefox, WebKit = Safari).
//
// Node fetch tabanlı testler tarayıcının şu davranışlarını taklit etmez; bu test bunları yakalar:
//  - Form gönderiminde Origin başlığı (Referrer-Policy'ye göre "null" olabilir)
//  - Secure / HttpOnly / SameSite çerezlerin gerçekten saklanıp geri gönderilmesi
//  - CSP'nin script/stil/görseli engellemesi (konsol hataları)
//
// Çalıştırma (proje kökünden): npm run test:e2e
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium, firefox, webkit } from 'playwright';
import { yonlendirmeleriBaslat } from './yonlendirici.mjs';

// Gerçek kullanıcıyla aynı adres. Sertifika hataları YOK SAYILMAZ (ignoreHTTPSErrors kullanılmaz);
// geliştirme CA'sı hazirla.sh ile tarayıcıların güven depolarına eklenir.
const ADRES = 'https://localhost:3000';
const SIFRE = process.env.TOHUM_TEST_SIFRESI;
const MOTORLAR = { chromium, firefox, webkit };
const SECILENLER = (process.env.TARAYICILAR ?? 'chromium,firefox,webkit').split(',').map((s) => s.trim());

let yonlendiriciler = [];
before(async () => {
  assert.ok(SIFRE, 'TOHUM_TEST_SIFRESI ortam değişkeni yok');
  yonlendiriciler = await yonlendirmeleriBaslat(process.env.YONLENDIRMELER ?? '3000=kimlik:3000');
});
after(() => yonlendiriciler.forEach((s) => s.close()));

for (const ad of SECILENLER) {
  describe(`Tarayıcı: ${ad}`, () => {
    let tarayici;
    let baglam;
    let sayfa;
    const konsolHatalari = [];
    const postIstekleri = [];

    before(async () => {
      if (ad === 'firefox' && process.env.FIREFOX_PROFILI) {
        // Firefox kendi profilindeki NSS veritabanına güvenir; CA bu profile eklendi.
        baglam = await firefox.launchPersistentContext(process.env.FIREFOX_PROFILI, { locale: 'tr-TR' });
        sayfa = baglam.pages()[0] ?? await baglam.newPage();
      } else {
        tarayici = await MOTORLAR[ad].launch();
        baglam = await tarayici.newContext({ locale: 'tr-TR' });
        sayfa = await baglam.newPage();
      }
      sayfa.on('console', (m) => { if (m.type() === 'error') konsolHatalari.push(m.text()); });
      sayfa.on('pageerror', (h) => konsolHatalari.push(`pageerror: ${h.message}`));
      sayfa.on('request', async (r) => {
        if (r.method() === 'POST') postIstekleri.push({ url: r.url(), origin: (await r.allHeaders()).origin ?? '(yok)' });
      });
    });
    after(async () => { await baglam?.close(); await tarayici?.close(); });

    /** Hata mesajlarına tanı bilgisi ekler: sayfa başlığı, son POST'un Origin'i, çerezler. */
    async function tani() {
      const baslik = await sayfa.locator('h1').first().textContent().catch(() => '?');
      const cerezler = (await baglam.cookies()).map((c) => `${c.name}(secure=${c.secure},httpOnly=${c.httpOnly},sameSite=${c.sameSite})`);
      return `\n  sayfa: ${sayfa.url()} — "${baslik?.trim()}"\n  son POST: ${JSON.stringify(postIstekleri.at(-1))}\n  çerezler: ${cerezler.join(', ') || '(yok)'}`;
    }

    async function girisYap(turEtiketi, numara, sifre) {
      await sayfa.goto(`${ADRES}/giris`);
      await sayfa.getByText(turEtiketi, { exact: true }).click();
      await sayfa.locator('#numara').fill(numara);
      await sayfa.locator('#sifre').fill(sifre);
      await Promise.all([sayfa.waitForLoadState('load'), sayfa.getByRole('button', { name: 'Giriş yap' }).click()]);
      await sayfa.waitForLoadState('load');
    }

    test('HTTPS bağlantısı sertifika uyarısı olmadan kuruluyor (geliştirme CA\'sı)', async () => {
      const cevap = await sayfa.goto(`${ADRES}/giris`);
      assert.equal(cevap.status(), 200);
      assert.ok(sayfa.url().startsWith('https://localhost:3000/'));
      const guvenli = await sayfa.evaluate(() => window.isSecureContext && location.protocol);
      assert.equal(guvenli, 'https:');
      // Asıl kanıt: sayfa, sertifika hataları yok sayılmadan HTTPS ile açılabildi.
      // Yayıncı adını bildiren motorlarda (Chromium, Firefox) ayrıca kontrol edilir;
      // Playwright WebKit'te "issuer" alanını döndürmez.
      const ayrinti = await cevap.securityDetails();
      if (ayrinti?.issuer) assert.match(ayrinti.issuer, /Selcuk SSO Gelistirme CA/, `beklenmeyen sertifika yayıncısı: ${ayrinti.issuer}`);
    });

    test('giriş sayfası eksiksiz yükleniyor (logo, stil, betik)', async () => {
      const cevap = await sayfa.goto(`${ADRES}/giris`);
      assert.equal(cevap.status(), 200);
      const logoGenisligi = await sayfa.locator('img.logo').evaluate((img) => img.naturalWidth);
      assert.ok(logoGenisligi > 0, 'logo yüklenmedi');
      const cizgiRengi = await sayfa.locator('.ust-bant').evaluate((e) => getComputedStyle(e).borderBottomColor);
      assert.equal(cizgiRengi, 'rgb(250, 200, 0)', 'stil dosyası uygulanmadı');
      await sayfa.getByText('Personel', { exact: true }).click();
      assert.equal(await sayfa.locator('#numara-etiketi').textContent(), 'Sicil numarası', 'giris.js çalışmadı');
    });

    test('yanlış şifre genel hata mesajını gösterir', async () => {
      await girisYap('Öğrenci', '990100001', 'Yanlis-Sifre-123');
      const mesaj = await sayfa.locator('#giris-hatasi').textContent().catch(() => null);
      assert.equal(mesaj, 'Numara veya şifre hatalı.', `beklenen hata mesajı yok${await tani()}`);
    });

    test('öğrenci numarası ve doğru şifreyle giriş portala götürür', async () => {
      await girisYap('Öğrenci', '990100001', SIFRE);
      assert.ok(sayfa.url().endsWith('/portal'), `portala gidilmedi${await tani()}`);
      // Portal (5. adım): kullanıcı adı üstteki kullanıcı bandında, başlık "Uygulamalarım"
      assert.equal((await sayfa.locator('.kullanici-adi').textContent()).trim(), 'Elif Demirtaş (Test)');
      assert.equal((await sayfa.locator('h1').textContent()).trim(), 'Uygulamalarım');
    });

    test('oturum çerezi tarayıcıda HttpOnly + Secure + SameSite=Lax olarak saklandı', async () => {
      const cerez = (await baglam.cookies()).find((c) => c.name === 'sso_oturum');
      assert.ok(cerez, `oturum çerezi tarayıcıda yok${await tani()}`);
      assert.equal(cerez.httpOnly, true);
      assert.equal(cerez.secure, true);
      assert.equal(cerez.sameSite, 'Lax');
      // HttpOnly: sayfadaki betik çerezi okuyamamalı
      assert.doesNotMatch(await sayfa.evaluate(() => document.cookie), /sso_oturum/);
    });

    test('çıkış oturumu kapatır', async () => {
      await Promise.all([sayfa.waitForURL(/\/giris\?cikis=1$/), sayfa.getByRole('button', { name: 'Çıkış' }).click()]);
      assert.equal(await sayfa.locator('#giris-bilgisi').textContent(), 'Oturumunuz kapatıldı.');
      await sayfa.goto(`${ADRES}/portal`);
      assert.ok(sayfa.url().endsWith('/giris'), 'çıkıştan sonra portal hâlâ açılıyor');
    });

    test('personel sicil numarasıyla giriş', async () => {
      await girisYap('Personel', 'T90005', SIFRE);
      assert.ok(sayfa.url().endsWith('/portal'), `portala gidilmedi${await tani()}`);
      assert.equal((await sayfa.locator('.kullanici-adi').textContent()).trim(), 'Burak Çelik (Test)');
    });

    test('form gönderimlerinde tarayıcı doğru Origin başlığını gönderiyor', () => {
      assert.ok(postIstekleri.length >= 3, 'POST isteği yakalanmadı');
      const yanlis = postIstekleri.filter((p) => p.origin !== ADRES);
      assert.deepEqual(yanlis, [], `Origin "${ADRES}" bekleniyordu`);
    });

    test('konsolda hata yok (CSP ihlalleri dahil)', () => {
      assert.deepEqual(konsolHatalari.filter((h) => !/status of 40[13]/.test(h)), []);
    });
  });
}
