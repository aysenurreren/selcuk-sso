// 6. adım kabul testleri: zorunlu TOTP (dekan, bölüm başkanı, yönetici).
import { describe, test, before, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { Tarayici } from './lib/tarayici.mjs';
import { envOku, psql, kilitleriTemizle, kullaniciId, redisCli, rastgeleIp, guvenlikAyarlari, sanalVeriDegistir, sanalDurumlariAyarla } from './lib/altyapi.mjs';
import {
  kodUret, sirAl, otpauthAl, kurtarmaKodlariAl, totpHatasi, totpSifirla, totpEtkinMi, totpKaydiTamamla, adimSinirindanUzaklas,
} from './lib/totp.mjs';

// Bu dosyanın kullandığı test hesapları: her başlangıçta yalnızca bunların kilit sayaçları temizlenir.
const KILIT_HESAPLARI = ['990100001', 'T90002', 'T90003', 'T90004', 'T90099'];

const ENV = envOku();
const HESAP_ESIK = guvenlikAyarlari().kilit.hesap.esik;
const KILIT_MESAJI = /^Çok sayıda başarısız deneme yapıldı\. Lütfen \d+ dakika sonra tekrar deneyin\.$/;

const KEREM = { ad: 'Kerem Aydın (Test)', tur: 'personel', numara: 'T90003', sifre: ENV.TOHUM_TEST_SIFRESI, neden: 'rol:bolum_baskani' };
const AYLA = { ad: 'Ayla Şahin (Test)', tur: 'personel', numara: 'T90004', sifre: ENV.TOHUM_TEST_SIFRESI, neden: 'rol:dekan' };
const DENIZ = { ad: 'Deniz Yönetici (Test)', tur: 'personel', numara: 'T90099', sifre: ENV.TOHUM_YONETICI_SIFRESI, neden: 'yonetici' };
const ZEYNEP = { ad: 'Zeynep Arslan (Test)', tur: 'personel', numara: 'T90002', sifre: ENV.TOHUM_TEST_SIFRESI };

const sifirla = (k) => totpSifirla('sicil_no', k.numara);
const kodGonder = (t, kod, yol = '/totp') => t.istek(yol, { method: 'POST', form: { _csrf: t.sonCsrf, kod } });
const kartVarMi = (html) => /data-kart="/.test(html);
const simdi = () => psql('SELECT now()')[0];
const olaylar = (tur, id, sonra) => psql(`SELECT sonuc || ' ' || ayrinti::text FROM olaylar WHERE tur = '${tur}' AND kullanici_id = '${id}' AND zaman >= '${sonra}' ORDER BY id`);

/** Şifre adımını geçer; /roller'ın yönlendirdiği yeri döndürür. */
async function sifreAdimi(k, t = new Tarayici()) {
  const giris = await t.girisYap({ tur: k.tur, numara: k.numara, sifre: k.sifre });
  assert.equal(giris.durum, 303, `${k.ad}: şifre adımı (${giris.durum})`);
  const roller = await t.istek('/roller');
  return { t, roller };
}

/** Kayıtlı kullanıcı için tam giriş: şifre + verilen kaydırmalı TOTP kodu. */
async function totpIleGiris(k, sir, kaydirmaSn) {
  const { t, roller } = await sifreAdimi(k);
  assert.equal(roller.konum, '/totp');
  await t.istek('/totp');
  const c = await kodGonder(t, kodUret(sir, kaydirmaSn));
  return { t, c };
}

before(async () => { kilitleriTemizle(KILIT_HESAPLARI); await sanalDurumlariAyarla({}); });
after(() => { kilitleriTemizle(KILIT_HESAPLARI); [KEREM, AYLA, DENIZ, ZEYNEP].forEach(sifirla); });

// ---------------------------------------------------------------------------
describe('TOTP adımı şifreden sonra, kartlardan önce', () => {
  beforeEach(() => kilitleriTemizle(KILIT_HESAPLARI));

  for (const k of [KEREM, AYLA, DENIZ]) {
    test(`${k.ad} (${k.neden}): TOTP tamamlanmadan kart, portal, rol seçimi ve uygulama açılmıyor`, async () => {
      sifirla(k);
      const id = kullaniciId('sicil_no', k.numara);
      const baslangic = simdi();
      const { t, roller } = await sifreAdimi(k);
      assert.equal(roller.durum, 303);
      assert.equal(roller.konum, '/totp/kayit');
      assert.ok(!kartVarMi(roller.govde));

      for (const yol of ['/portal', '/git/bolum', '/git/pbs', '/git/ebys']) {
        const c = await t.istek(yol);
        assert.equal(c.durum, 302, `${yol} açıldı`);
        assert.equal(c.konum, '/roller');
      }
      await t.istek('/totp/kayit'); // CSRF token'ı al
      const sec = await t.istek('/roller/sec', { method: 'POST', form: { _csrf: t.sonCsrf, kart: 'akademik_personel|EEM' } });
      assert.equal(sec.durum, 302, 'TOTP öncesi rol seçilebildi');
      assert.equal(sec.konum, '/roller');
      const tekrar = await t.istek('/roller');
      assert.equal(tekrar.konum, '/totp/kayit');
      assert.ok(!kartVarMi(tekrar.govde));

      const nedenler = olaylar('totp_gerekli', id, baslangic);
      assert.ok(nedenler.some((o) => o.includes(`"neden": "${k.neden}"`)), nedenler.join(' | '));
    });
  }

  test('TOTP gerektirmeyen kullanıcı (Elif) TOTP sayfalarına yönlendirilmiyor; TOTP sayfaları onu kart adımına geri gönderiyor', async () => {
    const t = new Tarayici();
    await t.girisYap({ tur: 'ogrenci', numara: '990100001', sifre: ENV.TOHUM_TEST_SIFRESI });
    const roller = await t.istek('/roller');
    assert.equal(roller.konum, '/portal');
    for (const yol of ['/totp', '/totp/kayit', '/totp/kurtarma']) {
      const c = await t.istek(yol);
      assert.equal(c.konum, '/roller', yol);
    }
  });

  test('şifre adımı olmadan TOTP sayfaları açılmıyor', async () => {
    for (const yol of ['/totp', '/totp/kayit', '/totp/kurtarma', '/totp/yeni-cihaz']) {
      const c = await new Tarayici().istek(yol);
      assert.equal(c.konum, '/giris', yol);
    }
  });
});

// ---------------------------------------------------------------------------
describe('İlk girişte QR kodla kayıt', () => {
  let t;
  let sir;
  before(async () => { kilitleriTemizle(KILIT_HESAPLARI); sifirla(KEREM); ({ t } = await sifreAdimi(KEREM)); });

  test('kayıt sayfası QR kodu (SVG), elle giriş anahtarı ve otpauth adresini gösteriyor', async () => {
    const sayfa = await t.istek('/totp/kayit');
    assert.equal(sayfa.durum, 200);
    assert.match(sayfa.govde, /id="totp-qr"[^>]*><svg[^>]*viewBox/);
    sir = sirAl(sayfa.govde);
    assert.match(sir, /^[A-Z2-7]{32}$/, 'sır 160 bit base32 değil');
    const adres = new URL(otpauthAl(sayfa.govde));
    assert.equal(adres.protocol, 'otpauth:');
    assert.equal(adres.searchParams.get('secret'), sir);
    assert.equal(adres.searchParams.get('issuer'), 'Selçuk Üniversitesi SSO');
    assert.equal(adres.searchParams.get('period') ?? '30', '30');
    // Yenilemede aynı bekleyen sır gösterilir (telefonla tarama sırasında değişmez)
    assert.equal(sirAl((await t.istek('/totp/kayit')).govde), sir);
  });

  test('yanlış kodla kayıt tamamlanmıyor', async () => {
    const c = await kodGonder(t, '000000', '/totp/kayit');
    assert.equal(c.durum, 401);
    assert.match(totpHatasi(c.govde), /Kod hatalı/);
    assert.equal(totpEtkinMi('sicil_no', KEREM.numara), false);
  });

  let kurtarmaKodlari;
  test('doğru kodla kayıt tamamlanıyor; 10 kurtarma kodu yalnızca bu cevapta gösteriliyor', async () => {
    await adimSinirindanUzaklas();
    const c = await kodGonder(t, kodUret(sir), '/totp/kayit');
    assert.equal(c.durum, 200, totpHatasi(c.govde) ?? '');
    kurtarmaKodlari = kurtarmaKodlariAl(c.govde);
    assert.equal(kurtarmaKodlari.length, 10);
    assert.equal(new Set(kurtarmaKodlari).size, 10, 'kurtarma kodları benzersiz değil');
    assert.ok(kurtarmaKodlari.every((k) => /^[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/.test(k)));
    assert.equal(c.basliklar.get('cache-control'), 'no-store');
    assert.equal(totpEtkinMi('sicil_no', KEREM.numara), true);
  });

  test('kurtarma kodları bir daha gösterilmiyor (sayfa yenilense / tekrar gönderilse bile)', async () => {
    for (const c of [await t.istek('/totp/kayit'), await kodGonder(t, kodUret(sir), '/totp/kayit')]) {
      assert.notEqual(c.durum, 200);
      assert.equal(kurtarmaKodlariAl(c.govde).length, 0);
    }
  });

  test('veritabanında kurtarma kodlarının yalnızca özeti, TOTP sırrının yalnızca şifreli hâli var', () => {
    const id = kullaniciId('sicil_no', KEREM.numara);
    const ozetler = psql(`SELECT kod_ozeti FROM totp_kurtarma_kodlari WHERE kullanici_id = '${id}'`);
    assert.equal(ozetler.length, 10);
    assert.ok(ozetler.every((o) => /^[0-9a-f]{64}$/.test(o)), 'özet biçimi beklenmeyen');
    const tablo = psql(`SELECT row_to_json(k)::text FROM totp_kurtarma_kodlari k WHERE kullanici_id = '${id}'`).join('\n')
      + psql(`SELECT row_to_json(u)::text FROM kullanicilar u WHERE id = '${id}'`).join('\n');
    for (const kod of kurtarmaKodlari) {
      assert.ok(!tablo.includes(kod) && !tablo.includes(kod.replace('-', '')), 'kurtarma kodu veritabanında açık');
    }
    assert.ok(!tablo.includes(sir), 'TOTP sırrı veritabanında açık');
  });

  test('kayıttan sonra kart ekranı açılıyor', async () => {
    const roller = await t.istek('/roller');
    assert.equal(roller.durum, 200);
    assert.ok(kartVarMi(roller.govde));
  });
});

// ---------------------------------------------------------------------------
describe('Kayıtlı kullanıcının girişi, ±1 adım toleransı ve tekrar koruması', () => {
  let sir;
  before(async () => {
    kilitleriTemizle(KILIT_HESAPLARI);
    sifirla(AYLA);
    const { t } = await sifreAdimi(AYLA);
    // Kaydı bir ÖNCEKİ adımın koduyla (−30 sn) yap: tolerans içinde kabul edilmeli.
    const sayfa = await t.istek('/totp/kayit');
    sir = sirAl(sayfa.govde);
    await adimSinirindanUzaklas(20_000); // sonraki adımlarda aynı 30 sn içinde kalmak için
    for (const kaydirma of [-60, 60]) {
      const c = await kodGonder(t, kodUret(sir, kaydirma), '/totp/kayit');
      assert.equal(c.durum, 401, `${kaydirma} sn kaydırmalı kod kayıtta kabul edildi`);
    }
    const c = await kodGonder(t, kodUret(sir, -30), '/totp/kayit');
    assert.equal(c.durum, 200, '−30 sn kaydırmalı kod kayıtta reddedildi');
  });

  test('±1 adım: −60 sn ve +60 sn kodları reddedildi, −30 sn kabul edildi (kayıtta, yukarıda)', () => assert.ok(true));

  test('sonraki girişte TOTP kodu isteniyor; şimdiki adımın kodu kabul ediliyor', async () => {
    const { t, c } = await totpIleGiris(AYLA, sir, 0);
    assert.equal(c.durum, 303, totpHatasi(c.govde) ?? '');
    assert.equal(c.konum, '/roller');
    const roller = await t.istek('/roller');
    assert.ok(kartVarMi(roller.govde));
  });

  test('+30 sn (sonraki adım) kodu kabul ediliyor', async () => {
    const { c } = await totpIleGiris(AYLA, sir, 30);
    assert.equal(c.durum, 303, totpHatasi(c.govde) ?? '');
  });

  test('TEKRAR SALDIRISI: aynı kod ikinci kez kabul edilmiyor; daha eski adımın kodu da kabul edilmiyor', async () => {
    const id = kullaniciId('sicil_no', AYLA.numara);
    const baslangic = simdi();
    const ayni = await totpIleGiris(AYLA, sir, 30);
    assert.equal(ayni.c.durum, 401, 'aynı kod tekrar kabul edildi');
    const eski = await totpIleGiris(AYLA, sir, 0);
    assert.equal(eski.c.durum, 401, 'kullanılmış adımdan eski kod kabul edildi');
    const hatalar = olaylar('totp_dogrulama', id, baslangic);
    assert.equal(hatalar.filter((o) => o.includes('tekrar_kullanim')).length, 2, hatalar.join(' | '));
  });

  test('+60 sn kodu girişte de reddediliyor', async () => {
    const { c } = await totpIleGiris(AYLA, sir, 60);
    assert.equal(c.durum, 401);
  });
});

// ---------------------------------------------------------------------------
describe('Kurtarma kodları (telefonunu kaybeden dekan)', () => {
  let sir;
  let kodlar;
  before(async () => {
    kilitleriTemizle(KILIT_HESAPLARI);
    sifirla(AYLA);
    const { t } = await sifreAdimi(AYLA);
    ({ sir, kurtarmaKodlari: kodlar } = await totpKaydiTamamla(t));
  });

  async function kurtarmaIleGiris(kod) {
    const { t, roller } = await sifreAdimi(AYLA);
    assert.equal(roller.konum, '/totp');
    const sayfa = await t.istek('/totp');
    assert.match(sayfa.govde, /href="\/totp\/kurtarma"/);
    await t.istek('/totp/kurtarma');
    return { t, c: await kodGonder(t, kod, '/totp/kurtarma') };
  }

  test('kurtarma koduyla giriş yapılıyor; kalan kod sayısı gösteriliyor; portal açılıyor', async () => {
    const { t, c } = await kurtarmaIleGiris(kodlar[0]);
    assert.equal(c.durum, 200, totpHatasi(c.govde) ?? '');
    assert.match(c.govde, /id="kalan-kod">9</);
    const roller = await t.istek('/roller');
    assert.ok(kartVarMi(roller.govde));
  });

  test('aynı kurtarma kodu ikinci kez kullanılamıyor', async () => {
    const { c } = await kurtarmaIleGiris(kodlar[0]);
    assert.equal(c.durum, 401);
  });

  test('küçük harf ve tiresiz yazım kabul ediliyor; sayaç düşüyor', async () => {
    const { c } = await kurtarmaIleGiris(kodlar[1].replace('-', '').toLowerCase());
    assert.equal(c.durum, 200, totpHatasi(c.govde) ?? '');
    assert.match(c.govde, /id="kalan-kod">8</);
  });

  test('başka kullanıcının kurtarma kodu geçmiyor', async () => {
    sifirla(KEREM);
    const kerem = await sifreAdimi(KEREM);
    const { kurtarmaKodlari: keremKodlari } = await totpKaydiTamamla(kerem.t);
    const { c } = await kurtarmaIleGiris(keremKodlari[0]);
    assert.equal(c.durum, 401);
  });

  test('kurtarma kodundan sonra yeni cihaz kaydı: yeni sır, yeni kodlar; eski sır ve eski kodlar geçersiz', async () => {
    kilitleriTemizle(KILIT_HESAPLARI);
    const { t, c } = await kurtarmaIleGiris(kodlar[2]);
    assert.equal(c.durum, 200);
    const yeni = await totpKaydiTamamla(t, '/totp/yeni-cihaz');
    assert.notEqual(yeni.sir, sir);
    assert.equal(yeni.kurtarmaKodlari.length, 10);
    assert.ok(yeni.kurtarmaKodlari.every((k) => !kodlar.includes(k)));

    const eskiKod = await kurtarmaIleGiris(kodlar[3]);
    assert.equal(eskiKod.c.durum, 401, 'eski kurtarma kodu hâlâ geçiyor');
    const eskiSir = await totpIleGiris(AYLA, sir, 30);
    assert.equal(eskiSir.c.durum, 401, 'eski cihazın kodu hâlâ geçiyor');
    const yeniSir = await totpIleGiris(AYLA, yeni.sir, 30);
    assert.equal(yeniSir.c.durum, 303, 'yeni cihazın kodu geçmiyor');
  });
});

// ---------------------------------------------------------------------------
describe('Hatalı TOTP denemeleri kilit sayacına giriyor', () => {
  let sir;
  beforeEach(async () => {
    kilitleriTemizle(KILIT_HESAPLARI);
    sifirla(KEREM);
    const { t } = await sifreAdimi(KEREM);
    ({ sir } = await totpKaydiTamamla(t));
  });

  test(`${HESAP_ESIK} hatalı TOTP kodu hesabı kilitliyor; doğru kod ve şifre girişi de reddediliyor`, async () => {
    const ip = rastgeleIp();
    const { t } = await sifreAdimi(KEREM, new Tarayici({ ip }));
    await t.istek('/totp');
    let son;
    for (let i = 0; i < HESAP_ESIK; i++) son = await kodGonder(t, '000000');
    assert.equal(son.durum, 429);
    assert.match(totpHatasi(son.govde), KILIT_MESAJI);
    assert.equal((await kodGonder(t, kodUret(sir, 30))).durum, 429, 'kilitliyken doğru TOTP kodu kabul edildi');
    const sifre = await new Tarayici().girisYap({ tur: KEREM.tur, numara: KEREM.numara, sifre: KEREM.sifre });
    assert.equal(sifre.durum, 429, 'TOTP ile kilitlenen hesaba şifreyle girilebildi');
    assert.ok(Number(redisCli('GET', `bf:ip:${ip}:hata`)) >= HESAP_ESIK, 'IP sayacı artmadı');
  });

  test('şifreyle yeniden girmek TOTP sayacını SIFIRLAMIYOR (sınırsız TOTP denemesi yok)', async () => {
    for (let tur = 0; tur < 2; tur++) {
      const { t } = await sifreAdimi(KEREM);
      await t.istek('/totp');
      const adet = tur === 0 ? HESAP_ESIK - 2 : 2;
      let son;
      for (let i = 0; i < adet; i++) son = await kodGonder(t, '000000');
      if (tur === 1) assert.equal(son.durum, 429, 'şifreyle yeniden giriş TOTP sayacını sıfırladı');
    }
  });

  test('hatalı kurtarma kodları da sayaca giriyor', async () => {
    const { t } = await sifreAdimi(KEREM);
    await t.istek('/totp/kurtarma');
    let son;
    for (let i = 0; i < HESAP_ESIK; i++) son = await kodGonder(t, 'AAAAA-AAAAA', '/totp/kurtarma');
    assert.equal(son.durum, 429);
  });

  test('CSRF token\'ı olmadan TOTP kodu gönderilemiyor', async () => {
    const { t } = await sifreAdimi(KEREM);
    const c = await t.istek('/totp', { method: 'POST', form: { kod: kodUret(sir, 30) } });
    assert.equal(c.durum, 403);
  });
});

// ---------------------------------------------------------------------------
describe('Sonradan dekan veya bölüm başkanı olan kişi', () => {
  before(() => { kilitleriTemizle(KILIT_HESAPLARI); sifirla(ZEYNEP); });

  test('Zeynep dekan olunca bir sonraki girişte TOTP kaydı zorunlu; açık oturumu da kart ekranında durduruluyor', async () => {
    // Önce TOTP gerekmiyor
    const once = await sifreAdimi(ZEYNEP);
    assert.equal(once.roller.durum, 200);
    assert.ok(kartVarMi(once.roller.govde));

    const geriAl = sanalVeriDegistir('dekanlik', (veri) => {
      veri.kisiler.push({ ad: 'Zeynep Arslan (Test)', ogrenci_no: null, sicil_no: ZEYNEP.numara, roller: [{ rol: 'dekan', birim: 'MUH' }] });
    });
    try {
      // Bir sonraki giriş
      const sonra = await sifreAdimi(ZEYNEP);
      assert.equal(sonra.roller.konum, '/totp/kayit', 'dekan olan kişiden TOTP kaydı istenmedi');
      // Daha önce açılmış oturum da "Rol değiştir"de durdurulur
      const acik = await once.t.istek('/roller');
      assert.equal(acik.konum, '/totp/kayit');
      assert.equal((await once.t.istek('/portal')).durum, 302, 'açık oturumda portal hâlâ açılıyor');
    } finally {
      geriAl();
      sifirla(ZEYNEP);
    }
  });
});
