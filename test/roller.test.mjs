// 5. adım kabul testleri: paralel rol sorgulama, rol kartları, portal, rol seçimi ve değiştirme.
//
// Beklenen kartlar ELLE yazılmaz: test/beklenen-roller.json'daki ham rollerden, config/roller.json ve
// config/birimler.json listelerine göre süzülerek hesaplanır. Böylece veri değişirse beklenti de tutarlı kalır.
import { describe, test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Tarayici } from './lib/tarayici.mjs';
import { KOK, envOku, psql, kilitleriTemizle, TEST_HESABI_NUMARALARI, sanalDurumlariAyarla, sanalVeriDegistir, kullaniciId } from './lib/altyapi.mjs';
import { totpGerekirMi, totpSifirla, ikinciFaktorleRollereGit } from './lib/totp.mjs';

// Bu dosya beklenen-roller.json'daki TÜM test hesaplarıyla giriş yapar.
const KILIT_HESAPLARI = TEST_HESABI_NUMARALARI;

const ENV = envOku();
const oku = (...yol) => JSON.parse(readFileSync(join(KOK, ...yol), 'utf8'));
// Yönetici hesabının şifresi ayrıdır (tohum verisindeki "yonetici" bayrağına göre seçilir).
const YONETICI_SICILLERI = new Set(oku('tohum', 'kullanicilar.json').kullanicilar.filter((k) => k.yonetici).map((k) => k.sicil_no));
const sifresi = (k) => (YONETICI_SICILLERI.has(k.sicil_no) ? ENV.TOHUM_YONETICI_SIFRESI : ENV.TOHUM_TEST_SIFRESI);
const BEKLENTI = oku('test', 'beklenen-roller.json');
const GECERLI_ROLLER = new Set(oku('config', 'roller.json').roller.map((r) => r.kod));
const GECERLI_BIRIMLER = new Set(Object.keys(oku('config', 'birimler.json').birimler));
const UYGULAMALAR = oku('sanal-uygulamalar', 'ayarlar', 'uygulamalar.json').uygulamalar;
const YETKI_YOK_MESAJI = 'Şu an hiçbir uygulamada yetkiniz bulunamadı';

// Testler YALNIZCA test hesaplarını kullanır (demo hesaplarına dokunulmaz).
const TEST_KISILERI = BEKLENTI.kullanicilar.filter((k) => k.test_hesabi);
const kisi = (ad) => {
  const k = TEST_KISILERI.find((x) => x.ad === ad);
  if (!k) throw new Error(`test hesabı bulunamadı: ${ad}`);
  return k;
};
const sirala = (d) => [...d].sort();

/** Beklenen kartlar: "rol|birim" -> o çifti döndüren uygulama kodları (haric: cevap vermeyen uygulamalar). */
function beklenenKartlar(k, haric = []) {
  const kartlar = new Map();
  for (const [kod, roller] of Object.entries(k.roller)) {
    if (haric.includes(kod)) continue;
    for (const cift of roller) {
      const [rol, birim] = cift.split('@');
      if (!GECERLI_ROLLER.has(rol) || !GECERLI_BIRIMLER.has(birim)) continue;
      const anahtar = `${rol}|${birim}`;
      if (!kartlar.has(anahtar)) kartlar.set(anahtar, new Set());
      kartlar.get(anahtar).add(kod);
    }
  }
  return kartlar;
}

const kartlariOku = (html) => [...html.matchAll(/class="rol-karti[^"]*" data-kart="([^"]+)"/g)].map((m) => m[1]);
const uygulamalariOku = (html) => [...html.matchAll(/data-uygulama="([^"]+)"/g)].map((m) => m[1]);
const aktifRolOku = (html) => html.match(/id="aktif-rol" data-kart="([^"]+)"/)?.[1] ?? null;

function girisBilgisi(k) {
  return k.sicil_no ? { tur: 'personel', numara: k.sicil_no } : { tur: 'ogrenci', numara: k.ogrenci_no };
}

/**
 * Giriş yapar ve /roller'a gider; kişi TOTP gerektiriyorsa (dekan, bölüm başkanı, yönetici) TOTP
 * kaydını sıfırlayıp yeniden tamamlar (6. adım). { t, roller (cevap), sure } döner.
 */
async function girisVeRoller(k) {
  const totpli = totpGerekirMi(k);
  if (totpli) totpSifirla(k.sicil_no ? 'sicil_no' : 'ogrenci_no', k.sicil_no ?? k.ogrenci_no);
  const t = new Tarayici();
  const giris = await t.girisYap({ ...girisBilgisi(k), sifre: sifresi(k) });
  assert.equal(giris.durum, 303, `${k.ad}: giriş başarısız (${giris.durum})`);
  assert.equal(giris.konum, '/roller');
  const baslangic = performance.now();
  const roller = totpli ? await ikinciFaktorleRollereGit(t) : await t.istek('/roller');
  return { t, roller, sure: performance.now() - baslangic };
}

async function kartSec(t, anahtar) {
  return t.istek('/roller/sec', { method: 'POST', form: { _csrf: t.sonCsrf, kart: anahtar } });
}

const simdi = () => psql('SELECT now()')[0];
const olaylar = (tur, kullanici, sonra) => psql(
  `SELECT ayrinti::text FROM olaylar WHERE tur = '${tur}' AND kullanici_id = '${kullanici}' AND zaman >= '${sonra}' ORDER BY id`,
).map((s) => JSON.parse(s));

before(async () => {
  kilitleriTemizle(KILIT_HESAPLARI);
  await sanalDurumlariAyarla({});
});
after(async () => {
  await sanalDurumlariAyarla({});
  kilitleriTemizle(KILIT_HESAPLARI);
});

// ---------------------------------------------------------------------------
describe('Kartlar ve portal (her test kullanıcısı)', () => {
  for (const k of TEST_KISILERI) {
    const beklenen = beklenenKartlar(k);
    if (beklenen.size < 2) continue;
    test(`${k.ad}: kartlar beklenen (rol, birim) çiftleri, her çift TEK kart`, async () => {
      const { roller } = await girisVeRoller(k);
      assert.equal(roller.durum, 200);
      const gelen = kartlariOku(roller.govde);
      assert.equal(new Set(gelen).size, gelen.length, `aynı kart birden fazla kez gösterildi: ${gelen.join(', ')}`);
      assert.deepEqual(sirala(gelen), sirala(beklenen.keys()));
    });

    test(`${k.ad}: portalda yalnızca seçilen rolü döndüren uygulamalar listeleniyor`, async () => {
      const { t } = await girisVeRoller(k);
      for (const [anahtar, uygulamalar] of beklenen) {
        const sec = await kartSec(t, anahtar);
        assert.equal(sec.durum, 303, `${anahtar} seçilemedi`);
        const portal = await t.istek('/portal');
        assert.equal(aktifRolOku(portal.govde), anahtar);
        assert.deepEqual(sirala(uygulamalariOku(portal.govde)), sirala(uygulamalar), `${anahtar} için uygulamalar`);
      }
    });
  }

  test('Zeynep: akademik_personel@BM 5 uygulamadan geliyor ama TEK kart (somut örnek)', async () => {
    const { roller } = await girisVeRoller(kisi('Zeynep Arslan (Test)'));
    const kartlar = kartlariOku(roller.govde);
    assert.equal(kartlar.filter((a) => a === 'akademik_personel|BM').length, 1);
    // "5 uygulama" yazısı aynı kartın (</button>'a kadar) içinde olmalı
    assert.match(roller.govde, /data-kart="akademik_personel\|BM">(?:(?!<\/button>)[\s\S])*?>5 uygulama/);
  });
});

// ---------------------------------------------------------------------------
describe('Listede olmayan rol ve birim', () => {
  test('Burak: kütüphanenin "misafir" rolü ve kart sisteminin "YMK" birimi kart olmuyor, olay kaydına yazılıyor', async () => {
    const k = kisi('Burak Çelik (Test)');
    const id = kullaniciId('sicil_no', k.sicil_no);
    const baslangic = simdi();
    const { t, roller } = await girisVeRoller(k);

    // Süzüldükten sonra tek geçerli kart kalır -> doğrudan portal
    assert.equal(roller.durum, 303);
    const portal = await t.takipEt(roller);
    assert.equal(aktifRolOku(portal.govde), 'idari_personel|OIDB');
    assert.doesNotMatch(portal.govde, /misafir|YMK/);

    const yokSayilan = olaylar('rol_yok_sayildi', id, baslangic);
    assert.ok(yokSayilan.some((o) => o.uygulama === 'kutuphane' && o.rol === 'misafir' && o.neden === 'bilinmeyen_rol'), JSON.stringify(yokSayilan));
    assert.ok(yokSayilan.some((o) => o.uygulama === 'kart' && o.birim === 'YMK' && o.neden === 'bilinmeyen_birim'), JSON.stringify(yokSayilan));
  });
});

// ---------------------------------------------------------------------------
describe('Yavaş veya kapalı uygulama', () => {
  after(() => sanalDurumlariAyarla({}));

  test('obs YAVAŞ, ebys KAPALI: giriş ve diğer kartlar normal; kullanıcıya hangi uygulamanın cevap vermediği gösterilmiyor; kayda geçiyor', async () => {
    await sanalDurumlariAyarla({ obs: 'yavas', ebys: 'kapali' });
    const k = kisi('Zeynep Arslan (Test)');
    const id = kullaniciId('sicil_no', k.sicil_no);
    const baslangic = simdi();
    const { t, roller, sure } = await girisVeRoller(k);

    // 2 sn zaman sınırı uygulandı: yavaş uygulamanın 3 sn'sini beklemedi, ama sınır kadar bekledi
    assert.ok(sure >= 1900 && sure < 3000, `rol sorgusu ${sure.toFixed(0)} ms sürdü`);
    assert.equal(roller.durum, 200);
    const beklenen = beklenenKartlar(k, ['obs', 'ebys']);
    assert.deepEqual(sirala(kartlariOku(roller.govde)), sirala(beklenen.keys()));

    // Kullanıcıya hangi uygulamanın cevap vermediği gösterilmez
    for (const yasak of [/Öğrenci Bilgi Sistemi/, /Elektronik Belge/, /\bobs\b/i, /\bebys\b/i, /cevap verme/i, /zaman aşımı/i, /ulaşılam/i]) {
      assert.doesNotMatch(roller.govde, yasak);
    }

    // Portal: cevap vermeyen uygulamalar listede yok, diğerleri var
    await kartSec(t, 'akademik_personel|BM');
    const portal = await t.istek('/portal');
    assert.deepEqual(sirala(uygulamalariOku(portal.govde)), sirala(beklenen.get('akademik_personel|BM')));

    // Kayıt
    const hatalar = olaylar('rol_sorgu_hatasi', id, baslangic);
    assert.ok(hatalar.some((o) => o.uygulama === 'obs' && o.neden === 'zaman_asimi'), JSON.stringify(hatalar));
    assert.ok(hatalar.some((o) => o.uygulama === 'ebys' && o.neden === 'baglanti_hatasi'), JSON.stringify(hatalar));
    const [ozet] = olaylar('rol_sorgusu', id, baslangic);
    assert.deepEqual(sirala(ozet.cevap_vermeyen), ['ebys', 'obs']);
  });

  test('TÜM uygulamalar kapalı: giriş yine çalışıyor, "yetkiniz bulunamadı" ekranı çıkıyor', async () => {
    await sanalDurumlariAyarla(Object.fromEntries(UYGULAMALAR.map((u) => [u.kod, 'kapali'])));
    const { roller } = await girisVeRoller(kisi('Elif Demirtaş (Test)'));
    assert.equal(roller.durum, 200);
    assert.match(roller.govde, new RegExp(`id="yetki-yok">${YETKI_YOK_MESAJI}<`));
    assert.deepEqual(kartlariOku(roller.govde), []);
  });
});

// ---------------------------------------------------------------------------
describe('Hiç rol yok / tek rol', () => {
  beforeEach(() => sanalDurumlariAyarla({}));

  test('hiçbir uygulamada kaydı olmayan kişi (Can Yıldız): "yetkiniz bulunamadı" ekranı; portal açılmıyor', async () => {
    const { t, roller } = await girisVeRoller(kisi('Can Yıldız (Test)'));
    assert.equal(roller.durum, 200);
    assert.match(roller.govde, new RegExp(`id="yetki-yok">${YETKI_YOK_MESAJI}<`));
    assert.deepEqual(kartlariOku(roller.govde), []);
    const portal = await t.istek('/portal');
    assert.equal(portal.durum, 302);
    assert.equal(portal.konum, '/roller');
  });

  for (const ad of ['Elif Demirtaş (Test)', 'Deniz Yönetici (Test)']) {
    test(`tek rolü olan ${ad}: kart ekranı görülmeden doğrudan portala geçiliyor`, async () => {
      const k = kisi(ad);
      const [[anahtar, uygulamalar]] = [...beklenenKartlar(k)];
      const { t, roller } = await girisVeRoller(k);
      assert.equal(roller.durum, 303, 'kart ekranı gösterildi');
      assert.equal(roller.konum, '/portal');
      const portal = await t.istek('/portal');
      assert.equal(aktifRolOku(portal.govde), anahtar);
      assert.deepEqual(sirala(uygulamalariOku(portal.govde)), sirala(uygulamalar));
      assert.doesNotMatch(portal.govde, /id="rol-degistir"/, 'tek rolde "Rol değiştir" gösterilmemeli');
    });
  }
});

// ---------------------------------------------------------------------------
describe('Sunucu tarafı doğrulama: sahip olunmayan rol seçilemez', () => {
  before(() => sanalDurumlariAyarla({}));

  test('Zeynep form değerini değiştirerek başka rol seçemez; aktif rol değişmez; olay kaydı yazılır', async () => {
    const k = kisi('Zeynep Arslan (Test)');
    const id = kullaniciId('sicil_no', k.sicil_no);
    const baslangic = simdi();
    const { t } = await girisVeRoller(k);
    assert.equal((await kartSec(t, 'akademik_personel|BM')).durum, 303);

    for (const sahte of ['dekan|MUH', 'bolum_baskani|EEM', 'misafir|KDB', 'akademik_personel|EEM', 'ogrenci|BM', 'danisman|BM|x', '', 'akademik_personel']) {
      const c = await kartSec(t, sahte);
      assert.equal(c.durum, 403, `"${sahte}" kabul edildi`);
    }
    const portal = await t.istek('/portal');
    assert.equal(aktifRolOku(portal.govde), 'akademik_personel|BM', 'aktif rol değişti');

    const basarisiz = olaylar('rol_secimi', id, baslangic).filter((o) => o.neden === 'kartlarda_yok');
    assert.equal(basarisiz.length, 8);
  });

  test('aktif rolde olmayan uygulamaya URL ile geçilemez (403); olan uygulamaya geçilir', async () => {
    const { t } = await girisVeRoller(kisi('Zeynep Arslan (Test)'));
    await kartSec(t, 'danisman|BM');
    assert.equal((await t.istek('/git/pbs')).durum, 403, 'danışman rolünde PBS açıldı');
    assert.equal((await t.istek('/git/bolum')).durum, 403);
    assert.equal((await t.istek('/git/olmayan-uygulama')).durum, 403);
    const izinli = await t.istek('/git/obs');
    assert.equal(izinli.durum, 303);
    assert.equal(izinli.konum, 'https://localhost:4001/giris');
  });

  test('CSRF token\'ı olmadan rol seçilemez', async () => {
    const { t } = await girisVeRoller(kisi('Zeynep Arslan (Test)'));
    const c = await t.istek('/roller/sec', { method: 'POST', form: { kart: 'danisman|BM' } });
    assert.equal(c.durum, 403);
  });

  test('giriş yapmadan kart ekranı, portal ve rol seçimi açılmaz', async () => {
    const t = new Tarayici();
    for (const yol of ['/roller', '/portal', '/git/obs']) {
      const c = await t.istek(yol);
      assert.equal(c.durum, 302, yol);
      assert.equal(c.konum, '/giris', yol);
    }
  });
});

// ---------------------------------------------------------------------------
describe('Rol değiştir: roller yeniden sorgulanır', () => {
  before(() => sanalDurumlariAyarla({}));

  test('kart ekranına her dönüşte uygulamalara yeniden soruluyor', async () => {
    const k = kisi('Zeynep Arslan (Test)');
    const id = kullaniciId('sicil_no', k.sicil_no);
    const baslangic = simdi();
    const { t } = await girisVeRoller(k);
    await kartSec(t, 'danisman|BM');
    const portal = await t.istek('/portal');
    assert.match(portal.govde, /id="rol-degistir"/);
    await t.istek('/roller');
    await t.istek('/roller');
    assert.equal(olaylar('rol_sorgusu', id, baslangic).length, 3, 'her kart ekranında bir sorgu bekleniyordu');
  });

  test('uygulamada rol değişince "Rol değiştir" sonrası yeni kart görünüyor (önbellek yok)', async () => {
    const k = kisi('Zeynep Arslan (Test)');
    const { t, roller } = await girisVeRoller(k);
    assert.ok(!kartlariOku(roller.govde).includes('akademik_personel|EEM'));

    const geriAl = sanalVeriDegistir('bolum', (veri) => {
      veri.kisiler.push({ ad: 'Zeynep Arslan (Test)', ogrenci_no: null, sicil_no: k.sicil_no, roller: [{ rol: 'akademik_personel', birim: 'EEM' }] });
    });
    try {
      const yeni = await t.istek('/roller');
      assert.ok(kartlariOku(yeni.govde).includes('akademik_personel|EEM'), 'yeni rol görünmedi');
      assert.equal((await kartSec(t, 'akademik_personel|EEM')).durum, 303);
      const portal = await t.istek('/portal');
      assert.deepEqual(uygulamalariOku(portal.govde), ['bolum']);
    } finally {
      geriAl();
    }
    // Rol uygulamadan kalkınca seçilemez
    const sonra = await t.istek('/roller');
    assert.ok(!kartlariOku(sonra.govde).includes('akademik_personel|EEM'));
    assert.equal((await kartSec(t, 'akademik_personel|EEM')).durum, 403);
  });
});
