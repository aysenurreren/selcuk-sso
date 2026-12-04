// 4. adım kabul testleri: giriş, hata mesajları, yanıt süreleri, hesap/IP kilidi, CSRF ve oturum.
// Çalıştırma: npm run test:giris   (sistem docker compose ile ayakta, tohum yüklü olmalı)
import { describe, test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { isIP } from 'node:net';
import { Tarayici, hataMesaji, KIMLIK } from './lib/tarayici.mjs';
import {
  envOku, guvenlikAyarlari, kilitleriTemizle, kilitTtl, kullaniciId, redisCli,
  rastgeleIp, olmayanSicilNo, olmayanOgrenciNo,
} from './lib/altyapi.mjs';

// Bu dosyanın kullandığı test hesapları: her başlangıçta yalnızca bunların kilit sayaçları temizlenir.
const KILIT_HESAPLARI = ['990100001', '990100002', 'T90001', 'T90002', 'T90003', 'T90004', 'T90005'];

const env = envOku();
const SIFRE = env.TOHUM_TEST_SIFRESI;
const YANLIS = 'Yanlis-Sifre-123';
const ayar = guvenlikAyarlari();
const HESAP_ESIK = ayar.kilit.hesap.esik;
const IP_ESIK = ayar.kilit.ip.esik;
const KILIT_MESAJI = /^Çok sayıda başarısız deneme yapıldı\. Lütfen \d+ dakika sonra tekrar deneyin\.$/;

const KISI = {
  elif: { tur: 'ogrenci', numara: '990100001' },
  mertOgrenci: { tur: 'ogrenci', numara: '990100002' },
  mertPersonel: { tur: 'personel', numara: 'T90001' },
  zeynep: { tur: 'personel', numara: 'T90002' },
  kerem: { tur: 'personel', numara: 'T90003' },
  burak: { tur: 'personel', numara: 'T90005' },
};

/** Her denemeyi taze bir tarayıcıyla (yeni oturum) ve verilen IP'den yapar. */
async function dene(kisi, sifre, ip = rastgeleIp()) {
  return new Tarayici({ ip }).girisYap({ ...kisi, sifre });
}

/**
 * Girişi TAMAMLAR (şifre + rol adımı). Hesabın hata sayacı şifre adımında değil, giriş tamamlanınca
 * sıfırlanır (6. adım: TOTP'yi sınırsız denemeyi önlemek için). Yalnızca TOTP gerektirmeyen kişilerle kullanılır.
 */
async function tamGiris(kisi, sifre, ip = rastgeleIp()) {
  const t = new Tarayici({ ip });
  const c = await t.girisYap({ ...kisi, sifre });
  if (basarili(c)) {
    const roller = await t.istek('/roller');
    assert.ok([200, 303].includes(roller.durum) && !roller.konum?.startsWith('/totp'), `giriş tamamlanamadı (${roller.durum} ${roller.konum ?? ''})`);
  }
  return c;
}

// Başarılı giriş rol kartları adımına yönlendirir (roller orada sorgulanır).
const basarili = (c) => c.durum === 303 && c.konum === '/roller';

function istatistik(dizi) {
  const n = dizi.length;
  const ort = dizi.reduce((a, b) => a + b, 0) / n;
  const varyans = dizi.reduce((a, b) => a + (b - ort) ** 2, 0) / (n - 1);
  const sirali = [...dizi].sort((a, b) => a - b);
  return { n, ort, ss: Math.sqrt(varyans), medyan: (sirali[Math.floor((n - 1) / 2)] + sirali[Math.ceil((n - 1) / 2)]) / 2 };
}

// ---------------------------------------------------------------------------
describe('Kabul 1: kullanıcı yok / şifre yanlış ayırt edilemez', () => {
  beforeEach(() => kilitleriTemizle(KILIT_HESAPLARI));

  test('hata mesajı, HTTP durumu, başlıklar ve sayfa birebir aynı', async () => {
    const olmayanNo = olmayanSicilNo();
    const olmayan = await dene({ tur: 'personel', numara: olmayanNo }, YANLIS);
    const yanlis = await dene(KISI.zeynep, YANLIS);

    assert.equal(hataMesaji(olmayan.govde), 'Numara veya şifre hatalı.');
    assert.equal(hataMesaji(yanlis.govde), hataMesaji(olmayan.govde), 'mesajlar farklı');
    assert.equal(yanlis.durum, olmayan.durum, 'HTTP durumları farklı');

    const basliklar = (c) => [...c.basliklar.keys()].filter((k) => !['date', 'etag', 'content-length'].includes(k)).sort();
    assert.deepEqual(basliklar(yanlis), basliklar(olmayan), 'başlık kümeleri farklı');

    // Sayfanın tamamı: yalnızca CSRF token'ı ve geri yazılan numara farklı olabilir.
    const normallestir = (html, numara) => html.replace(/name="_csrf" value="[^"]+"/, 'CSRF').replaceAll(`value="${numara}"`, 'NUMARA');
    assert.equal(normallestir(yanlis.govde, KISI.zeynep.numara), normallestir(olmayan.govde, olmayanNo), 'sayfa içerikleri farklı');
  });

  test('yanıt süreleri ölçülebilir biçimde farklı değil (20+20 deneme)', async (t) => {
    const TUR = 20;
    const olmayanSureler = [];
    const yanlisSureler = [];

    for (let i = 0; i < TUR; i++) {
      // Sırayı her turda değiştir (sistematik sapmayı önlemek için).
      const isler = [
        async () => {
          const c = await dene({ tur: 'personel', numara: olmayanSicilNo() }, YANLIS);
          assert.equal(c.durum, 401, `olmayan kişi denemesi ${i}: beklenmeyen durum ${c.durum}`);
          olmayanSureler.push(c.sure);
        },
        async () => {
          const c = await dene(KISI.zeynep, YANLIS);
          assert.equal(c.durum, 401, `yanlış şifre denemesi ${i}: beklenmeyen durum ${c.durum}`);
          yanlisSureler.push(c.sure);
        },
      ];
      if (i % 2) isler.reverse();
      for (const is of isler) await is();

      // Hesap kilidine takılmamak için eşikten önce doğru şifreyle giriş yap (sayacı sıfırlar; ölçüme dahil değil).
      if ((i + 1) % (HESAP_ESIK - 1) === 0) assert.ok(basarili(await tamGiris(KISI.zeynep, SIFRE)), 'ara giriş başarısız');
    }

    const o = istatistik(olmayanSureler);
    const y = istatistik(yanlisSureler);
    const medyanFarki = Math.abs(o.medyan - y.medyan); // ÖLÇÜT: tek aykırı değerden etkilenmez
    const ortalamaFarki = Math.abs(o.ort - y.ort);     // bilgi amaçlı
    // Welch t istatistiği (ortalamalara dayalı): küçük ama SÜREKLİ bir kaymayı yakalar.
    const tDegeri = (o.ort - y.ort) / Math.sqrt(o.ss ** 2 / o.n + y.ss ** 2 / y.n);
    t.diagnostic(`kullanıcı yok : medyan ${o.medyan.toFixed(1)} ms, ort ${o.ort.toFixed(1)} ms, ss ${o.ss.toFixed(1)} ms`);
    t.diagnostic(`şifre yanlış  : medyan ${y.medyan.toFixed(1)} ms, ort ${y.ort.toFixed(1)} ms, ss ${y.ss.toFixed(1)} ms`);
    t.diagnostic(`medyan farkı: ${medyanFarki.toFixed(1)} ms (eşik 20) | ortalama farkı (bilgi): ${ortalamaFarki.toFixed(1)} ms | Welch t = ${tDegeri.toFixed(2)}`);
    t.diagnostic(`ham — kullanıcı yok (ms): ${olmayanSureler.map((s) => s.toFixed(0)).join(' ')}`);
    t.diagnostic(`ham — şifre yanlış  (ms): ${yanlisSureler.map((s) => s.toFixed(0)).join(' ')}`);

    const ozet = `\n  medyan ${o.medyan.toFixed(1)} / ${y.medyan.toFixed(1)}, ort ${o.ort.toFixed(1)} / ${y.ort.toFixed(1)}, ss ${o.ss.toFixed(1)} / ${y.ss.toFixed(1)}, t ${tDegeri.toFixed(2)} (ham ölçümler yukarıdaki ℹ satırlarında)`;
    assert.ok(o.medyan >= ayar.giris.asgari_yanit_ms && y.medyan >= ayar.giris.asgari_yanit_ms, `asgari yanıt süresi uygulanmıyor${ozet}`);
    assert.ok(medyanFarki < 20, `medyan farkı çok büyük: ${medyanFarki.toFixed(1)} ms${ozet}`);
    assert.ok(Math.abs(tDegeri) < 3, `fark istatistiksel olarak anlamlı${ozet}`);
  });
});

// ---------------------------------------------------------------------------
describe('Kabul 2: hesap ve IP bazında artan süreli kilit', () => {
  beforeEach(() => kilitleriTemizle(KILIT_HESAPLARI));

  test(`aynı hesaba FARKLI IP'lerden ${HESAP_ESIK} hatalı deneme hesabı kilitler`, async () => {
    const ipler = Array.from({ length: HESAP_ESIK }, () => rastgeleIp());
    for (let i = 0; i < HESAP_ESIK - 1; i++) {
      assert.equal((await dene(KISI.kerem, YANLIS, ipler[i])).durum, 401, `deneme ${i + 1}`);
    }
    const son = await dene(KISI.kerem, YANLIS, ipler.at(-1));
    assert.equal(son.durum, 429, `${HESAP_ESIK}. denemede kilit bekleniyordu`);
    assert.match(hataMesaji(son.govde), KILIT_MESAJI);

    // Doğru şifre, hiç kullanılmamış bir IP'den: yine kilitli.
    const dogru = await dene(KISI.kerem, SIFRE, rastgeleIp());
    assert.equal(dogru.durum, 429, 'kilitli hesaba doğru şifreyle girilebildi');

    // Aynı IP'lerden başka bir hesap etkilenmez (kilit IP değil hesap bazlı).
    assert.ok(basarili(await dene(KISI.burak, SIFRE, ipler[0])), 'başka hesap da kilitlendi');
  });

  test('hesap kilidi numara türünden bağımsız (öğrenci no ile kilitlenen, sicil no ile de kilitli)', async () => {
    for (let i = 0; i < HESAP_ESIK; i++) await dene(KISI.mertOgrenci, YANLIS);
    const c = await dene(KISI.mertPersonel, SIFRE);
    assert.equal(c.durum, 429);
    assert.match(hataMesaji(c.govde), KILIT_MESAJI);
  });

  test(`aynı IP'den FARKLI hesaplara ${IP_ESIK} hatalı deneme IP'yi kilitler`, async () => {
    const ip = rastgeleIp();
    // Hiçbir hesap kendi eşiğine ulaşmasın: her deneme farklı (var olan veya olmayan) hesaba.
    const hedefler = [KISI.elif, KISI.zeynep, KISI.kerem, KISI.burak, KISI.mertPersonel];
    for (let i = 0; i < IP_ESIK - 1; i++) {
      const kisi = i < hedefler.length ? hedefler[i] : { tur: i % 2 ? 'personel' : 'ogrenci', numara: i % 2 ? olmayanSicilNo() : olmayanOgrenciNo() };
      assert.equal((await dene(kisi, YANLIS, ip)).durum, 401, `deneme ${i + 1}`);
    }
    const son = await dene({ tur: 'personel', numara: olmayanSicilNo() }, YANLIS, ip);
    assert.equal(son.durum, 429, `${IP_ESIK}. denemede IP kilidi bekleniyordu`);

    // Bu IP'den, hiç hatalı denemesi olmayan bir hesaba doğru şifre: IP kilitli olduğu için reddedilir.
    const ayniIp = await dene({ tur: 'personel', numara: 'T90004' }, SIFRE, ip);
    assert.equal(ayniIp.durum, 429, 'kilitli IP\'den giriş yapılabildi');

    // Aynı hesap başka bir IP'den girebilir (kilit hesap değil IP bazlı).
    assert.ok(basarili(await dene({ tur: 'personel', numara: 'T90004' }, SIFRE, rastgeleIp())), 'hesap da kilitlenmiş');
  });

  test('test altyapısı: taklit edilen IP adresleri geçerli ve sunucu bunları görüyor', async () => {
    for (let i = 0; i < 50; i++) assert.equal(isIP(rastgeleIp()), 6);
    const ip = rastgeleIp();
    await dene({ tur: 'personel', numara: olmayanSicilNo() }, YANLIS, ip);
    assert.equal(redisCli('GET', `bf:ip:${ip}:hata`), '1', 'sunucu IP sayacını bu adres için tutmadı');
  });

  test('geçersiz IP başlığı IP kilidini atlatamaz (gerçek bağlantı adresine düşülür)', async () => {
    try {
      for (let i = 0; i < IP_ESIK - 1; i++) {
        assert.equal((await dene({ tur: 'personel', numara: olmayanSicilNo() }, YANLIS, `bozuk-adres-${i}`)).durum, 401);
      }
      const son = await dene({ tur: 'personel', numara: olmayanSicilNo() }, YANLIS, 'bozuk-adres-son');
      assert.equal(son.durum, 429, 'bozuk başlıkla IP kilidi atlatıldı');
    } finally {
      kilitleriTemizle(KILIT_HESAPLARI); // gerçek bağlantı adresi (Docker ağ geçidi) kilitli kalmasın
    }
  });

  test('IP eşiğinin altında, bir hesabın kilidi aynı IP\'deki diğer hesapları etkilemez', async () => {
    const ip = rastgeleIp();
    for (let i = 0; i < HESAP_ESIK; i++) await dene(KISI.kerem, YANLIS, ip);
    assert.equal((await dene(KISI.kerem, SIFRE, ip)).durum, 429);
    assert.ok(basarili(await dene(KISI.elif, SIFRE, ip)), 'aynı IP\'deki başka hesap etkilendi');
  });

  test('kilit süresi her kilitte artar', async (t) => {
    const id = kullaniciId('sicil_no', KISI.zeynep.numara);
    const sureler = ayar.kilit.hesap.sureler_sn;

    for (let seviye = 0; seviye < 2; seviye++) {
      for (let i = 0; i < HESAP_ESIK; i++) await dene(KISI.zeynep, YANLIS);
      const ttl = kilitTtl('hesap', `k:${id}`);
      t.diagnostic(`${seviye + 1}. kilit: ${ttl} sn (beklenen ${sureler[seviye]})`);
      assert.ok(ttl > sureler[seviye] - 10 && ttl <= sureler[seviye], `${seviye + 1}. kilit süresi ${ttl} sn`);
      // Kilidin süresinin dolmasını taklit et (seviye bilgisi korunur).
      redisCli('DEL', `bf:hesap:k:${id}:kilit`);
    }
  });

  test('TAMAMLANAN giriş hesabın hata sayacını sıfırlar', async () => {
    for (let i = 0; i < HESAP_ESIK - 1; i++) await dene(KISI.burak, YANLIS);
    assert.ok(basarili(await tamGiris(KISI.burak, SIFRE)));
    for (let i = 0; i < HESAP_ESIK - 1; i++) assert.equal((await dene(KISI.burak, YANLIS)).durum, 401);
    assert.ok(basarili(await tamGiris(KISI.burak, SIFRE)), 'sayaç sıfırlanmamış');
  });

  test('yalnızca şifre adımı (giriş tamamlanmadan) sayacı SIFIRLAMAZ', async () => {
    for (let i = 0; i < HESAP_ESIK - 1; i++) await dene(KISI.burak, YANLIS);
    assert.ok(basarili(await dene(KISI.burak, SIFRE)), 'şifre adımı'); // /roller'a gidilmedi
    const son = await dene(KISI.burak, YANLIS);
    assert.equal(son.durum, 429, 'yarım kalan giriş sayacı sıfırladı');
  });

  test('var olmayan hesap da aynı şekilde kilitlenir; kilit mesajı var olan hesabınkiyle aynı', async () => {
    const olmayan = { tur: 'personel', numara: olmayanSicilNo() };
    let sonOlmayan;
    let sonVar;
    for (let i = 0; i < HESAP_ESIK; i++) {
      sonOlmayan = await dene(olmayan, YANLIS);
      sonVar = await dene(KISI.zeynep, YANLIS);
    }
    assert.equal(sonOlmayan.durum, 429);
    assert.equal(sonVar.durum, sonOlmayan.durum);
    assert.equal(hataMesaji(sonVar.govde), hataMesaji(sonOlmayan.govde));
  });
});

// ---------------------------------------------------------------------------
describe('CSRF, çerez ve oturum güvenliği', () => {
  beforeEach(() => kilitleriTemizle(KILIT_HESAPLARI));

  test('CSRF token\'ı olmadan veya yanlışken giriş reddedilir (403)', async () => {
    const tarayici = new Tarayici();
    await tarayici.istek('/giris');
    const tokensiz = await tarayici.istek('/giris', { method: 'POST', form: { ...KISI.elif, sifre: SIFRE } });
    assert.equal(tokensiz.durum, 403);
    const yanlisToken = await tarayici.istek('/giris', { method: 'POST', form: { _csrf: 'x'.repeat(43), ...KISI.elif, sifre: SIFRE } });
    assert.equal(yanlisToken.durum, 403);
  });

  test('başka bir siteden (Origin farklı) gelen form reddedilir', async () => {
    const c = await new Tarayici().girisYap({ ...KISI.elif, sifre: SIFRE, basliklar: { origin: 'http://kotu-site.example' } });
    assert.equal(c.durum, 403);
  });

  test('oturum çerezi HttpOnly, Secure, SameSite=Lax', async () => {
    const c = await new Tarayici().istek('/giris');
    const cerez = c.setCookie.find((s) => s.startsWith('sso_oturum='));
    assert.ok(cerez, 'oturum çerezi yok');
    assert.match(cerez, /;\s*HttpOnly/i);
    assert.match(cerez, /;\s*Secure/i);
    assert.match(cerez, /;\s*SameSite=Lax/i);
  });

  test('girişte oturum kimliği yenilenir; çıkıştan sonra eski çerez geçersiz', async () => {
    const tarayici = new Tarayici();
    await tarayici.istek('/giris');
    const onceki = tarayici.cerezler.get('sso_oturum');
    assert.ok(basarili(await tarayici.girisYap({ ...KISI.elif, sifre: SIFRE })));
    const sonraki = tarayici.cerezler.get('sso_oturum');
    assert.notEqual(sonraki, onceki, 'oturum kimliği yenilenmedi');

    const portal = await tarayici.takipEt(await tarayici.istek('/roller')); // tek rol: doğrudan portal
    assert.equal(portal.durum, 200);
    assert.deepEqual(portal.yollar, [`${KIMLIK}/portal`]);

    const cikis = await tarayici.istek('/cikis', { method: 'POST', form: { _csrf: tarayici.sonCsrf } });
    assert.equal(cikis.durum, 303);

    // Eski çerezi elle geri koyarak dene
    const eski = new Tarayici();
    eski.cerezler.set('sso_oturum', sonraki);
    for (const yol of ['/portal', '/roller']) {
      const sonra = await eski.istek(yol);
      assert.equal(sonra.durum, 302, yol);
      assert.equal(sonra.konum, '/giris', yol);
    }
  });

  test('güvenlik başlıkları mevcut', async () => {
    const c = await new Tarayici().istek('/giris');
    const csp = c.basliklar.get('content-security-policy');
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.doesNotMatch(csp, /unsafe-inline/);
    assert.equal(c.basliklar.get('x-content-type-options'), 'nosniff');
    // no-referrer olursa tarayıcılar form gönderiminde "Origin: null" yollar ve giriş çalışmaz.
    assert.equal(c.basliklar.get('referrer-policy'), 'same-origin');
    assert.equal(c.basliklar.get('cache-control'), 'no-store');
    assert.equal(c.basliklar.get('x-powered-by'), null);
  });
});
