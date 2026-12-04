// X-Forwarded-For güveni ve test amaçlı IP taklidinin sınırları.
//
// Kural: X-Forwarded-For başlığına YALNIZCA GUVENILEN_PROXY'de yazılı ara sunuculardan
// gelen isteklerde güvenilir. Liste boşsa başlık tamamen yok sayılır.
// Testlerin farklı IP'leri taklit edebilmesi için ayrı bir yol vardır (TEST_IP_TAKLIDI);
// bu yol canlı ortamda (NODE_ENV=production) açılamaz.
import { describe, test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { Tarayici } from './lib/tarayici.mjs';
import { guvenlikAyarlari, kilitleriTemizle, olmayanSicilNo, psql, dockerCompose } from './lib/altyapi.mjs';

// Bu dosyanın kullandığı test hesapları: her başlangıçta yalnızca bunların kilit sayaçları temizlenir.
const KILIT_HESAPLARI = [];

const IP_ESIK = guvenlikAyarlari().kilit.ip.esik;

// Belgeleme için ayrılmış IPv4 blokları (gerçek kimseye ait değil)
const sahteIp = (i) => (i < 200 ? `198.51.100.${i + 1}` : `203.0.113.${i - 199}`);

/** IP taklidi YAPMAYAN tarayıcı: ne test başlığı ne de kendiliğinden X-Forwarded-For gönderir. */
const duzTarayici = () => new Tarayici({ ip: null, testIpTaklidi: false });

describe('X-Forwarded-For güveni', () => {
  beforeEach(() => kilitleriTemizle(KILIT_HESAPLARI));
  after(() => kilitleriTemizle(KILIT_HESAPLARI)); // gerçek bağlantı adresi kilitli kalmasın

  test('her denemede farklı, geçerli ama sahte X-Forwarded-For yazarak IP kilidi atlatılamaz', async () => {
    let son;
    for (let i = 0; i < IP_ESIK; i++) {
      son = await duzTarayici().girisYap({
        tur: 'personel', numara: olmayanSicilNo(), sifre: 'yanlis',
        basliklar: { 'x-forwarded-for': sahteIp(i) },
      });
      if (i < IP_ESIK - 1) assert.equal(son.durum, 401, `deneme ${i + 1}: ${son.durum}`);
    }
    assert.equal(son.durum, 429, `${IP_ESIK} denemeden sonra IP kilidi bekleniyordu; sahte X-Forwarded-For ile atlatıldı`);
  });

  test('X-Forwarded-For olay kaydındaki IP\'yi değiştirmez', async () => {
    const numara = olmayanSicilNo();
    await duzTarayici().girisYap({ tur: 'personel', numara, sifre: 'yanlis', basliklar: { 'x-forwarded-for': '198.51.100.77' } });
    const [ip] = psql("SELECT host(ip) FROM olaylar WHERE tur = 'giris_basarisiz' ORDER BY id DESC LIMIT 1");
    assert.notEqual(ip, '198.51.100.77', 'sunucu sahte X-Forwarded-For değerini istemci IP\'si olarak kaydetti');
  });

  test('test IP başlığı, doğru anahtar olmadan yok sayılır', async () => {
    await duzTarayici().girisYap({
      tur: 'personel', numara: olmayanSicilNo(), sifre: 'yanlis',
      basliklar: { 'x-test-istemci-ip': '198.51.100.88', 'x-test-anahtar': 'yanlis-anahtar' },
    });
    const [ip] = psql("SELECT host(ip) FROM olaylar WHERE tur = 'giris_basarisiz' ORDER BY id DESC LIMIT 1");
    assert.notEqual(ip, '198.51.100.88', 'anahtarsız test başlığı kabul edildi');
  });

  test('canlı ortamda (NODE_ENV=production) test IP taklidi açıksa servis BAŞLAMAZ', () => {
    const { kod, cikti } = dockerCompose([
      'run', '--rm', '--no-deps', '-T', '-e', 'NODE_ENV=production', '-e', 'TEST_IP_TAKLIDI=acik',
      'kimlik', 'node', '--input-type=module', '-e', "await import('/app/src/yapilandirma.js'); console.log('YUKLENDI');",
    ]);
    assert.notEqual(kod, 0, `servis canlı ortam + test IP taklidi ile başlayabildi:\n${cikti}`);
    assert.doesNotMatch(cikti, /YUKLENDI/);
    assert.match(cikti, /TEST_IP_TAKLIDI/);
  });
});
