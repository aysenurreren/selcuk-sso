// Sanal uygulamaların rol cevaplarını test/beklenen-roller.json ile karşılaştırır.
// Çalıştırma: npm run test:roller   (sistem docker compose ile ayakta olmalı)
//
// Ayrıca tutarlılık denetler:
//  - beklenti tablosundaki kullanıcılar tohum/kullanicilar.json ile aynı mı?
//  - tablodaki uygulama kodları gerçekten var mı?
//  - tüm sanal uygulamalar "normal" durumda mı? (yavas/kapali iken test anlamsız olur)
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { KOK, envOku, sanalUygulamalariOku, rolleriSorgula } from './lib/rol-sorgu.mjs';

const beklenti = JSON.parse(readFileSync(join(KOK, 'test', 'beklenen-roller.json'), 'utf8'));
const tohum = JSON.parse(readFileSync(join(KOK, 'tohum', 'kullanicilar.json'), 'utf8'));
const uygulamalar = sanalUygulamalariOku();
const uygulamaKodlari = new Set(uygulamalar.map((u) => u.kod));
const env = envOku();

const numaraAnahtari = (k) => `${k.ogrenci_no ?? '-'}/${k.sicil_no ?? '-'}`;
const sirala = (dizi) => [...dizi].sort();

describe('Tutarlılık', () => {
  test('beklenti tablosundaki kullanıcılar tohum verisiyle birebir aynı', () => {
    assert.deepEqual(
      sirala(beklenti.kullanicilar.map(numaraAnahtari)),
      sirala(tohum.kullanicilar.map(numaraAnahtari)),
      'test/beklenen-roller.json ile tohum/kullanicilar.json farklı kişiler içeriyor',
    );
  });

  test('beklenti tablosundaki uygulama kodları gerçekten var', () => {
    for (const k of beklenti.kullanicilar) {
      for (const kod of Object.keys(k.roller)) {
        assert.ok(uygulamaKodlari.has(kod), `${k.ad}: bilinmeyen uygulama kodu "${kod}"`);
      }
    }
  });

  test('tüm sanal uygulamalar "normal" durumda', () => {
    const normalOlmayan = uygulamalar.filter((u) => u.durum !== 'normal').map((u) => `${u.kod}=${u.durum}`);
    assert.deepEqual(normalOlmayan, [], `Önce sanal-uygulamalar/ayarlar/uygulamalar.json'da durumları "normal" yapın: ${normalOlmayan.join(', ')}`);
  });
});

describe('Beklenen roller', () => {
  for (const kisi of beklenti.kullanicilar) {
    test(`${kisi.ad} (${kisi.senaryo})`, async (t) => {
      // Kimlik servisi her iki numarayı birlikte gönderecek; burada da öyle.
      const sonuclar = await rolleriSorgula({ ogrenci_no: kisi.ogrenci_no, sicil_no: kisi.sicil_no, uygulamalar, env });
      const hatalar = [];
      let rolDonenSayisi = 0;

      for (const s of sonuclar) {
        if (!s.basarili) { hatalar.push(`${s.kod}: ${s.neden}`); continue; }
        if (s.http !== 200) { hatalar.push(`${s.kod}: HTTP ${s.http} ${JSON.stringify(s.govde)}`); continue; }
        const gelen = sirala(s.govde.roller.map((r) => `${r.rol}@${r.birim}`));
        const beklenen = sirala(kisi.roller[s.kod] ?? []);
        if (gelen.length) rolDonenSayisi++;
        if (JSON.stringify(gelen) !== JSON.stringify(beklenen)) {
          hatalar.push(`${s.kod}: beklenen [${beklenen.join(', ')}], gelen [${gelen.join(', ')}]`);
        }
      }

      // Özet, veriden hesaplanır (elle yazılmaz)
      t.diagnostic(`${rolDonenSayisi} uygulama rol döndürdü (beklenen: ${Object.keys(kisi.roller).length})`);
      assert.deepEqual(hatalar, [], `\n  ${hatalar.join('\n  ')}`);
    });
  }

  for (const kisi of beklenti.olmayan_kisiler) {
    test(`olmayan kişi ${numaraAnahtari(kisi)} hiçbir uygulamadan rol almaz`, async () => {
      const sonuclar = await rolleriSorgula({ ...kisi, uygulamalar, env });
      for (const s of sonuclar) {
        assert.ok(s.basarili, `${s.kod}: ${s.neden}`);
        assert.equal(s.http, 200, s.kod);
        assert.deepEqual(s.govde, { roller: [] }, s.kod);
      }
    });
  }
});

describe('Güvenlik', () => {
  test('yanlış API anahtarıyla tüm uygulamalar 401 döner', async () => {
    const sonuclar = await rolleriSorgula({ sicil_no: '90003', uygulamalar, env, yanlisAnahtar: true });
    for (const s of sonuclar) {
      assert.ok(s.basarili, `${s.kod}: ${s.neden}`);
      assert.equal(s.http, 401, `${s.kod} yanlış anahtarı kabul etti`);
    }
  });

  test('bir uygulamanın anahtarı başka uygulamada geçmez', async () => {
    const [obs, pbs] = ['obs', 'pbs'].map((kod) => uygulamalar.find((u) => u.kod === kod));
    const sahteEnv = { SANAL_PBS_ROL_API_ANAHTARI: env.SANAL_OBS_ROL_API_ANAHTARI };
    const [s] = await rolleriSorgula({ sicil_no: '90002', uygulamalar: [pbs], env: sahteEnv });
    assert.ok(obs && s.basarili);
    assert.equal(s.http, 401);
  });
});
