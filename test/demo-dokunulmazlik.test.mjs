// Testler demo kullanıcılarına dokunmaz: bu test, TÜM testlerden SONRA (2. aşamada) çalışır ve
// bu çalıştırma boyunca demo kullanıcılarına ait hiçbir olay kaydı (giriş, TOTP, kilit, rol seçimi...)
// oluşmadığını doğrular. Demo kullanıcılarının TOTP durumu da çalıştırma boyunca değişmemiş olmalı.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { psql, tohumKullanicilari } from './lib/altyapi.mjs';
import { enBuyukOlayId } from './lib/gizli-tarama.mjs';

const basId = process.env.TEST_BASLANGIC_OLAY_ID !== undefined ? Number(process.env.TEST_BASLANGIC_OLAY_ID) : null;
const demo = tohumKullanicilari().filter((k) => !k.test_hesabi);
const kosul = demo.map((k) => (k.sicil_no ? `sicil_no = '${k.sicil_no}'` : `ogrenci_no = '${k.ogrenci_no}'`)).join(' OR ');

test('bu test çalıştırmasında demo kullanıcılarına ait hiçbir olay kaydı oluşmadı', { skip: basId === null ? 'tek başına çalıştırıldı (npm test ile çalıştırın)' : false }, (t) => {
  const satirlar = psql(`
    SELECT o.tur || ' — ' || k.ad || ' ' || k.soyad
    FROM olaylar o JOIN kullanicilar k ON k.id IN (o.kullanici_id, o.yapan_id)
    WHERE o.id > ${basId} AND (${kosul})`);
  t.diagnostic(`kapsam: id > ${basId} .. ${enBuyukOlayId()}, ${demo.length} demo kullanıcısı`);
  assert.deepEqual(satirlar, []);
});
