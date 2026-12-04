// E2E testlerinden önce (bilgisayarda) çalışır: e2e konteynerinin veritabanına erişimi yoktur.
// - E2E'de TOTP kaydı denenecek kullanıcıların TOTP kaydını sıfırlar (her tarayıcı ayrı kullanıcı)
// - Kaba kuvvet sayaçlarını temizler, sanal uygulamaları "normal" durumuna getirir
import { kilitleriTemizle, sanalDurumlariAyarla } from '../test/lib/altyapi.mjs';
import { totpSifirla } from '../test/lib/totp.mjs';
import { testKilidiniDenetle } from './test-kilidi.mjs';

// Başka bir test çalıştırması sürüyorsa (test:hepsi içinden çağrılmadıysa) hiçbir şeye dokunmadan dur.
try {
  testKilidiniDenetle();
} catch (hata) {
  console.error(`[e2e-hazirla] HATA: ${hata.message}`);
  process.exit(1);
}

const E2E_TOTP_KULLANICILARI = ['T90003', 'T90004', 'T90099']; // chromium: Kerem, firefox: Ayla, webkit: Deniz
// E2E testlerinin giriş yaptığı tüm test hesapları: yalnızca bunların kilit sayaçları temizlenir.
const E2E_HESAPLARI = ['990100001', 'T90002', 'T90003', 'T90004', 'T90005', 'T90097', 'T90099'];
for (const sicil of E2E_TOTP_KULLANICILARI) totpSifirla('sicil_no', sicil);
kilitleriTemizle(E2E_HESAPLARI);
await sanalDurumlariAyarla({});
console.log(`[e2e-hazirla] TOTP kayıtları sıfırlandı (${E2E_TOTP_KULLANICILARI.join(', ')}), kilitler temizlendi.`);
