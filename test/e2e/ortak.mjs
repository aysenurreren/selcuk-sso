// E2E testleri için ortak yardımcılar: tarayıcı açma, yönlendirici, giriş.
// Sertifika hataları YOK SAYILMAZ; geliştirme CA'sı hazirla.sh ile güven depolarına eklenir.
import assert from 'node:assert/strict';
import { chromium, firefox, webkit } from 'playwright';
import { yonlendirmeleriBaslat } from './yonlendirici.mjs';

export const ADRES = 'https://localhost:3000';
export const SIFRE = process.env.TOHUM_TEST_SIFRESI;
export const MOTORLAR = { chromium, firefox, webkit };
export const SECILENLER = (process.env.TARAYICILAR ?? 'chromium,firefox,webkit').split(',').map((s) => s.trim());

export async function yonlendiricileriBaslat() {
  assert.ok(SIFRE, 'TOHUM_TEST_SIFRESI ortam değişkeni yok');
  return yonlendirmeleriBaslat(process.env.YONLENDIRMELER ?? '3000=kimlik:3000');
}

/** Tarayıcıyı açar; konsol hatalarını toplar. { baglam, sayfa, konsolHatalari, kapat } döner. */
export async function tarayiciAc(ad, secenekler = {}) {
  let tarayici = null;
  let baglam;
  if (ad === 'firefox' && process.env.FIREFOX_PROFILI) {
    // Firefox kendi profilindeki NSS veritabanına güvenir; CA bu profile eklendi.
    baglam = await firefox.launchPersistentContext(process.env.FIREFOX_PROFILI, { locale: 'tr-TR', ...secenekler });
  } else {
    tarayici = await MOTORLAR[ad].launch();
    baglam = await tarayici.newContext({ locale: 'tr-TR', ...secenekler });
  }
  const sayfa = baglam.pages()[0] ?? await baglam.newPage();
  const konsolHatalari = [];
  sayfa.on('console', (m) => { if (m.type() === 'error') konsolHatalari.push(m.text()); });
  sayfa.on('pageerror', (h) => konsolHatalari.push(`pageerror: ${h.message}`));
  return {
    baglam, sayfa, konsolHatalari,
    kapat: async () => { await baglam.close(); await tarayici?.close(); },
  };
}

export async function girisYap(sayfa, turEtiketi, numara, sifre = SIFRE) {
  await sayfa.goto(`${ADRES}/giris`);
  await sayfa.getByText(turEtiketi, { exact: true }).click();
  await sayfa.locator('#numara').fill(numara);
  await sayfa.locator('#sifre').fill(sifre);
  await Promise.all([
    sayfa.waitForURL((u) => !u.pathname.startsWith('/giris')),
    sayfa.getByRole('button', { name: 'Giriş yap' }).click(),
  ]);
  await sayfa.waitForLoadState('load');
}

export async function cikisYap(sayfa) {
  await Promise.all([sayfa.waitForURL(/\/giris\?cikis=1$/), sayfa.getByRole('button', { name: 'Çıkış' }).click()]);
}
