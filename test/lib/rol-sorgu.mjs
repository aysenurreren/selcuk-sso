// Sanal uygulamaların rol sorgulama uç noktasına bilgisayardan (127.0.0.1) paralel sorgu atar.
// Hem scripts/rol-sorgula.mjs hem test/rol-kontrol.mjs kullanır.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

export const KOK = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

// Servisler HTTPS sunar; sertifikalar yerel geliştirme CA'sıyla imzalıdır. Doğrulama kapatılmaz:
// testler ve betikler "node scripts/ca-ile.mjs" (npm run ...) ile CA tanıtılmış olarak çalıştırılmalıdır.
if (!process.env.NODE_EXTRA_CA_CERTS) {
  throw new Error('NODE_EXTRA_CA_CERTS tanımlı değil. Testleri ve betikleri npm run ... ile çalıştırın (bkz. scripts/ca-ile.mjs).');
}

export function envOku() {
  return Object.fromEntries(
    readFileSync(join(KOK, '.env'), 'utf8').split(/\r?\n/)
      .map((s) => s.match(/^([A-Za-z0-9_]+)=(.*)$/)).filter(Boolean).map((m) => [m[1], m[2]]),
  );
}

export function sanalUygulamalariOku() {
  return JSON.parse(readFileSync(join(KOK, 'sanal-uygulamalar', 'ayarlar', 'uygulamalar.json'), 'utf8')).uygulamalar;
}

/**
 * Her uygulama için bir sonuç döndürür:
 *   { kod, basarili: true, http, sure, govde }  veya  { kod, basarili: false, neden }
 */
export async function rolleriSorgula({ ogrenci_no = null, sicil_no = null, uygulamalar, env, sinirMs = 2000, yanlisAnahtar = false }) {
  const sonuclar = await Promise.allSettled(uygulamalar.map(async (u) => {
    const baslangic = Date.now();
    const anahtar = yanlisAnahtar ? 'yanlis-anahtar' : env[`SANAL_${u.kod.toUpperCase()}_ROL_API_ANAHTARI`];
    const cevap = await fetch(`https://127.0.0.1:${u.port}/sso/roller`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${anahtar}` },
      body: JSON.stringify({ ogrenci_no, sicil_no }),
      signal: AbortSignal.timeout(sinirMs),
    });
    return { http: cevap.status, sure: Date.now() - baslangic, govde: await cevap.json() };
  }));

  return sonuclar.map((s, i) => {
    const kod = uygulamalar[i].kod;
    if (s.status === 'fulfilled') return { kod, basarili: true, ...s.value };
    const neden = s.reason?.name === 'TimeoutError'
      ? `ZAMAN AŞIMI (>${sinirMs} ms)`
      : `ULAŞILAMADI (${s.reason?.cause?.code ?? s.reason?.message})`;
    return { kod, basarili: false, neden };
  });
}
