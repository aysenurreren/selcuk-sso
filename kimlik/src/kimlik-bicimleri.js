// Öğrenci/sicil numarası biçim kuralları config/kimlik-bicimleri.json dosyasından gelir.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const NUMARA_TURLERI = Object.freeze(['ogrenci_no', 'sicil_no']);

export function kimlikBicimleriniYukle(configDizini) {
  const ham = JSON.parse(readFileSync(join(configDizini, 'kimlik-bicimleri.json'), 'utf8'));
  const bicimler = {};
  for (const tur of NUMARA_TURLERI) {
    const tanim = ham[tur];
    if (!tanim?.desen) throw new Error(`kimlik-bicimleri.json: "${tur}.desen" eksik`);
    if (!tanim.desen.startsWith('^') || !tanim.desen.endsWith('$')) {
      throw new Error(`kimlik-bicimleri.json: "${tur}.desen" ^ ile başlayıp $ ile bitmeli (tam eşleşme)`);
    }
    bicimler[tur] = Object.freeze({ ad: tanim.ad ?? tur, aciklama: tanim.aciklama ?? '', desen: new RegExp(tanim.desen, 'u') });
  }
  return Object.freeze(bicimler);
}

export function numaraGecerliMi(bicimler, tur, deger) {
  return typeof deger === 'string' && deger.length <= 64 && bicimler[tur].desen.test(deger);
}
