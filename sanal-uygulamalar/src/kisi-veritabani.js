// Her sanal uygulamanın kendi sahte veritabanı: ayarlar/veri/<kod>.json
// Dosya her istekte okunur; böylece veri değişiklikleri yeniden başlatmadan geçerli olur.
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function rolleriBul(veriDizini, kod, { ogrenci_no, sicil_no }) {
  const { kisiler } = JSON.parse(await readFile(join(veriDizini, `${kod}.json`), 'utf8'));
  const eslesenler = kisiler.filter(
    (k) => (ogrenci_no && k.ogrenci_no === ogrenci_no) || (sicil_no && k.sicil_no === sicil_no),
  );
  // Aynı (rol, birim) çifti birden fazla kayıttan gelirse bir kez döndür.
  const gorulen = new Set();
  const roller = [];
  for (const kisi of eslesenler) {
    for (const { rol, birim } of kisi.roller ?? []) {
      const anahtar = `${rol}|${birim}`;
      if (!gorulen.has(anahtar)) {
        gorulen.add(anahtar);
        roller.push({ rol, birim });
      }
    }
  }
  return roller;
}
