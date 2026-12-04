// Aynı anda iki test çalıştırmasını engelleyen kilit.
//
// İki çalıştırma aynı test hesaplarını, kilit sayaçlarını, TOTP kayıtlarını ve sanal uygulama ayarlarını
// değiştirdiği için birbirini bozar. Kilit, proje klasöründeki ".test-kilidi" dosyasıdır (git'e girmez):
//   { pid, token, komut, baslangic }
// - Dosya atomik olarak oluşturulur ("wx"): iki süreç aynı anda alamaz.
// - Kilidi alan süreç, token'ı TEST_KILIDI ortam değişkeniyle alt süreçlerine geçirir; alt süreçler
//   (ör. test:hepsi içindeki "npm test") kilidi DEVRALIR, yeniden almaya çalışmaz.
// - Sahibi artık çalışmayan (yarıda kesilmiş) bir kilit bulunursa bu açıkça yazılır ve kaldırılır.
// - Kilidin sahibi çalışıyorsa açık bir hata verilir; hiçbir test başlatılmaz.
import { openSync, writeSync, closeSync, readFileSync, unlinkSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { constants } from 'node:os';

const KILIT_DOSYASI = join(dirname(fileURLToPath(import.meta.url)), '..', '.test-kilidi');

function kilidiOku() {
  try {
    return JSON.parse(readFileSync(KILIT_DOSYASI, 'utf8'));
  } catch (hata) {
    if (hata.code === 'ENOENT') return null;
    return { bozuk: true };
  }
}

function surecCalisiyorMu(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (hata) {
    return hata.code === 'EPERM';
  }
}

const mesaj = (k) => `Başka bir test çalıştırması sürüyor: "${k.komut}" (pid ${k.pid}, başlangıç ${k.baslangic}). `
  + 'Bitmesini bekleyin; aynı anda iki çalıştırma aynı test hesaplarını ve sanal uygulama ayarlarını değiştirip birbirini bozar.';

/** Kilit başkasında mı? Öyleyse hata atar (yalnızca denetler, kilit almaz). */
export function testKilidiniDenetle() {
  const k = kilidiOku();
  if (!k) return;
  if (k.bozuk) throw new Error(`${KILIT_DOSYASI} okunamadı. Başka bir test çalıştırması yoksa dosyayı silin.`);
  if (process.env.TEST_KILIDI && process.env.TEST_KILIDI === k.token) return; // kilit bizim (devralındı)
  if (surecCalisiyorMu(k.pid)) throw new Error(mesaj(k));
}

/**
 * Kilidi alır (ya da üst süreçten devralır). Süreç bitince kilit kendiliğinden bırakılır.
 * @param {string} komut  kilit dosyasına yazılacak açıklama (ör. "npm run test:hepsi")
 */
export function testKilidiAl(komut) {
  const devralinan = process.env.TEST_KILIDI;
  if (devralinan) {
    const k = kilidiOku();
    if (k && !k.bozuk && k.token === devralinan) return; // üst süreç kilidi tutuyor
    throw new Error('TEST_KILIDI ortam değişkeni var ama kilit dosyası bu çalıştırmaya ait değil.');
  }

  for (let deneme = 0; deneme < 2; deneme++) {
    const token = randomUUID();
    let fd;
    try {
      fd = openSync(KILIT_DOSYASI, 'wx');
    } catch (hata) {
      if (hata.code !== 'EEXIST') throw hata;
      const k = kilidiOku();
      if (!k || k.bozuk) throw new Error(`${KILIT_DOSYASI} var ama okunamadı. Başka bir test çalıştırması yoksa dosyayı silin.`);
      if (surecCalisiyorMu(k.pid)) throw new Error(mesaj(k));
      console.warn(`[test-kilidi] Önceki çalıştırmadan kalan kilit kaldırıldı ("${k.komut}", pid ${k.pid} artık çalışmıyor; başlangıç ${k.baslangic}).`);
      try { unlinkSync(KILIT_DOSYASI); } catch { /* bu arada başka biri kaldırmış olabilir */ }
      continue;
    }
    writeSync(fd, JSON.stringify({ pid: process.pid, token, komut, baslangic: new Date().toISOString() }));
    closeSync(fd);
    process.env.TEST_KILIDI = token; // alt süreçler devralır

    const birak = () => {
      const k = kilidiOku();
      if (k && k.token === token) { try { unlinkSync(KILIT_DOSYASI); } catch { /* yok say */ } }
    };
    process.on('exit', birak);
    for (const sinyal of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK'].filter((s) => s in constants.signals)) {
      process.on(sinyal, () => { birak(); process.exit(130); });
    }
    return;
  }
  throw new Error('Test kilidi alınamadı.');
}
