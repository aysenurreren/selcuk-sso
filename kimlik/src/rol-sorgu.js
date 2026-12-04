// Kayıtlı tüm uygulamaların rol sorgulama adresine (POST /sso/roller) PARALEL istek atar,
// cevapları doğrular, ortak rol/birim listesine göre süzer ve (rol, birim) kartlarını üretir.
//
// - Her istek config/guvenlik.json > rol_sorgu.zaman_siniri_ms ile sınırlıdır (varsayılan 2 sn).
// - Cevap vermeyen / hatalı cevap veren uygulama yalnızca olay kaydına ve günlüğe yazılır;
//   kullanıcıya hangi uygulamanın cevap vermediği GÖSTERİLMEZ.
// - Listede olmayan rol veya birim kodu yok sayılır ve olay kaydına yazılır.
// - Aynı (rol, birim) çifti birden fazla uygulamadan gelirse tek kart olur.
// - HTTPS sertifikası doğrulanır (geliştirmede CA, NODE_EXTRA_CA_CERTS ile tanıtılır).
import { havuz } from './veritabani.js';
import { yapilandirma } from './yapilandirma.js';
import { coz } from './gizli-veri.js';
import { olayYaz } from './olay.js';

const ROL_SIRASI = [...yapilandirma.roller.keys()];
export const kartAnahtari = (rol, birim) => `${rol}|${birim}`;

async function cevabiOku(cevap) {
  const bayt = Number(cevap.headers.get('content-length') ?? 0);
  if (bayt > yapilandirma.guvenlik.rolSorguAzamiBayt) throw Object.assign(new Error('cevap çok büyük'), { neden: 'cevap_cok_buyuk' });
  const metin = await cevap.text();
  if (Buffer.byteLength(metin) > yapilandirma.guvenlik.rolSorguAzamiBayt) throw Object.assign(new Error('cevap çok büyük'), { neden: 'cevap_cok_buyuk' });
  try {
    return JSON.parse(metin);
  } catch {
    throw Object.assign(new Error('JSON değil'), { neden: 'gecersiz_cevap' });
  }
}

/** Tek bir uygulamaya sorar. Hata durumunda { hata: { neden, sure_ms } } döner, istisna atmaz. */
async function uygulamayaSor(uygulama, govde) {
  const baslangic = performance.now();
  const sure = () => Math.round(performance.now() - baslangic);
  try {
    const anahtar = await coz(uygulama.rol_api_anahtari_sifreli);
    const cevap = await fetch(uygulama.rol_sorgu_url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', authorization: `Bearer ${anahtar}` },
      body: JSON.stringify(govde),
      redirect: 'error', // yönlendirme izlenmez (API anahtarı başka adrese gitmesin)
      signal: AbortSignal.timeout(yapilandirma.guvenlik.rolSorguZamanSiniriMs),
    });
    if (cevap.status !== 200) {
      await cevap.body?.cancel();
      return { hata: { neden: `http_${cevap.status}`, sure_ms: sure() } };
    }
    const veri = await cevabiOku(cevap);
    if (!veri || !Array.isArray(veri.roller)) return { hata: { neden: 'gecersiz_cevap', sure_ms: sure() } };
    return { roller: veri.roller, sure_ms: sure() };
  } catch (hata) {
    const neden = hata.neden
      ?? (hata.name === 'TimeoutError' ? 'zaman_asimi' : hata.name === 'AbortError' ? 'zaman_asimi' : 'baglanti_hatasi');
    // Yalnızca hata kodu yazılır; istek başlıkları (API anahtarı) asla.
    return { hata: { neden, kod: hata.cause?.code ?? null, sure_ms: sure() } };
  }
}

/**
 * @param {{ id: string, ogrenci_no: string|null, sicil_no: string|null }} kullanici
 * @param {{ istek?: import('express').Request, oturumNo?: string }} baglam
 * @returns {Promise<{ kartlar: Array<{rol, birim, rolAdi, birimAdi, uygulamalar: string[]}> }>}
 *          kartlar[].uygulamalar: o (rol, birim) çiftini döndüren uygulama id'leri
 */
export async function rolleriSorgula(kullanici, { istek = null, oturumNo = null } = {}) {
  const { rows: uygulamalar } = await havuz.query(
    'SELECT id, kod, rol_sorgu_url, rol_api_anahtari_sifreli FROM uygulamalar WHERE aktif ORDER BY kod',
  );
  const govde = { ogrenci_no: kullanici.ogrenci_no ?? null, sicil_no: kullanici.sicil_no ?? null };
  const sonuclar = await Promise.all(uygulamalar.map((u) => uygulamayaSor(u, govde)));

  const kartlar = new Map();
  const cevapVermeyen = [];
  const olaylar = [];

  sonuclar.forEach((sonuc, i) => {
    const u = uygulamalar[i];
    if (sonuc.hata) {
      cevapVermeyen.push(u.kod);
      console.warn(`[rol-sorgu] ${u.kod} cevap vermedi: ${sonuc.hata.neden}${sonuc.hata.kod ? ` (${sonuc.hata.kod})` : ''}, ${sonuc.hata.sure_ms} ms`);
      olaylar.push({ tur: 'rol_sorgu_hatasi', sonuc: 'uyari', uygulamaId: u.id, ayrinti: { uygulama: u.kod, ...sonuc.hata } });
      return;
    }
    for (const oge of sonuc.roller) {
      const rol = oge?.rol;
      const birim = oge?.birim;
      let neden = null;
      if (typeof rol !== 'string' || typeof birim !== 'string' || rol.length > 64 || birim.length > 64) neden = 'gecersiz_bicim';
      else if (!yapilandirma.roller.has(rol)) neden = 'bilinmeyen_rol';
      else if (!yapilandirma.birimler.has(birim)) neden = 'bilinmeyen_birim';
      if (neden) {
        const ayrinti = { uygulama: u.kod, neden, rol: typeof rol === 'string' ? rol.slice(0, 64) : null, birim: typeof birim === 'string' ? birim.slice(0, 64) : null };
        console.warn(`[rol-sorgu] ${u.kod} rolü yok sayıldı: ${neden} (${ayrinti.rol}@${ayrinti.birim})`);
        olaylar.push({ tur: 'rol_yok_sayildi', sonuc: 'uyari', uygulamaId: u.id, ayrinti });
        continue;
      }
      const anahtar = kartAnahtari(rol, birim);
      if (!kartlar.has(anahtar)) {
        kartlar.set(anahtar, {
          rol, birim,
          rolAdi: yapilandirma.roller.get(rol).ad,
          birimAdi: yapilandirma.birimler.get(birim),
          uygulamalar: [],
        });
      }
      const kart = kartlar.get(anahtar);
      if (!kart.uygulamalar.includes(u.id)) kart.uygulamalar.push(u.id);
    }
  });

  const sirali = [...kartlar.values()].sort((a, b) =>
    ROL_SIRASI.indexOf(a.rol) - ROL_SIRASI.indexOf(b.rol) || a.birimAdi.localeCompare(b.birimAdi, 'tr'));

  olaylar.push({
    tur: 'rol_sorgusu', sonuc: 'bilgi',
    ayrinti: {
      uygulama_sayisi: uygulamalar.length,
      cevap_veren: uygulamalar.length - cevapVermeyen.length,
      cevap_vermeyen: cevapVermeyen,
      kart_sayisi: sirali.length,
    },
  });
  for (const o of olaylar) await olayYaz({ ...o, kullaniciId: kullanici.id, oturumNo, istek });

  return { kartlar: sirali };
}
