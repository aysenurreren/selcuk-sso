// Yöneticinin kimliğini kendi güncel TOTP koduyla doğrular (komut satırı işlemleri için).
//
// Olay kaydındaki "yapan" bilgisi, yalnızca yazılan sicil numarasına değil, o yöneticinin ikinci
// faktörüne dayansın diye kullanılır. Kurallar web girişindekiyle aynıdır:
//  - ±1 adım tolerans, kabul edilen son adım tekrar kullanılamaz (totp.js > adimKullan),
//  - hesap kilitliyse kod denenmez,
//  - hatalı kod yöneticinin HESAP kilit sayacına girer (kaba-kuvvet.js); sayaç burada sıfırlanmaz
//    (yalnızca giriş tamamlanınca sıfırlanır).
// Kodun kendisi hiçbir yere yazılmaz.
import { olayYaz } from '../olay.js';
import { kilitKontrol, hataliDeneme } from '../kaba-kuvvet.js';
import { totpSirri, kodDogrula, adimKullan } from '../totp.js';

/**
 * @param {object} p
 * @param {{ id: string }} p.yapan
 * @param {string} p.kod
 * @param {'komut_satiri'} p.kanal
 * @returns {Promise<{ tamam: true } | { tamam: false, neden: string, kilitSn: number }>}
 */
export async function yoneticiTotpDogrula({ yapan, kod, kanal, istek = null }) {
  const hesap = `k:${yapan.id}`;
  const { hesapKalanSn } = await kilitKontrol({ hesap, ip: null });
  if (hesapKalanSn) return { tamam: false, neden: 'kilitli', kilitSn: hesapKalanSn };

  const sir = await totpSirri(yapan.id);
  if (!sir) return { tamam: false, neden: 'kayit_yok', kilitSn: 0 };

  const adim = kodDogrula(sir, kod);
  const tekrar = adim !== null && !(await adimKullan(yapan.id, adim));
  if (adim === null || tekrar) {
    const neden = tekrar ? 'tekrar_kullanim' : 'kod_yanlis';
    await olayYaz({ tur: 'yonetici_dogrulama', sonuc: 'basarisiz', kullaniciId: yapan.id, yapanId: yapan.id, istek, ayrinti: { kanal, neden } });
    const { hesapKilidi } = await hataliDeneme({ hesap, ip: null });
    if (hesapKilidi) {
      await olayYaz({
        tur: 'hesap_kilitlendi', sonuc: 'uyari', kullaniciId: yapan.id, istek,
        ayrinti: { kaynak: 'yonetici_dogrulama', kilit_sn: hesapKilidi.sure, seviye: hesapKilidi.seviye },
      });
    }
    return { tamam: false, neden, kilitSn: hesapKilidi?.sure ?? 0 };
  }
  await olayYaz({ tur: 'yonetici_dogrulama', sonuc: 'basarili', kullaniciId: yapan.id, yapanId: yapan.id, istek, ayrinti: { kanal } });
  return { tamam: true };
}
