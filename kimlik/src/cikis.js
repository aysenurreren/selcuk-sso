// SSO oturumunu kapatma: portaldaki "Çıkış" ve uygulamalardan gelen end_session ortak kullanır.
// Önce oturum silinir (bildirimler sürerken bu oturumla yeni kod alınamasın), sonra o oturumda
// girilen uygulamalara back-channel logout bildirimi gönderilir. Uygulama cevap vermese de çıkış tamamdır.
import { oturumSil } from './oturum.js';
import { olayYaz } from './olay.js';
import { cikisBildir } from './oidc/cikis-bildirimi.js';

/** @param {'cikis'|'end_session'} neden */
export async function ssoOturumunuKapat(istek, cevap, neden, ekAyrinti = {}) {
  const oturum = istek.oturum;
  if (!oturum) return null;
  const { kullaniciId, oturumNo } = oturum;
  const girilenler = oturum.veri.girilenUygulamalar ?? [];
  await oturumSil(istek, cevap);
  if (!kullaniciId) return null;

  const ozet = await cikisBildir({ kullaniciId, oturumNo, girilenler, neden, istek });
  await olayYaz({
    tur: 'cikis', sonuc: 'bilgi', kullaniciId, oturumNo, istek,
    ayrinti: { neden, bildirilen_uygulama: ozet.gonderilen, basarili_bildirim: ozet.basarili, ...ekAyrinti },
  });
  return ozet;
}
