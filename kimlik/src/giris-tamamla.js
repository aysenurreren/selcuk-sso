// Girişin TAMAMLANMASI: şifre + (gerekiyorsa) TOTP başarıyla geçildiğinde bir kez çağrılır.
//
// Hesabın hatalı deneme sayacı ancak burada sıfırlanır. Şifre adımında sıfırlansaydı, şifreyi bilen
// biri her yeni girişte sayacı sıfırlayıp TOTP kodunu sınırsız deneyebilirdi.
import { basariliGiris } from './kaba-kuvvet.js';
import { olayYaz } from './olay.js';

export async function girisiTamamla(istek, { ikinciFaktor }) {
  const oturum = istek.oturum;
  if (oturum.veri.girisTamamlandi) return;
  await basariliGiris({ hesap: `k:${oturum.kullaniciId}` });
  oturum.veri.girisTamamlandi = true;
  await oturum.kaydet();
  await olayYaz({
    tur: 'giris_tamamlandi', sonuc: 'basarili', kullaniciId: oturum.kullaniciId, oturumNo: oturum.oturumNo, istek,
    ayrinti: { ikinci_faktor: ikinciFaktor },
  });
}

/** Kart ekranı, rol seçimi, portal ve uygulama geçişi için: ikinci faktör gerekiyorsa tamamlanmış olmalı. */
export function ikinciFaktorTamam(istek, cevap, devam) {
  const durum = istek.oturum?.veri?.ikinciFaktor;
  if (durum !== 'tamam' && durum !== 'gereksiz') return cevap.redirect('/roller');
  devam();
}
