// CSRF koruması: oturuma bağlı eşzamanlayıcı token (synchronizer token).
// Her POST formunda gizli "_csrf" alanı bulunur ve oturumdaki değerle sabit sürede karşılaştırılır.
// Ek olarak tarayıcı Origin başlığı gönderiyorsa, kendi adresimizle eşleşmesi gerekir.
//
// Reddedilen her istek, NEDENİYLE birlikte günlüğe ve olay kayıtlarına yazılır
// (token değerleri asla yazılmaz; yalnızca var/yok/uyuşmuyor bilgisi).
import { createHash, timingSafeEqual } from 'node:crypto';
import { yapilandirma } from './yapilandirma.js';
import { olayYaz } from './olay.js';

function esit(a, b) {
  const x = createHash('sha256').update(String(a)).digest();
  const y = createHash('sha256').update(String(b)).digest();
  return timingSafeEqual(x, y);
}

function retNedeni(istek) {
  const origin = istek.get('origin');
  if (origin !== undefined && origin !== yapilandirma.issuer) return 'origin_uyusmuyor';
  if (!istek.oturum) return 'oturum_yok';
  const token = istek.body?._csrf;
  if (typeof token !== 'string' || token.length === 0) return 'token_yok';
  if (!esit(token, istek.oturum.csrf)) return 'token_uyusmuyor';
  return null;
}

/** POST isteklerinde CSRF doğrular. Geçersizse 403 döner. */
export async function csrfDogrula(istek, cevap, devam) {
  const neden = retNedeni(istek);
  if (!neden) return devam();

  // Origin başlığı bir adres ya da "null"dur; gizli bilgi taşımaz. Uzunluğu sınırlanır.
  const origin = istek.get('origin');
  const ayrinti = {
    neden,
    yol: istek.path,
    gelen_origin: origin === undefined ? '(yok)' : String(origin).slice(0, 200),
    beklenen_origin: yapilandirma.issuer,
    cerez_var: Boolean(istek.cookies && Object.keys(istek.cookies).length),
  };
  console.warn(`[csrf] REDDEDİLDİ ${istek.method} ${istek.path}: ${neden} (origin=${ayrinti.gelen_origin}, çerez=${ayrinti.cerez_var ? 'var' : 'yok'})`);
  await olayYaz({
    tur: 'csrf_reddedildi', sonuc: 'basarisiz',
    kullaniciId: istek.oturum?.kullaniciId, oturumNo: istek.oturum?.oturumNo, istek, ayrinti,
  });

  return cevap.status(403).render('hata', {
    baslik: 'İstek doğrulanamadı',
    mesaj: 'Sayfanın süresi dolmuş olabilir. Lütfen sayfayı yenileyip tekrar deneyin.',
    geriAdres: '/giris',
  });
}
