// Kaba kuvvet (brute force) koruması: hesap ve IP için ayrı, artan süreli kilit.
//
// Redis anahtarları (<tur> = hesap | ip):
//   bf:<tur>:<kimlik>:hata    pencere içindeki hatalı deneme sayısı
//   bf:<tur>:<kimlik>:kilit   varsa kilitli; TTL = kalan kilit süresi
//   bf:<tur>:<kimlik>:seviye  kaçıncı kilit (süre bu seviyeye göre artar)
//
// Hesap kimliği: kişi varsa kullanıcı id'si (öğrenci no veya sicil no ile girilse de aynı sayaç),
// kişi yoksa "<numara türü>:<numara>". Var olmayan numaralar da aynı şekilde kilitlenir;
// böylece kilit mesajı kişinin var olup olmadığını sızdırmaz.
import { redis } from './redis.js';
import { yapilandirma } from './yapilandirma.js';

const anahtar = (tur, kimlik, ek) => `bf:${tur}:${kimlik}:${ek}`;

// Biçim dışı numara (ör. numara alanına yanlışlıkla şifre yazılması) için hesap sayacı tutulmaz
// (hesapKimligi null döner); yalnızca IP sayacı işler.
export function hesapKimligi(kullanici, numaraTuru, numara, bicimGecerli) {
  if (kullanici) return `k:${kullanici.id}`;
  return bicimGecerli ? `n:${numaraTuru}:${numara}` : null;
}

/** Kilitliyse kalan saniyeyi, değilse 0 döndürür. */
export async function kilitKontrol({ hesap, ip }) {
  const [hesapTtl, ipTtl] = await Promise.all([
    hesap ? redis.ttl(anahtar('hesap', hesap, 'kilit')) : -2,
    ip ? redis.ttl(anahtar('ip', ip, 'kilit')) : -2,
  ]);
  return { hesapKalanSn: Math.max(hesapTtl, 0), ipKalanSn: Math.max(ipTtl, 0) };
}

async function hataSay(tur, kimlik) {
  const ayar = yapilandirma.guvenlik.kilit[tur];
  const hataAnahtari = anahtar(tur, kimlik, 'hata');
  const [sayi] = await redis.multi()
    .incr(hataAnahtari)
    .expire(hataAnahtari, ayar.pencere_sn, 'NX')
    .exec();
  if (Number(sayi) < ayar.esik) return null;

  const seviyeAnahtari = anahtar(tur, kimlik, 'seviye');
  const seviye = Number(await redis.get(seviyeAnahtari) ?? 0);
  const sure = ayar.sureler_sn[Math.min(seviye, ayar.sureler_sn.length - 1)];
  await redis.multi()
    .set(anahtar(tur, kimlik, 'kilit'), '1', { EX: sure })
    .incr(seviyeAnahtari)
    .expire(seviyeAnahtari, ayar.seviye_sifirlama_sn)
    .del(hataAnahtari)
    .exec();
  return { sure, seviye: seviye + 1 };
}

/** Hatalı denemeyi işler. Yeni bir kilit oluştuysa bilgisini döndürür. */
export async function hataliDeneme({ hesap, ip }) {
  const [hesapKilidi, ipKilidi] = await Promise.all([
    hesap ? hataSay('hesap', hesap) : null,
    ip ? hataSay('ip', ip) : null,
  ]);
  return { hesapKilidi, ipKilidi };
}

/** Başarılı girişte hesabın sayaçları sıfırlanır. IP sayacı sıfırlanmaz
 *  (saldırgan kendi hesabıyla arada giriş yaparak IP sayacını sıfırlayamasın). */
export async function basariliGiris({ hesap }) {
  await redis.del([anahtar('hesap', hesap, 'hata'), anahtar('hesap', hesap, 'seviye')]);
}
