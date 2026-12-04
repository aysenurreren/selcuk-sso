// Yerel şifre doğrulama: kullanicilar.sifre_ozeti (argon2id).
import { randomBytes } from 'node:crypto';
import { havuz } from '../veritabani.js';
import { ozetle, ozetDogrula, sifreYenidenOzetlenmeli } from '../sifre-ozeti.js';

// Kişi bulunamadığında doğrulanacak sahte özet. Gerçek özetlerle aynı parametrelerle üretilir,
// böylece doğrulama süresi birebir aynı olur.
let sahteOzet = null;

export async function hazirla() {
  sahteOzet = await ozetle(randomBytes(32).toString('base64url'));
}

export async function sifreDogrula(kullanici, sifre) {
  if (!sahteOzet) throw new Error('Şifre modülü hazırlanmadı');
  const ozet = kullanici?.sifre_ozeti ?? sahteOzet;
  const dogru = await ozetDogrula(ozet, typeof sifre === 'string' ? sifre : '');
  if (!kullanici?.sifre_ozeti) return false;

  // Parametreler değiştiyse, şifre doğruyken özeti yeni parametrelerle güncelle.
  if (dogru && sifreYenidenOzetlenmeli(ozet)) {
    const yeni = await ozetle(sifre);
    await havuz.query('UPDATE kullanicilar SET sifre_ozeti = $1 WHERE id = $2', [yeni, kullanici.id]);
  }
  return dogru;
}
