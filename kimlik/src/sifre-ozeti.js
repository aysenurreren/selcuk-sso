// argon2id özetleme ve doğrulama. Kullanıcı şifreleri ve uygulama client secret'ları için ortak.
// Parametreler OWASP önerilerinin üzerindedir; değiştirilirse eski özetler yine doğrulanır
// (parametreler özetin içinde saklanır) ve sifreYenidenOzetlenmeli() ile tespit edilir.
import argon2 from 'argon2';

const PARAMETRELER = Object.freeze({
  type: argon2.argon2id,
  memoryCost: 65_536, // KiB = 64 MiB
  timeCost: 3,
  parallelism: 1,
});

export function ozetle(duzMetin) {
  return argon2.hash(duzMetin, PARAMETRELER);
}

export async function ozetDogrula(ozet, duzMetin) {
  try {
    return await argon2.verify(ozet, duzMetin);
  } catch {
    return false; // bozuk/uyumsuz özet: başarısız say
  }
}

export function sifreYenidenOzetlenmeli(ozet) {
  return argon2.needsRehash(ozet, PARAMETRELER);
}
