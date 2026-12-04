// Veritabanında saklanan gizli alanları (TOTP sırları, rol API anahtarları) şifreler.
// jose kütüphanesinin JWE (dir + A256GCM) uygulaması kullanılır; kriptografi elle yazılmaz.
import { CompactEncrypt, compactDecrypt } from 'jose';
import { yapilandirma } from './yapilandirma.js';

const anahtar = Buffer.from(yapilandirma.veriSifrelemeAnahtari, 'base64url');
if (anahtar.length !== 32) {
  throw new Error('VERI_SIFRELEME_ANAHTARI 32 bayt (base64url) olmalı');
}

const kodlayici = new TextEncoder();
const cozucu = new TextDecoder();

export async function sifrele(duzMetin) {
  return new CompactEncrypt(kodlayici.encode(duzMetin))
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
    .encrypt(anahtar);
}

export async function coz(jwe) {
  const { plaintext } = await compactDecrypt(jwe, anahtar, {
    keyManagementAlgorithms: ['dir'],
    contentEncryptionAlgorithms: ['A256GCM'],
  });
  return cozucu.decode(plaintext);
}
