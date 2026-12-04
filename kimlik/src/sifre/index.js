// ŞİFRE DOĞRULAMA MODÜLÜ — tek giriş noktası.
//
// Kimlik servisinin geri kalanı şifreyi YALNIZCA bu modül üzerinden doğrular.
// İleride AD/LDAP'a geçilirse yalnızca bu klasöre "ldap.js" eklenir ve
// SIFRE_DOGRULAMA_YONTEMI=ldap yapılır; giriş akışı değişmez.
//
// Sözleşme (her yöntem uygulamalıdır):
//   hazirla(): Promise<void>
//       Başlangıçta bir kez çağrılır.
//   sifreDogrula(kullanici | null, sifre): Promise<boolean>
//       kullanici null ise (kişi bulunamadı) de AYNI SÜREDE çalışıp false dönmelidir;
//       böylece kişinin var olup olmadığı yanıt süresinden anlaşılamaz.
import { yapilandirma } from '../yapilandirma.js';
import * as yerel from './yerel.js';

const YONTEMLER = { yerel };

const yontem = YONTEMLER[yapilandirma.sifreDogrulamaYontemi];
if (!yontem) {
  throw new Error(`Bilinmeyen SIFRE_DOGRULAMA_YONTEMI: "${yapilandirma.sifreDogrulamaYontemi}" (geçerli: ${Object.keys(YONTEMLER).join(', ')})`);
}

export const sifreModuluHazirla = () => yontem.hazirla();
export const sifreDogrula = (kullanici, sifre) => yontem.sifreDogrula(kullanici, sifre);
