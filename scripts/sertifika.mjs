// Geliştirme ortamı için yerel sertifika otoritesi (CA) ve sunucu sertifikaları üretir.
//
// Güvenlik kararları:
//  - Kriptografi elle yazılmaz: anahtarlar Node'un WebCrypto'suyla, sertifikalar @peculiar/x509 ile üretilir.
//  - CA'nın ÖZEL ANAHTARI DİSKE HİÇ YAZILMAZ. Sunucu sertifikaları imzalandıktan sonra bellekten atılır.
//    Bu CA Windows'un güven deposuna eklendiği için, anahtar sızamazsa CA ile başka sertifika üretilemez.
//    Sertifikaları yenilemek gerektiğinde yeni bir CA üretilir (npm run kurulum -- --sertifika-yenile).
//  - CA "Name Constraints" ile kısıtlıdır: yalnızca localhost, iç servis adları ve geri döngü (loopback)
//    adresleri için geçerli sertifika imzalayabilir. Kısıt "critical" işaretlidir.
import { webcrypto, randomBytes, X509Certificate } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as x509 from '@peculiar/x509';
import { AsnConvert } from '@peculiar/asn1-schema';
import { NameConstraints, GeneralSubtrees, GeneralSubtree, GeneralName } from '@peculiar/asn1-x509';

x509.cryptoProvider.set(webcrypto);

const ALGORITMA = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const GECERLILIK_GUN = 365;

// CA'nın imzalayabileceği adlar (iç Docker servis adları dahil)
const IZINLI_DNS = ['localhost', 'kimlik', 'sanal-uygulamalar'];
const IZINLI_IP = ['127.0.0.0/8', '::1/128'];

// Üretilecek sunucu sertifikaları
const SUNUCULAR = [
  { dosya: 'kimlik', dns: ['localhost', 'kimlik'], ip: ['127.0.0.1', '::1'] },
  { dosya: 'sanal-uygulamalar', dns: ['localhost', 'sanal-uygulamalar'], ip: ['127.0.0.1', '::1'] },
];

const seriNo = () => `01${randomBytes(15).toString('hex')}`; // pozitif, 16 bayt
const anahtarCifti = () => webcrypto.subtle.generateKey(ALGORITMA, true, ['sign', 'verify']);

function adKisitlamasi() {
  const izinliler = [
    ...IZINLI_DNS.map((dNSName) => new GeneralSubtree({ base: new GeneralName({ dNSName }) })),
    ...IZINLI_IP.map((iPAddress) => new GeneralSubtree({ base: new GeneralName({ iPAddress }) })),
  ];
  const kisit = new NameConstraints({ permittedSubtrees: new GeneralSubtrees(izinliler) });
  return new x509.Extension('2.5.29.30', true, AsnConvert.serialize(kisit));
}

async function ozelAnahtarPem(anahtar) {
  return x509.PemConverter.encode(await webcrypto.subtle.exportKey('pkcs8', anahtar), 'PRIVATE KEY');
}

/**
 * Sertifikaları üretip dizine yazar.
 * @returns {Promise<{ caParmakIzi: string, bitis: Date, dosyalar: string[] }>}
 */
export async function sertifikalariUret(dizin) {
  mkdirSync(dizin, { recursive: true });
  const baslangic = new Date(Date.now() - 60_000);
  const bitis = new Date(Date.now() + GECERLILIK_GUN * 86_400_000);

  const caAnahtar = await anahtarCifti();
  const ca = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: seriNo(),
    name: 'CN=Selcuk SSO Gelistirme CA (yalnizca yerel), O=Selcuk SSO Gelistirme',
    notBefore: baslangic,
    notAfter: bitis,
    keys: caAnahtar,
    signingAlgorithm: ALGORITMA,
    extensions: [
      new x509.BasicConstraintsExtension(true, 0, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
      await x509.SubjectKeyIdentifierExtension.create(caAnahtar.publicKey),
      adKisitlamasi(),
    ],
  });

  const dosyalar = [];
  const yaz = (ad, icerik) => {
    writeFileSync(join(dizin, ad), icerik, { mode: ad.endsWith('.key') ? 0o600 : 0o644 });
    dosyalar.push(ad);
  };
  yaz('gelistirme-ca.crt', ca.toString('pem'));

  for (const s of SUNUCULAR) {
    const anahtar = await anahtarCifti();
    const sertifika = await x509.X509CertificateGenerator.create({
      serialNumber: seriNo(),
      subject: `CN=${s.dns[0]}`,
      issuer: ca.subject,
      notBefore: baslangic,
      notAfter: bitis,
      signingKey: caAnahtar.privateKey,
      publicKey: anahtar.publicKey,
      signingAlgorithm: ALGORITMA,
      extensions: [
        new x509.BasicConstraintsExtension(false, undefined, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
        new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth], false),
        new x509.SubjectAlternativeNameExtension([
          ...s.dns.map((value) => ({ type: 'dns', value })),
          ...s.ip.map((value) => ({ type: 'ip', value })),
        ], false),
        await x509.SubjectKeyIdentifierExtension.create(anahtar.publicKey),
        await x509.AuthorityKeyIdentifierExtension.create(caAnahtar.publicKey),
      ],
    });

    // Node'un kendi X.509 doğrulamasıyla kontrol: CA imzası ve ad eşleşmesi
    const kontrol = new X509Certificate(sertifika.toString('pem'));
    const caKontrol = new X509Certificate(ca.toString('pem'));
    if (!kontrol.verify(caKontrol.publicKey) || !kontrol.checkIssued(caKontrol) || kontrol.checkHost('localhost') !== 'localhost') {
      throw new Error(`${s.dosya} sertifikası doğrulanamadı`);
    }

    yaz(`${s.dosya}.crt`, sertifika.toString('pem'));
    yaz(`${s.dosya}.key`, await ozelAnahtarPem(anahtar.privateKey));
  }

  // CA özel anahtarı burada kapsam dışına çıkar ve hiçbir yere yazılmaz.
  const caParmakIzi = new X509Certificate(ca.toString('pem')).fingerprint256;
  return { caParmakIzi, bitis, dosyalar };
}
