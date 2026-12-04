// TLS sertifika doğrulaması hiçbir yerde kapatılmamalı.
//
// 1) Kaynak kod ve yapılandırma dosyalarında doğrulamayı kapatan ayarlar yok.
// 2) Çalışan konteynerlerde de yok; geliştirme CA'sı NODE_EXTRA_CA_CERTS ile tanıtılmış.
// 3) Doğrulama gerçekten ETKİN: CA tanıtılmadan yapılan bağlantı reddediliyor.
// 4) Geliştirme CA'sı güvenli üretilmiş: ad kısıtlı, özel anahtarı diskte yok.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join, relative, basename, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { X509Certificate, createPublicKey } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { KOK, dockerCompose } from './lib/altyapi.mjs';

// Desenler parçalardan kurulur; böylece bu test dosyasının kendisi taramada yakalanmaz.
const YASAK_DESENLER = [
  { ad: 'NODE_TLS_' + 'REJECT_UNAUTHORIZED', desen: new RegExp('NODE_TLS_' + 'REJECT_UNAUTHORIZED') },
  { ad: 'rejectUnauthorized: false', desen: new RegExp('reject' + 'Unauthorized["\']?\\s*[:=]\\s*(false|0|!1)') },
  { ad: 'ignoreHTTPSErrors: true', desen: new RegExp('ignore' + 'HTTPSErrors["\']?\\s*[:=]\\s*true') },
  { ad: '--ignore-certificate-errors', desen: new RegExp('--ignore-' + 'certificate-errors') },
  { ad: 'checkServerIdentity geçersiz kılma', desen: new RegExp('check' + 'ServerIdentity\\s*[:=]') },
  { ad: 'strict-ssl=false', desen: new RegExp('strict' + '-ssl\\s*=\\s*false') },
  { ad: 'curl -k / --insecure', desen: new RegExp('curl(\\.exe)?\\s[^\\n]*\\s(-k|--' + 'insecure)\\b') },
];
const TARANAN_UZANTILAR = new Set(['.js', '.mjs', '.cjs', '.ts', '.json', '.yml', '.yaml', '.sh', '.ps1', '.ejs', '.example']);
const TARANAN_ADLAR = new Set(['Dockerfile', '.env', '.npmrc']);
const ATLANAN_DIZINLER = new Set(['node_modules', 'sertifikalar', '.git']);

// Bu dosya yasak desenlerin adlarını ve örnek metinlerini içerdiği için taramadan hariçtir.
// (Taramanın çalıştığı ayrıca "tarama gerçekten çalışıyor" testiyle doğrulanır.)
const BU_DOSYA = fileURLToPath(import.meta.url);

function dosyalariTopla(dizin, sonuc = []) {
  for (const ad of readdirSync(dizin)) {
    const yol = join(dizin, ad);
    if (yol === BU_DOSYA) continue;
    if (statSync(yol).isDirectory()) {
      if (!ATLANAN_DIZINLER.has(ad)) dosyalariTopla(yol, sonuc);
    } else if (TARANAN_ADLAR.has(ad) || TARANAN_UZANTILAR.has(extname(ad))) {
      sonuc.push(yol);
    }
  }
  return sonuc;
}

function tara(metin) {
  return YASAK_DESENLER.filter(({ desen }) => desen.test(metin)).map(({ ad }) => ad);
}

describe('TLS doğrulaması kapatılmamış', () => {
  test('kaynak kod ve yapılandırma dosyalarında doğrulamayı kapatan ayar yok', (t) => {
    const dosyalar = dosyalariTopla(KOK);
    const ihlaller = [];
    for (const d of dosyalar) {
      const bulunan = tara(readFileSync(d, 'utf8'));
      if (bulunan.length) ihlaller.push(`${relative(KOK, d)}: ${bulunan.join(', ')}`);
    }
    t.diagnostic(`${dosyalar.length} dosya, ${YASAK_DESENLER.length} yasak desen tarandı`);
    assert.ok(dosyalar.some((d) => basename(d) === 'docker-compose.yml'), 'tarama docker-compose.yml dosyasını bulamadı');
    assert.deepEqual(ihlaller, []);
  });

  test('tarama gerçekten çalışıyor (yasak desen içeren örnek metni yakalıyor)', () => {
    assert.deepEqual(tara(`const a = { reject${'Unauthorized'}: false };`), ['rejectUnauthorized: false']);
    assert.deepEqual(tara(`NODE_TLS_${'REJECT_UNAUTHORIZED'}=0`), ['NODE_TLS_REJECT_UNAUTHORIZED']);
    assert.deepEqual(tara('const b = { rejectUnauthorized: true };'), []);
  });

  test('çözümlenmiş docker compose yapılandırmasında yok', () => {
    const { kod, cikti } = dockerCompose(['--profile', 'test', 'config']);
    assert.equal(kod, 0, cikti);
    assert.deepEqual(tara(cikti), []);
  });

  for (const servis of ['kimlik', 'sanal-uygulamalar']) {
    test(`çalışan "${servis}" konteynerinde doğrulamayı kapatan ortam değişkeni yok, CA tanıtılmış`, () => {
      const { kod, cikti } = dockerCompose(['exec', '-T', servis, 'env']);
      assert.equal(kod, 0, cikti);
      assert.deepEqual(tara(cikti), []);
      assert.match(cikti, /^NODE_EXTRA_CA_CERTS=\/sertifikalar\/gelistirme-ca\.crt$/m);
    });
  }

  test('kimlik → sanal-uygulamalar HTTPS bağlantısı sertifika DOĞRULANARAK kuruluyor', () => {
    const betik = "const c = await fetch('https://sanal-uygulamalar:4001/saglik'); console.log('DURUM', c.status);";
    const { kod, cikti } = dockerCompose(['exec', '-T', 'kimlik', 'node', '--input-type=module', '-e', betik]);
    assert.equal(kod, 0, cikti);
    assert.match(cikti, /DURUM 200/);
  });

  test('doğrulama gerçekten ETKİN: CA tanıtılmadan aynı bağlantı reddediliyor', () => {
    const betik = "try { await fetch('https://sanal-uygulamalar:4001/saglik'); console.log('BAGLANDI'); } catch (h) { console.log('REDDEDILDI', h.cause?.code); }";
    const { cikti } = dockerCompose(['exec', '-T', 'kimlik', 'sh', '-c', 'env -u NODE_EXTRA_CA_CERTS node --input-type=module -e "$1"', 'sh', betik]);
    assert.doesNotMatch(cikti, /BAGLANDI/, 'CA olmadan da bağlanılabildi: doğrulama kapalı olabilir');
    assert.match(cikti, /REDDEDILDI (UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_GET_ISSUER_CERT_LOCALLY)/);
  });
});

describe('Geliştirme CA\'sı', () => {
  const dizin = join(KOK, 'sertifikalar');
  const caPem = readFileSync(join(dizin, 'gelistirme-ca.crt'), 'utf8');

  test('ad kısıtlı (Name Constraints, critical) ve yalnızca bir seviye alt sertifika imzalayabilir', () => {
    const ca = new x509.X509Certificate(caPem);
    const kisit = ca.getExtension('2.5.29.30');
    assert.ok(kisit, 'Name Constraints eklentisi yok');
    assert.equal(kisit.critical, true);
    const temel = ca.getExtension(x509.BasicConstraintsExtension);
    assert.equal(temel.ca, true);
    assert.equal(temel.pathLength, 0);
  });

  test('CA\'nın özel anahtarı diskte yok', () => {
    const caAcikAnahtar = new X509Certificate(caPem).publicKey.export({ type: 'spki', format: 'der' });
    assert.equal(existsSync(join(dizin, 'gelistirme-ca.key')), false);
    for (const ad of readdirSync(dizin).filter((d) => d.endsWith('.key'))) {
      const acik = createPublicKey(readFileSync(join(dizin, ad))).export({ type: 'spki', format: 'der' });
      assert.equal(acik.equals(caAcikAnahtar), false, `${ad} CA'nın özel anahtarı`);
    }
  });

  test('sunucu sertifikaları CA tarafından imzalı ve doğru adlara sahip', () => {
    const ca = new X509Certificate(caPem);
    for (const [ad, beklenenAd] of [['kimlik', 'kimlik'], ['sanal-uygulamalar', 'sanal-uygulamalar']]) {
      const s = new X509Certificate(readFileSync(join(dizin, `${ad}.crt`)));
      assert.ok(s.checkIssued(ca) && s.verify(ca.publicKey), `${ad} CA tarafından imzalı değil`);
      assert.equal(s.checkHost('localhost'), 'localhost');
      assert.equal(s.checkHost(beklenenAd), beklenenAd);
      assert.equal(s.checkHost('ornek.com'), undefined);
      assert.equal(s.ca, false);
    }
  });
});
