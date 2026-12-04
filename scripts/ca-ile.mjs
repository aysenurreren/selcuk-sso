// Verilen Node komutunu, geliştirme CA'sı NODE_EXTRA_CA_CERTS ile tanıtılmış olarak çalıştırır.
// Sertifika doğrulaması KAPATILMAZ; yalnızca güvenilen köklere yerel geliştirme CA'sı eklenir.
// (NODE_EXTRA_CA_CERTS süreç başlarken okunur; bu yüzden ayrı bir süreç başlatılır.)
//
// Kullanım: node scripts/ca-ile.mjs <node argümanları...>
//   örn.  node scripts/ca-ile.mjs --test test/giris.test.mjs
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ca = join(dirname(fileURLToPath(import.meta.url)), '..', 'sertifikalar', 'gelistirme-ca.crt');
if (!existsSync(ca)) {
  console.error(`Geliştirme CA'sı bulunamadı: ${ca}\nÖnce: npm run kurulum`);
  process.exit(1);
}

const cocuk = spawn(process.execPath, process.argv.slice(2), {
  stdio: 'inherit',
  env: { ...process.env, NODE_EXTRA_CA_CERTS: ca },
});
cocuk.on('exit', (kod, sinyal) => process.exit(sinyal ? 1 : kod));
