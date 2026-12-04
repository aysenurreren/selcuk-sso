// TAM olay kaydı denetimi: olaylar tablosunun TAMAMINI 1000'er kayıtlık parçalar halinde okur ve
// gizli bilgi (şifre, secret, anahtar, özet, şifreli değer, token, otpauth adresi) arar.
// Bulunan ihlaller değeri İÇERMEZ: yalnızca olay id'si, gizli değerin türü ve alanı yazılır.
//
// Kullanım: npm run denetim:olaylar            (çıkış kodu: 0 = temiz, 1 = ihlal var)
//           npm run denetim:olaylar -- --parca 500
import { parseArgs } from 'node:util';
import { envGizlileri, veritabaniGizlileri, olaylariTara, YASAK_DESENLER, enBuyukOlayId } from '../test/lib/gizli-tarama.mjs';

const { values: arg } = parseArgs({ options: { parca: { type: 'string', default: '1000' } } });
const parca = Number(arg.parca);

const gizliler = [...envGizlileri(), ...veritabaniGizlileri()];
const toplam = enBuyukOlayId();
console.log(`Olay kaydı denetimi: ${gizliler.length} gizli değer + ${YASAK_DESENLER.length} yasak desen, ${parca}'er kayıtlık parçalar (en büyük id: ${toplam})`);

const baslangic = Date.now();
const { taranan, ihlaller } = olaylariTara({
  basId: 0, parca, gizliler,
  ilerleme: ({ taranan: n, sonId }) => process.stdout.write(`  ... ${n} kayıt tarandı (son id ${sonId})\n`),
});

console.log(`\nTaranan: ${taranan} kayıt, ${((Date.now() - baslangic) / 1000).toFixed(1)} sn`);
if (ihlaller.length === 0) {
  console.log('✔ Gizli bilgi bulunmadı.');
  process.exit(0);
}
console.log(`✖ ${ihlaller.length} ihlal bulundu (değerler gösterilmez):`);
for (const { id, tur, alan } of ihlaller) console.log(`  olay ${id}: ${tur} — alan "${alan}"`);
process.exit(1);
