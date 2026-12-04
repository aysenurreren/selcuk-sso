// Veritabanı göçleri: kimlik/goc/*.sql dosyalarını sırayla, her birini tek işlemde uygular.
// Birden fazla kopya aynı anda başlarsa advisory lock sayesinde yalnızca biri uygular.
import { readdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { havuz } from './veritabani.js';

const GOC_DIZINI = join(dirname(fileURLToPath(import.meta.url)), '..', 'goc');
const KILIT_NO = 482_910_001; // bu projeye özgü sabit advisory lock numarası

export async function gocleriUygula() {
  const baglanti = await havuz.connect();
  try {
    await baglanti.query('SELECT pg_advisory_lock($1)', [KILIT_NO]);
    await baglanti.query(`
      CREATE TABLE IF NOT EXISTS goc_gecmisi (
        dosya     text PRIMARY KEY,
        uygulama  timestamptz NOT NULL DEFAULT now()
      )`);

    const uygulanmis = new Set((await baglanti.query('SELECT dosya FROM goc_gecmisi')).rows.map((r) => r.dosya));
    const dosyalar = readdirSync(GOC_DIZINI).filter((d) => /^\d{3}_.+\.sql$/.test(d)).sort();

    for (const dosya of dosyalar) {
      if (uygulanmis.has(dosya)) continue;
      const sql = readFileSync(join(GOC_DIZINI, dosya), 'utf8');
      try {
        await baglanti.query('BEGIN');
        await baglanti.query(sql);
        await baglanti.query('INSERT INTO goc_gecmisi (dosya) VALUES ($1)', [dosya]);
        await baglanti.query('COMMIT');
        console.log(`[goc] Uygulandı: ${dosya}`);
      } catch (hata) {
        await baglanti.query('ROLLBACK');
        throw new Error(`Göç başarısız (${dosya}): ${hata.message}`);
      }
    }
  } finally {
    await baglanti.query('SELECT pg_advisory_unlock($1)', [KILIT_NO]).catch(() => {});
    baglanti.release();
  }
}
