import pg from 'pg';
import { yapilandirma } from './yapilandirma.js';

export const havuz = new pg.Pool({
  connectionString: yapilandirma.databaseUrl,
  max: 10,
  idleTimeoutMillis: 30_000,
});

havuz.on('error', (hata) => {
  console.error('[veritabani] Boştaki bağlantıda hata:', hata.message);
});
