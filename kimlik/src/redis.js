import { createClient } from 'redis';
import { yapilandirma } from './yapilandirma.js';

export const redis = createClient({ url: yapilandirma.redisUrl });

redis.on('error', (hata) => {
  console.error('[redis] Hata:', hata.message);
});
