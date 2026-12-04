// Test konteynerinin içinde 127.0.0.1:<port> -> <servis>:<port> TCP yönlendirmesi.
// Böylece tarayıcı, gerçek kullanıcı gibi http://localhost:3000 adresini açar;
// Origin başlığı, çerez alanı ve "localhost güvenli bağlamdır" davranışı birebir aynı olur.
import net from 'node:net';

/** "3000=kimlik:3000,4001=sanal-uygulamalar:4001" biçimindeki tanımı açar. */
export function yonlendirmeleriBaslat(tanim) {
  const sunucular = tanim.split(',').map((s) => s.trim()).filter(Boolean).map((kural) => {
    const [yerelPort, hedef] = kural.split('=');
    const [hedefSunucu, hedefPort] = hedef.split(':');
    const sunucu = net.createServer((istemci) => {
      const uzak = net.connect(Number(hedefPort), hedefSunucu);
      istemci.pipe(uzak).pipe(istemci);
      const kapat = () => { istemci.destroy(); uzak.destroy(); };
      istemci.on('error', kapat);
      uzak.on('error', kapat);
    });
    return new Promise((coz, reddet) => {
      sunucu.once('error', reddet);
      sunucu.listen(Number(yerelPort), '127.0.0.1', () => coz(sunucu));
    });
  });
  return Promise.all(sunucular);
}
