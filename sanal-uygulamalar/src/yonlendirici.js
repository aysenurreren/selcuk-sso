// YALNIZCA GELİŞTİRME: Konteyner içinde 127.0.0.1:<port> -> <servis>:<port> TCP yönlendirmesi.
// Kimlik servisinin genel adresi (issuer) https://localhost:3000'dir. Tarayıcı bu adrese bilgisayardan,
// sanal uygulamalar ise konteynerin içinden ulaşır; bu yönlendirme sayesinde ikisi de AYNI adresi
// kullanır ve token'daki "iss", discovery ve TLS sertifikası (localhost) birebir eşleşir.
// Canlı ortamda gerçek alan adı her yerden çözüldüğü için buna gerek yoktur.
import net from 'node:net';

/** "3000=kimlik:3000,..." */
export function yonlendirmeleriBaslat(tanim) {
  return Promise.all(tanim.split(',').map((s) => s.trim()).filter(Boolean).map((kural) => {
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
      sunucu.listen(Number(yerelPort), '127.0.0.1', () => {
        console.log(`[yonlendirici] 127.0.0.1:${yerelPort} -> ${hedefSunucu}:${hedefPort}`);
        coz(sunucu);
      });
    });
  }));
}
