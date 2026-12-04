// Giriş türü değişince numara alanının etiketini ve biçim ipucunu günceller.
// (CSP gereği satır içi script yoktur; bu dosya 'self' kaynağından yüklenir.)
(function () {
  var etiket = document.getElementById('numara-etiketi');
  var numara = document.getElementById('numara');
  var turler = document.querySelectorAll('input[name="tur"]');

  function guncelle() {
    var secili = document.querySelector('input[name="tur"]:checked');
    if (!secili) return;
    etiket.textContent = secili.dataset.etiket;
    numara.setAttribute('pattern', secili.dataset.desen);
    numara.setAttribute('inputmode', /^\[0-9\]\{\d+(,\d+)?\}$/.test(secili.dataset.desen) ? 'numeric' : 'text');
  }

  for (var i = 0; i < turler.length; i++) turler[i].addEventListener('change', guncelle);
  guncelle();
})();
