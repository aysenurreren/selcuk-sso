(function () {
  var sifreInput = document.getElementById('sifre');
  var gosterBtn = document.getElementById('sifre-goster');
  if (sifreInput && gosterBtn) {
    gosterBtn.addEventListener('click', function () {
      var gizli = sifreInput.type === 'password';
      sifreInput.type = gizli ? 'text' : 'password';
      gosterBtn.textContent = gizli ? 'Gizle' : 'Göster';
    });
  }
})();