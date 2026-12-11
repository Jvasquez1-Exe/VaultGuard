var loginForm = document.getElementById('login-form');
var mfaForm = document.getElementById('mfa-form');
var loginError = document.getElementById('error');
var mfaError = document.getElementById('mfa-error');

if (location.search.indexOf('registered=1') !== -1) {
  loginError.textContent = 'Account created. Log in below.';
}

function setBusy(form, busy) {
  form.querySelector('button[type="submit"]').disabled = busy;
}

loginForm.addEventListener('submit', function (event) {
  event.preventDefault();
  loginError.textContent = '';
  setBusy(loginForm, true);

  api('POST', '/auth/login', {
    username: document.getElementById('username').value,
    password: document.getElementById('password').value
  })
    .then(function (result) {
      if (result.mfaRequired) {
        loginForm.hidden = true;
        mfaForm.hidden = false;
        document.getElementById('code').focus();
      } else {
        location.href = 'dashboard.html';
      }
    })
    .catch(function (err) {
      loginError.textContent = err.message;
    })
    .then(function () {
      setBusy(loginForm, false);
    });
});

mfaForm.addEventListener('submit', function (event) {
  event.preventDefault();
  mfaError.textContent = '';
  setBusy(mfaForm, true);

  api('POST', '/auth/mfa', { code: document.getElementById('code').value.trim() })
    .then(function () {
      location.href = 'dashboard.html';
    })
    .catch(function (err) {
      mfaError.textContent = err.message;
      if (err.status === 401 && /log in with your password/i.test(err.message)) {
        location.reload();
      }
    })
    .then(function () {
      setBusy(mfaForm, false);
    });
});