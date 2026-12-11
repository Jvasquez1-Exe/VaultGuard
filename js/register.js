var registerForm = document.getElementById('register-form');
var usernameInput = document.getElementById('username');
var emailInput = document.getElementById('email');
var passwordInput = document.getElementById('password');
var confirmInput = document.getElementById('confirm');
var segments = document.querySelectorAll('.meter span');
var strengthLabel = document.getElementById('strength');
var matchMessage = document.getElementById('match');
var formError = document.getElementById('form-error');

var defaultHint = 'Use 12 or more characters with letters, numbers and symbols.';
var strengthNames = ['Too short', 'Weak', 'Fair', 'Good', 'Strong'];

function getScore(value) {
  var score = 0;

  if (value.length >= 8) {
    score++;
  }
  if (value.length >= 12) {
    score++;
  }
  if (/[a-z]/.test(value) && /[A-Z]/.test(value) && /\d/.test(value)) {
    score++;
  }
  if (/[^A-Za-z0-9]/.test(value)) {
    score++;
  }

  return score;
}

function updateStrength() {
  var value = passwordInput.value;
  var score = getScore(value);

  segments.forEach(function (segment, index) {
    segment.className = index < score ? 'on' : '';
  });

  if (value) {
    strengthLabel.textContent = 'Strength: ' + strengthNames[score];
  } else {
    strengthLabel.textContent = defaultHint;
  }

  checkMatch();
}

function checkMatch() {
  if (confirmInput.value && confirmInput.value !== passwordInput.value) {
    matchMessage.textContent = 'Passwords do not match.';
  } else {
    matchMessage.textContent = '';
  }
}

passwordInput.addEventListener('input', updateStrength);
confirmInput.addEventListener('input', checkMatch);

// Send the new account to the back end
registerForm.addEventListener('submit', function (event) {
  event.preventDefault();
  formError.textContent = '';

  if (passwordInput.value !== confirmInput.value) {
    matchMessage.textContent = 'Passwords do not match.';
    return;
  }

  var button = registerForm.querySelector('button[type="submit"]');
  button.disabled = true;

  api('POST', '/auth/register', {
    username: usernameInput.value,
    email: emailInput.value,
    password: passwordInput.value
  })
    .then(function () {
      location.href = 'login.html?registered=1';
    })
    .catch(function (err) {
      formError.textContent = err.message;
      button.disabled = false;
    });
});
