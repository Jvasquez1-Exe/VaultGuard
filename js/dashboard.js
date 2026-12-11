(function () {
  var VIEWS = ['vault', 'generator', 'activity', 'security'];
  var STATUS = {
    breached: ['badge-danger', 'Breached'],
    weak: ['badge-warn', 'Weak'],
    reused: ['badge-warn', 'Reused'],
    safe: ['badge-ok', 'Safe'],
    unchecked: ['badge-neutral', 'Not checked']
  };
  var CHARSETS = {
    lower: 'abcdefghijklmnopqrstuvwxyz',
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    digits: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.?'
  };

  var selectedId = null;
  var searchTimer = null;

  function $(id) {
    return document.getElementById(id);
  }

  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  function showMessage(node, text, ok) {
    node.textContent = text || '';
    node.className = ok ? 'alert ok' : 'alert';
    node.hidden = !text;
  }

  function onError(err, node) {
    if (err.status === 401) {
      location.href = 'login.html';
      return;
    }
    if (node) {
      showMessage(node, err.message, false);
    }
  }

  function randomInt(max) {
    var limit = Math.floor(4294967296 / max) * max;
    var buffer = new Uint32Array(1);
    do {
      crypto.getRandomValues(buffer);
    } while (buffer[0] >= limit);
    return buffer[0] % max;
  }

  function generatePassword(length, kinds) {
    var pool = '';
    var chars = [];
    kinds.forEach(function (kind) {
      pool += CHARSETS[kind];
      chars.push(CHARSETS[kind][randomInt(CHARSETS[kind].length)]);
    });
    while (chars.length < length) {
      chars.push(pool[randomInt(pool.length)]);
    }
    for (var i = chars.length - 1; i > 0; i--) {
      var j = randomInt(i + 1);
      var swap = chars[i];
      chars[i] = chars[j];
      chars[j] = swap;
    }
    return chars.join('');
  }

  // ---------- Vault list ----------

  function highlightSelected() {
    Array.prototype.forEach.call($('list').children, function (li) {
      li.classList.toggle('selected', li.dataset.id === selectedId);
    });
  }

  function renderList(items) {
    var list = $('list');
    list.textContent = '';
    if (!items.length) {
      list.appendChild(make('li', 'dim', 'No saved logins found.'));
      return;
    }
    items.forEach(function (item) {
      var li = make('li', 'entry');
      li.dataset.id = item.id;

      var main = make('button', 'entry-main');
      main.type = 'button';
      main.appendChild(make('b', '', item.site));
      main.appendChild(make('small', '', item.username));
      main.addEventListener('click', function () {
        openItem(item.id);
      });

      var status = STATUS[item.status] || STATUS.unchecked;
      li.appendChild(main);
      li.appendChild(make('span', 'badge ' + status[0], status[1]));
      list.appendChild(li);
    });
    highlightSelected();
  }

  function loadList() {
    var query = $('search').value.trim();
    return api('GET', '/vault?q=' + encodeURIComponent(query))
      .then(function (result) {
        renderList(result.items);
      })
      .catch(onError);
  }

  function newItem() {
    selectedId = null;
    $('item-form').reset();
    $('f-pass').type = 'password';
    $('toggle-pass').textContent = 'Show';
    $('detail-title').textContent = 'New login';
    showMessage($('item-msg'), '');
    highlightSelected();
  }

  function openItem(id) {
    api('GET', '/vault/' + id)
      .then(function (item) {
        selectedId = item.id;
        $('f-site').value = item.site;
        $('f-user').value = item.username;
        $('f-pass').value = item.password;
        $('f-pass').type = 'password';
        $('toggle-pass').textContent = 'Show';
        $('detail-title').textContent = item.site;
        showMessage($('item-msg'), '');
        highlightSelected();
      })
      .catch(function (err) {
        onError(err, $('item-msg'));
      });
  }

  $('item-form').addEventListener('submit', function (event) {
    event.preventDefault();
    var payload = {
      site: $('f-site').value,
      username: $('f-user').value,
      password: $('f-pass').value
    };
    var request = selectedId ? api('PUT', '/vault/' + selectedId, payload) : api('POST', '/vault', payload);
    request
      .then(function (result) {
        selectedId = selectedId || result.id;
        $('detail-title').textContent = payload.site.trim();
        showMessage($('item-msg'), 'Saved.', true);
        return loadList();
      })
      .catch(function (err) {
        onError(err, $('item-msg'));
      });
  });

  $('toggle-pass').addEventListener('click', function () {
    var hidden = $('f-pass').type === 'password';
    $('f-pass').type = hidden ? 'text' : 'password';
    $('toggle-pass').textContent = hidden ? 'Hide' : 'Show';
  });

  $('gen-btn').addEventListener('click', function () {
    $('f-pass').value = generatePassword(20, ['lower', 'upper', 'digits', 'symbols']);
    $('f-pass').type = 'text';
    $('toggle-pass').textContent = 'Hide';
    showMessage($('item-msg'), 'New password filled in. Press Save to keep it.', true);
  });

  $('check-btn').addEventListener('click', function () {
    if (!selectedId) {
      showMessage($('item-msg'), 'Save this login first, then check it.', false);
      return;
    }
    showMessage($('item-msg'), 'Checking the saved password...', true);
    api('POST', '/vault/' + selectedId + '/breach-check')
      .then(function (result) {
        if (result.count > 0) {
          showMessage($('item-msg'), 'Found in known breaches. Change this password.', false);
        } else {
          showMessage($('item-msg'), 'Not found in known breaches.', true);
        }
        return loadList();
      })
      .catch(function (err) {
        onError(err, $('item-msg'));
      });
  });

  $('delete-btn').addEventListener('click', function () {
    if (!selectedId || !window.confirm('Delete this login? This cannot be undone.')) {
      return;
    }
    api('DELETE', '/vault/' + selectedId)
      .then(function () {
        newItem();
        return loadList();
      })
      .catch(function (err) {
        onError(err, $('item-msg'));
      });
  });

  $('add-btn').addEventListener('click', function () {
    newItem();
    $('f-site').focus();
  });

  $('search').addEventListener('input', function () {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadList, 250);
  });

  function runGenerator() {
    var kinds = ['lower', 'upper', 'digits', 'symbols'].filter(function (kind) {
      return $('g-' + kind).checked;
    });
    if (!kinds.length) {
      showMessage($('g-msg'), 'Choose at least one type of character.', false);
      return;
    }
    var length = Math.min(64, Math.max(8, parseInt($('g-len').value, 10) || 20));
    $('g-len').value = length;
    $('g-out').value = generatePassword(length, kinds);
    showMessage($('g-msg'), '');
  }

  $('g-btn').addEventListener('click', runGenerator);

  $('g-copy').addEventListener('click', function () {
    if (!$('g-out').value) {
      runGenerator();
    }
    $('g-out').select();
    var copied = false;
    try {
      copied = document.execCommand('copy');
    } catch (e) {
      copied = false;
    }
    showMessage($('g-msg'), copied ? 'Copied.' : 'Press Ctrl+C to copy the selected text.', copied);
  });

  function loadActivity() {
    api('GET', '/activity')
      .then(function (result) {
        var list = $('activity-list');
        list.textContent = '';
        if (!result.events.length) {
          list.appendChild(make('li', '', 'Nothing yet.'));
        }
        result.events.forEach(function (event) {
          list.appendChild(make('li', '', new Date(event.at).toLocaleString() + '  ' + event.text));
        });
      })
      .catch(onError);
  }

  function loadMfaStatus() {
    return api('GET', '/auth/me')
      .then(function (me) {
        $('mfa-status').textContent = me.mfaEnabled
          ? 'Two-step login is on for ' + me.username + '.'
          : 'Two-step login is off. Turn it on to require a code from your phone at login.';
        $('mfa-start').hidden = me.mfaEnabled;
        $('mfa-setup').hidden = true;
      })
      .catch(onError);
  }

  $('mfa-start').addEventListener('click', function () {
    api('POST', '/auth/mfa/setup')
      .then(function (result) {
        $('mfa-secret').value = result.secret;
        $('mfa-setup').hidden = false;
        $('mfa-start').hidden = true;
        $('mfa-code').focus();
      })
      .catch(function (err) {
        onError(err, $('mfa-msg'));
      });
  });

  $('mfa-confirm').addEventListener('click', function () {
    api('POST', '/auth/mfa/enable', { code: $('mfa-code').value.trim() })
      .then(function () {
        $('mfa-code').value = '';
        showMessage($('mfa-msg'), 'Two-step login is now on.', true);
        return loadMfaStatus();
      })
      .catch(function (err) {
        onError(err, $('mfa-msg'));
      });
  });

  function showView() {
    var name = location.hash.slice(1);
    if (VIEWS.indexOf(name) === -1) {
      name = 'vault';
    }
    Array.prototype.forEach.call(document.querySelectorAll('[data-view]'), function (node) {
      node.hidden = node.dataset.view !== name;
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-tab]'), function (tab) {
      if (tab.dataset.tab === name) {
        tab.setAttribute('aria-current', 'page');
      } else {
        tab.removeAttribute('aria-current');
      }
    });
    $('tools').hidden = name !== 'vault';
    if (name === 'activity') {
      loadActivity();
    }
    if (name === 'security') {
      showMessage($('mfa-msg'), '');
      loadMfaStatus();
    }
  }

  $('logout').addEventListener('click', function (event) {
    event.preventDefault();
    api('POST', '/auth/logout')
      .catch(function () {})
      .then(function () {
        location.href = 'login.html';
      });
  });

  window.addEventListener('hashchange', showView);

  api('GET', '/auth/me')
    .then(function () {
      showView();
      return loadList();
    })
    .catch(onError);
})();