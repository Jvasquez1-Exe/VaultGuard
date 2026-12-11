function api(method, path, body) {
  var options = {
    method: method,
    credentials: 'same-origin',
    headers: { 'X-VG': '1' }
  };
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  return fetch('/api' + path, options).then(function (response) {
    return response.json().catch(function () {
      return {};
    }).then(function (data) {
      if (!response.ok) {
        var error = new Error(data.error || 'Something went wrong. Please try again.');
        error.status = response.status;
        throw error;
      }
      return data;
    });
  });
}
