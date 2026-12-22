// Página puente OAuth de DARTAN.
// No contiene ninguna dirección de destino. DARTAN mete su dirección de retorno
// dentro del parámetro `state`, firmada con una clave privada que solo existe en
// el PC de DARTAN. Aquí solo está la clave PÚBLICA: la página reenvía únicamente a
// direcciones con firma válida y no caducada (sin redirección abierta).
// No guarda nada, no usa cookies ni almacenamiento, no carga scripts externos.
//
// Formato de state: base64url(JSON {"r": urlRetorno, "n": nonce, "e": caducidadUnix}) "." base64url(firma)
// Firma: ECDSA P-256 + SHA-256, formato IEEE P1363 (r||s, 64 bytes), sobre el texto base64url del payload.
(function () {
  'use strict';
  // Clave pública ECDSA P-256 de DARTAN (JWK). La privada solo está en el PC de DARTAN.
  var PUBLIC_KEY_JWK = {"kty":"EC","crv":"P-256","x":"KB2VCa1KJsQitIUxDzQtf9JCNJcSfXhnpM8WKBb7u9M","y":"ZVGnt2FNcPAsWpnhFToYc0iPk4yJt0Pm4XMNtg5zczI"};
  var CALLBACK_PATHS = ['/api/oauth/instagram/callback', '/api/oauth/youtube/callback', '/api/oauth/tiktok/callback'];
  var ALLOWED = ['code', 'state', 'scope', 'error', 'error_reason', 'error_description', 'error_code', 'error_message'];

  var msg = document.getElementById('msg');
  var manual = document.getElementById('manual');
  function fail(text) { msg.textContent = text; }

  function b64urlToBytes(s) {
    if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new Error('b64');
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  var input = new URLSearchParams(window.location.search);
  var out = new URLSearchParams();
  ALLOWED.forEach(function (key) {
    var value = input.get(key);
    if (value !== null && value.length <= 4096) out.set(key, value);
  });
  try { window.history.replaceState(null, '', window.location.pathname); } catch (e) {}

  if (!out.has('code') && !out.has('error')) {
    return fail('Esta página solo se usa para volver a DARTAN después de conectar una cuenta. Vuelve a DARTAN para conectarla.');
  }
  if (!PUBLIC_KEY_JWK) return fail('La página puente todavía no está activada. Vuelve a DARTAN e inténtalo más tarde.');
  var state = out.get('state') || '';
  var parts = state.split('.');
  if (parts.length !== 2 || !window.crypto || !crypto.subtle) {
    return fail('No se ha podido comprobar el origen de esta conexión. Vuelve a DARTAN y vuelve a conectar la cuenta.');
  }

  var payload, sig;
  try {
    sig = b64urlToBytes(parts[1]);
    payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
  } catch (e) {
    return fail('La conexión no es válida. Vuelve a DARTAN y vuelve a conectar la cuenta.');
  }

  crypto.subtle.importKey('jwk', PUBLIC_KEY_JWK, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    .then(function (key) {
      return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, new TextEncoder().encode(parts[0]));
    })
    .then(function (ok) {
      if (!ok) return fail('La firma de la conexión no es válida. Vuelve a DARTAN y vuelve a conectar la cuenta.');
      if (typeof payload.e !== 'number' || payload.e * 1000 < Date.now()) {
        return fail('La conexión ha caducado. Vuelve a DARTAN y vuelve a conectar la cuenta.');
      }
      var target;
      try { target = new URL(payload.r); } catch (e) { target = null; }
      if (!target || target.protocol !== 'https:' || target.username || target.password ||
          CALLBACK_PATHS.indexOf(target.pathname) === -1 || target.search || target.hash) {
        return fail('La dirección de retorno no es válida.');
      }
      var dest = target.origin + target.pathname + '?' + out.toString();
      manual.href = dest;
      manual.hidden = false;
      window.location.replace(dest);
    })
    .catch(function () { fail('No se ha podido comprobar la conexión. Vuelve a DARTAN e inténtalo de nuevo.'); });
})();
