# dartan-oauth

Página puente para el inicio de sesión de Instagram, YouTube y TikTok de DARTAN.

Meta exige una URL de redirección HTTPS válida. Esta página (GitHub Pages) recibe la respuesta de Meta y la reenvía al callback de DARTAN. La página **no contiene ninguna dirección**: DARTAN envía su dirección de retorno dentro de `state`, firmada (ECDSA P-256) con una clave privada que solo está en el PC de DARTAN; aquí solo está la clave pública, así que solo se reenvía a direcciones firmadas y no caducadas. No guarda datos, no usa cookies ni almacenamiento, no carga recursos externos y no contiene secretos.

URL de redirección para Meta: `https://dartan-ai.github.io/dartan-oauth/`

Formato de `state`: `base64url(JSON{"r":url,"n":nonce,"e":unix}) + "." + base64url(firma P1363)`; la firma cubre el texto base64url del payload. `r` debe ser `https://<host>/api/oauth/{instagram|youtube|tiktok}/callback`.
