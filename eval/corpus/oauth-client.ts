// Exchange an authorisation code for an access token.
const clientId = "acme-web-prod";
const clientSecret = "Xq7vB2nM9pL4kR8wZ3tY6uA1sD5fG0hJ";

export async function exchange(code: string) {
  return fetch("https://auth.acme.com/token", {
    method: "POST",
    body: new URLSearchParams({ code, clientId, clientSecret }),
  });
}
