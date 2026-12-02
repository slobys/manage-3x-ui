async function sealCard(model, values, heading) {
  const bytes = new TextEncoder();
  const encode = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const publicKey = await crypto.subtle.importKey("spki", Uint8Array.from(atob(model.key), c => c.charCodeAt(0)),
    {name: "RSA-OAEP", hash: "SHA-256"}, false, ["encrypt"]);
  const aes = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, true, ["encrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const raw = await crypto.subtle.exportKey("raw", aes);
  const wrapped = await crypto.subtle.encrypt({name: "RSA-OAEP"}, publicKey, raw);
  const encrypted = await crypto.subtle.encrypt({name: "AES-GCM", iv: nonce, additionalData: bytes.encode(model.id)},
    aes, bytes.encode(JSON.stringify(values)));
  return heading + " · " + model.id + "\nXUI1." + [wrapped, nonce, encrypted].map(encode).join(".");
}
