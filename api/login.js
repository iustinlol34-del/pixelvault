
const crypto = require("crypto");

module.exports = (req, res) => {
  const clientId = process.env.ROBLOX_CLIENT_ID;
  const clientSecret = process.env.ROBLOX_CLIENT_SECRET;
  const redirectUri = process.env.ROBLOX_REDIRECT_URI;

  if (!clientId || !clientSecret || !redirectUri) {
    return res.status(500).send("OAuth configuration is incomplete.");
  }

  const state = crypto.randomBytes(32).toString("hex");
  const verifier = crypto.randomBytes(32).toString("base64url");

  const challenge = crypto
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");

  const payload = Buffer.from(
    JSON.stringify({ state, verifier })
  ).toString("base64url");

  const signature = crypto
    .createHmac("sha256", clientSecret)
    .update(payload)
    .digest("base64url");

  res.setHeader(
    "Set-Cookie",
    `matcha_oauth=${payload}.${signature}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`
  );

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: "openid profile",
    response_type: "code",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256"
  });

  res.setHeader("Cache-Control", "no-store");

  return res.redirect(
    302,
    `https://apis.roblox.com/oauth/v1/authorize?${params}`
  );
};
