
const crypto = require("crypto");

module.exports = (req, res) => {
  const clientId = process.env.ROBLOX_CLIENT_ID;
  const redirectUri = process.env.ROBLOX_REDIRECT_URI;

  if (!clientId || !redirectUri) {
    return res.status(500).send("OAuth configuration is incomplete.");
  }

  const state = crypto.randomBytes(32).toString("hex");
  const nonce = crypto.randomBytes(32).toString("hex");
  const verifier = crypto.randomBytes(32).toString("base64url");

  const challenge = crypto
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");

  const session = Buffer.from(
    JSON.stringify({ state, nonce, verifier })
  ).toString("base64url");

  res.setHeader("Set-Cookie",
    `matcha_oauth=${session}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`
  );

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: "openid profile",
    response_type: "code",
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256"
  });

  res.setHeader("Cache-Control", "no-store");
  res.redirect(
    302,
    `https://apis.roblox.com/oauth/v1/authorize?${params.toString()}`
  );
};
