
const crypto = require("crypto");

module.exports = async (req, res) => {
  const clientId = process.env.ROBLOX_CLIENT_ID;
  const clientSecret = process.env.ROBLOX_CLIENT_SECRET;

  const fail = (message) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    return res.status(400).send(message);
  };

  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed.");
  }

  if (!clientId || !clientSecret) {
    return res.status(500).send("OAuth configuration is incomplete.");
  }

  const cookieHeader = req.headers.cookie || "";
  const cookie = cookieHeader
    .split(";")
    .map(item => item.trim())
    .find(item => item.startsWith("matcha_oauth="));

  res.setHeader(
    "Set-Cookie",
    "matcha_oauth=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
  );

  if (req.query.error) {
    return fail("Roblox authorization was cancelled.");
  }

  const code = req.query.code;
  const state = req.query.state;

  if (!cookie || !code || !state) {
    return fail("Missing OAuth information. Please try again.");
  }

  try {
    const value = decodeURIComponent(
      cookie.substring("matcha_oauth=".length)
    );

    const parts = value.split(".");

    if (parts.length !== 2) {
      return fail("Invalid OAuth session.");
    }

    const [payload, signature] = parts;

    const expectedSignature = crypto
      .createHmac("sha256", clientSecret)
      .update(payload)
      .digest("base64url");

    const received = Buffer.from(signature);
    const expected = Buffer.from(expectedSignature);

    if (
      received.length !== expected.length ||
      !crypto.timingSafeEqual(received, expected)
    ) {
      return fail("Session verification failed.");
    }

    const session = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (
      session.state !== state ||
      typeof session.verifier !== "string"
    ) {
      return fail("OAuth state verification failed.");
    }

    const tokenBody = new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      grant_type: "authorization_code",
      code: code,
      code_verifier: session.verifier
    });

    const tokenResponse = await fetch(
      "https://apis.roblox.com/oauth/v1/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: tokenBody
      }
    );

    if (!tokenResponse.ok) {
      return fail("Roblox token exchange failed.");
    }

    const tokens = await tokenResponse.json();

    if (!tokens.access_token) {
      return fail("Roblox did not return an access token.");
    }

    const profileResponse = await fetch(
      "https://apis.roblox.com/oauth/v1/userinfo",
      {
        headers: {
          Authorization: `Bearer ${tokens.access_token}`
        }
      }
    );

    if (!profileResponse.ok) {
      return fail("Could not retrieve Roblox profile.");
    }

    const user = await profileResponse.json();

    if (!user.sub) {
      return fail("Roblox user ID was not returned.");
    }

    const username = String(
      user.preferred_username || "Roblox User"
    ).replace(/[&<>"']/g, "");

    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", "text/html; charset=utf-8");

    return res.status(200).send(`
      <!DOCTYPE html>
      <html>
      <head>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Matcha - Connected</title>
        <style>
          body {
            background: #090909;
            color: white;
            font-family: Arial, sans-serif;
            display: grid;
            place-items: center;
            min-height: 90vh;
          }
          .card {
            background: #151515;
            border: 1px solid #8b1717;
            border-radius: 14px;
            padding: 32px;
            text-align: center;
          }
          h1 { color: #e33; }
          a { color: #f66; }
        </style>
      </head>
      <body>
        <div class="card">
          <h1>Roblox Connected</h1>
          <p>Username: ${username}</p>
          <p>User ID: ${user.sub}</p>
          <a href="/">Return to Matcha</a>
        </div>
      </body>
      </html>
    `);

  } catch (error) {
    return fail("An error occurred during authentication.");
  }
};
