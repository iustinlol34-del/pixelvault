```javascript
const crypto = require("crypto");

module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const secret = process.env.ROBLOX_CLIENT_SECRET;

  if (!secret) {
    return res.status(500).json({ error: "Server configuration error" });
  }

  const cookies = (req.headers.cookie || "").split(";");

  const userCookie = cookies
    .map(item => item.trim())
    .find(item => item.startsWith("matcha_user="));

  if (!userCookie) {
    return res.status(401).json({ connected: false });
  }

  try {
    const value = decodeURIComponent(
      userCookie.substring("matcha_user=".length)
    );

    const parts = value.split(".");

    if (parts.length !== 2) {
      return res.status(401).json({ connected: false });
    }

    const [payload, signature] = parts;

    const expected = crypto
      .createHmac("sha256", secret)
      .update(payload)
      .digest("base64url");

    const receivedBuffer = Buffer.from(signature);
    const expectedBuffer = Buffer.from(expected);

    if (
      receivedBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
    ) {
      return res.status(401).json({ connected: false });
    }

    const user = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (
      !user.userId ||
      !user.username ||
      !user.exp ||
      user.exp < Math.floor(Date.now() / 1000)
    ) {
      return res.status(401).json({ connected: false });
    }

    return res.status(200).json({
      connected: true,
      userId: user.userId,
      username: user.username
    });

  } catch {
    return res.status(401).json({ connected: false });
  }
};
```
