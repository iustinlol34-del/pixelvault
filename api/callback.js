
const crypto = require("crypto");

module.exports = async (req, res) => {
    const clientId = process.env.ROBLOX_CLIENT_ID;
    const clientSecret = process.env.ROBLOX_CLIENT_SECRET;
    const redirectUri = process.env.ROBLOX_REDIRECT_URI;

    const fail = (message) => {
        res.setHeader("Cache-Control", "no-store");
        return res.status(400).send(message);
    };

    if (req.method !== "GET") {
        return res.status(405).send("Method not allowed.");
    }

    if (!clientId || !clientSecret || !redirectUri) {
        return res.status(500).send("OAuth configuration is incomplete.");
    }

    const cookieHeader = req.headers.cookie || "";

    const cookie = cookieHeader
        .split(";")
        .map(item => item.trim())
        .find(item => item.startsWith("matcha_oauth="));

    if (req.query.error) {
        return fail("Roblox authorization was cancelled.");
    }

    const code = req.query.code;
    const state = req.query.state;

    if (
        !cookie ||
        typeof code !== "string" ||
        typeof state !== "string"
    ) {
        return fail("Missing OAuth information.");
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
            redirect_uri: redirectUri,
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
            return fail("Missing access token.");
        }

        const profileResponse = await fetch(
            "https://apis.roblox.com/oauth/v1/userinfo",
            {
                method: "GET",
                headers: {
                    Authorization: `Bearer ${tokens.access_token}`
                }
            }
        );

        if (!profileResponse.ok) {
            return fail("Could not retrieve Roblox profile.");
        }

        const user = await profileResponse.json();

        if (!user.sub || !user.preferred_username) {
            return fail("Roblox profile information is incomplete.");
        }

        const userPayload = Buffer.from(
            JSON.stringify({
                userId: String(user.sub),
                username: String(user.preferred_username),
                exp: Math.floor(Date.now() / 1000) + 604800
            })
        ).toString("base64url");

        const userSignature = crypto
            .createHmac("sha256", clientSecret)
            .update(userPayload)
            .digest("base64url");

        const userCookie = `${userPayload}.${userSignature}`;

        res.setHeader("Cache-Control", "no-store");

        res.setHeader("Set-Cookie", [
            "matcha_oauth=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
            `matcha_user=${userCookie}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
        ]);

        return res.redirect(302, "/?connected=1");

    } catch (error) {
        console.error("Roblox OAuth callback error:", error);
        return fail("An error occurred during authentication.");
    }
};
