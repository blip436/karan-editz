
const CATEGORIES = [
  "Video Editing",
  "Photo Editing",
  "AI Art",
  "Other Creations"
];

const COOKIE = "karan_admin_session";
const SESSION_SECONDS = 86400;

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function hex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  const x = new TextEncoder().encode(String(a));
  const y = new TextEncoder().encode(String(b));
  let diff = x.length ^ y.length;
  const length = Math.max(x.length, y.length);

  for (let i = 0; i < length; i++) {
    diff |= (x[i] || 0) ^ (y[i] || 0);
  }

  return diff === 0;
}

async function hmac(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(message)
  );
}

async function createSession(env) {
  const expiry = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  const signature = hex(
    await hmac(env.SESSION_SECRET, `admin:${expiry}`)
  );

  return `${expiry}.${signature}`;
}

async function isAuthenticated(request, env) {
  const cookies = request.headers.get("Cookie") || "";
  const match = cookies.match(
    /(?:^|;\s*)karan_admin_session=([^;]+)/
  );

  if (!match) return false;

  const parts = match[1].split(".");
  if (parts.length !== 2) return false;

  const expiry = Number(parts[0]);
  const signature = parts[1];
  const now = Math.floor(Date.now() / 1000);

  if (!Number.isSafeInteger(expiry) ||
      expiry <= now ||
      expiry > now + SESSION_SECONDS + 60) {
    return false;
  }

  const expected = hex(
    await hmac(env.SESSION_SECRET, `admin:${expiry}`)
  );

  return safeEqual(signature, expected);
}

function cookie(value, age) {
  return `${COOKIE}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;
}

async function cloudinarySignature(params, secret) {
  const message = Object.keys(params)
    .sort()
    .map(key => `${key}=${params[key]}`)
    .join("&");

  const data = new TextEncoder().encode(message + secret);

  return hex(
    await crypto.subtle.digest("SHA-1", data)
  );
}

function validOrigin(request) {
  const origin = request.headers.get("Origin");

  if (!origin) return true;

  return origin === new URL(request.url).origin;
}

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (!env.ADMIN_PASSWORD ||
      !env.SESSION_SECRET ||
      !env.CLOUDINARY_API_SECRET ||
      !env.CLOUDINARY_API_KEY ||
      !env.CLOUDINARY_CLOUD_NAME ||
      !env.DB ||
      !env.ASSETS) {
    return json({ error: "Server configuration incomplete" }, 503);
  }

  if (path === "/api/health" && method === "GET") {
    return json({
      status: "ok",
      project: "Karan Editz"
    });
  }

  if (["POST", "DELETE"].includes(method) &&
      !validOrigin(request)) {
    return json({ error: "Invalid request origin" }, 403);
  }

  if (path === "/api/login" && method === "POST") {
    const body = await request.json().catch(() => ({}));
    const password = String(body.password || "");

    if (!safeEqual(password, env.ADMIN_PASSWORD)) {
      return json({ error: "Incorrect password" }, 401);
    }

    const token = await createSession(env);

    return json(
      { success: true },
      200,
      { "Set-Cookie": cookie(token, SESSION_SECONDS) }
    );
  }

  if (path === "/api/session" && method === "GET") {
    if (await isAuthenticated(request, env)) {
      return json({ authenticated: true });
    }

    return json({ authenticated: false }, 401);
  }

  if (path === "/api/logout" && method === "POST") {
    return json(
      { success: true },
      200,
      { "Set-Cookie": cookie("", 0) }
    );
  }

  if (path === "/api/gallery" && method === "GET") {
    const result = await env.DB.prepare(
      `SELECT id, title, category, media_url,
       media_type, created_at
       FROM gallery ORDER BY id DESC`
    ).all();

    return json({ projects: result.results });
  }

  if (path === "/api/upload-signature" && method === "POST") {
    if (!(await isAuthenticated(request, env))) {
      return json({ error: "Unauthorized" }, 401);
    }

    const body = await request.json().catch(() => ({}));
    const category = String(body.category || "");

    if (!CATEGORIES.includes(category)) {
      return json({ error: "Invalid category" }, 400);
    }

    const timestamp = Math.floor(Date.now() / 1000);

    const params = {
      folder: "karan-editz",
      timestamp
    };

    const signature = await cloudinarySignature(
      params,
      env.CLOUDINARY_API_SECRET
    );

    return json({
      cloud_name: env.CLOUDINARY_CLOUD_NAME,
      api_key: env.CLOUDINARY_API_KEY,
      timestamp,
      folder: params.folder,
      signature
    });
  }

  if (path === "/api/gallery" && method === "POST") {
    if (!(await isAuthenticated(request, env))) {
      return json({ error: "Unauthorized" }, 401);
    }

    const body = await request.json().catch(() => ({}));

    const title = String(body.title || "").trim();
    const category = String(body.category || "");
    const mediaUrl = String(body.media_url || "");
    const mediaType = String(body.media_type || "");
    const publicId = String(body.public_id || "");

    if (!title || title.length > 100 ||
        !CATEGORIES.includes(category) ||
        !["image", "video"].includes(mediaType) ||
        !publicId || publicId.length > 500) {
      return json({ error: "Invalid project details" }, 400);
    }

    let parsed;

    try {
      parsed = new URL(mediaUrl);
    } catch {
      return json({ error: "Invalid media URL" }, 400);
    }

    if (parsed.protocol !== "https:" ||
        parsed.hostname !== "res.cloudinary.com") {
      return json({ error: "Invalid media URL" }, 400);
    }

    const result = await env.DB.prepare(
      `INSERT INTO gallery
       (title, category, media_url, media_type, public_id)
       VALUES (?, ?, ?, ?, ?)`
    ).bind(
      title,
      category,
      mediaUrl,
      mediaType,
      publicId
    ).run();

    return json({
      success: true,
      id: result.meta.last_row_id
    });
  }

  if (path === "/api/gallery" && method === "DELETE") {
    if (!(await isAuthenticated(request, env))) {
      return json({ error: "Unauthorized" }, 401);
    }

    const body = await request.json().catch(() => ({}));
    const id = Number(body.id);

    if (!Number.isSafeInteger(id) || id < 1) {
      return json({ error: "Invalid project ID" }, 400);
    }

    const project = await env.DB.prepare(
      `SELECT public_id, media_type
       FROM gallery WHERE id = ?`
    ).bind(id).first();

    if (!project) {
      return json({ error: "Project not found" }, 404);
    }

    const timestamp = Math.floor(Date.now() / 1000);

    const params = {
      public_id: project.public_id,
      timestamp
    };

    const signature = await cloudinarySignature(
      params,
      env.CLOUDINARY_API_SECRET
    );

    const cloudResponse = await fetch(
      `https://api.cloudinary.com/v1_1/${env.CLOUDINARY_CLOUD_NAME}/${project.media_type}/destroy`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          ...params,
          api_key: env.CLOUDINARY_API_KEY,
          signature
        })
      }
    );

    const cloudResult = await cloudResponse.json();

    if (!cloudResponse.ok ||
        !["ok", "not found"].includes(cloudResult.result)) {
      return json({ error: "Cloudinary deletion failed" }, 502);
    }

    await env.DB.prepare(
      "DELETE FROM gallery WHERE id = ?"
    ).bind(id).run();

    return json({ success: true });
  }

  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      console.error("Worker error:", error);
      return json({ error: "Internal server error" }, 500);
    }
  }
};
