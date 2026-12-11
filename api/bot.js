
import * as cheerio from "cheerio";
import JSZip from "jszip";
import ipaddr from "ipaddr.js";
import dns from "node:dns";
import net from "node:net";
import crypto from "node:crypto";
import { Agent, fetch } from "undici";

const TOKEN = process.env.BOT_TOKEN;
const SECRET = process.env.WEBHOOK_SECRET;

const TG = `https://api.telegram.org/bot${TOKEN}`;

const CONFIG = {
  MAX_PAGES: 10,
  MAX_FILES: 50,
  MAX_FILE_SIZE: 3 * 1024 * 1024,
  MAX_TOTAL_SIZE: 20 * 1024 * 1024,
  MAX_ZIP_SIZE: 25 * 1024 * 1024,
  TIMEOUT: 5000,
  MAX_REDIRECTS: 3,
  MAX_DURATION: 38000
};

// Public resource extensions
const EXTENSIONS = new Set([
  ".html", ".htm",
  ".css",
  ".js", ".mjs", ".cjs",
  ".ts",
  ".json",
  ".xml",
  ".txt", ".md",
  ".py",
  ".php",
  ".map",
  ".yaml", ".yml",
  ".toml", ".csv",
  ".svg", ".png", ".jpg", ".jpeg",
  ".gif", ".webp", ".ico",
  ".woff", ".woff2", ".ttf", ".otf", ".eot",
  ".mp3", ".mp4", ".webm",
  ".pdf"
]);

function getExtension(url) {
  const pathname = new URL(url).pathname.toLowerCase();
  const match = pathname.match(/\.([a-z0-9]{1,8})$/);
  return match ? "." + match[1] : "";
}

function safeIP(address) {
  try {
    let parsed = ipaddr.parse(address);

    if (
      parsed.kind() === "ipv6" &&
      parsed.isIPv4MappedAddress()
    ) {
      parsed = parsed.toIPv4Address();
    }

    return parsed.range() === "unicast";
  } catch {
    return false;
  }
}

function safeLookup(host, options, callback) {
  dns.lookup(
    host,
    { all: true, verbatim: true },
    (error, addresses) => {
      if (error) return callback(error);

      if (
        !addresses.length ||
        addresses.some(x => !safeIP(x.address))
      ) {
        return callback(
          new Error("Restricted network address")
        );
      }

      if (options.all) {
        return callback(null, addresses);
      }

      callback(
        null,
        addresses[0].address,
        addresses[0].family
      );
    }
  );
}

function validateURL(value, origin) {
  const url = new URL(value);

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Unsupported URL protocol");
  }

  if (url.username || url.password) {
    throw new Error("URL credentials are not allowed");
  }

  const host = url.hostname.toLowerCase();

  if (
    net.isIP(host) ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new Error("Restricted hostname");
  }

  if (url.port && !["80", "443"].includes(url.port)) {
    throw new Error("Restricted port");
  }

  if (origin && url.origin !== origin) {
    throw new Error("External domain blocked");
  }

  url.hash = "";

  return url;
}

async function fetchPublic(value, origin, limit) {
  let url = validateURL(value, origin);

  for (let i = 0; i <= CONFIG.MAX_REDIRECTS; i++) {
    const agent = new Agent({
      connect: {
        lookup: safeLookup
      }
    });

    try {
      const response = await fetch(url, {
        dispatcher: agent,
        redirect: "manual",
        signal: AbortSignal.timeout(CONFIG.TIMEOUT),
        headers: {
          "User-Agent": "SharksDownloaderBot/2.0",
          "Accept": "*/*"
        }
      });

      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");

        await response.body?.cancel();

        if (!location || i === CONFIG.MAX_REDIRECTS) {
          throw new Error("Redirect limit reached");
        }

        url = validateURL(
          new URL(location, url).href,
          origin
        );

        continue;
      }

      if (!response.ok) {
        await response.body?.cancel();
        throw new Error(`HTTP ${response.status}`);
      }

      const type = (
        response.headers.get("content-type") || ""
      ).toLowerCase();

      const length = Number(
        response.headers.get("content-length") || 0
      );

      if (length > limit) {
        await response.body?.cancel();
        throw new Error("File too large");
      }

      const reader = response.body.getReader();
      const chunks = [];
      let size = 0;

      while (true) {
        const { done, value } = await reader.read();

        if (done) break;

        size += value.length;

        if (size > limit) {
          await reader.cancel();
          throw new Error("File size exceeded");
        }

        chunks.push(Buffer.from(value));
      }

      return {
        buffer: Buffer.concat(chunks),
        type,
        url
      };

    } finally {
      await agent.close();
    }
  }

  throw new Error("Download failed");
}

function allowedType(type, url) {
  const ext = getExtension(url);

  if (!EXTENSIONS.has(ext)) return false;

  const mime = type.toLowerCase();

  if (
    mime.includes("text/html") ||
    mime.includes("text/css") ||
    mime.includes("javascript") ||
    mime.includes("json") ||
    mime.includes("xml") ||
    mime.includes("text/plain") ||
    mime.includes("text/x-python") ||
    mime.includes("image/") ||
    mime.includes("font/") ||
    mime.includes("audio/") ||
    mime.includes("video/") ||
    mime.includes("application/pdf") ||
    mime.includes("application/wasm") ||
    mime.includes("application/octet-stream")
  ) {
    return true;
  }

  return false;
}

function isHTML(type) {
  return type.includes("text/html");
}

function cleanPath(path) {
  return path
    .split("/")
    .filter(Boolean)
    .map(part =>
      part
        .replace(/[<>:"\\|?*\x00-\x1f]/g, "_")
        .replace(/\.\./g, "_")
        .slice(0, 100)
    )
    .join("/");
}

function filePath(url, type) {
  const parsed = new URL(url);

  let path = decodeURIComponent(parsed.pathname);

  if (path.endsWith("/")) {
    path += "index.html";
  }

  if (!path.includes(".")) {
    const ext = type.includes("text/html") ? ".html" : ".bin";
    path += ext;
  }

  if (parsed.search) {
    const hash = crypto
      .createHash("sha1")
      .update(parsed.search)
      .digest("hex")
      .slice(0, 7);

    const dot = path.lastIndexOf(".");

    path =
      path.slice(0, dot) +
      "_" + hash +
      path.slice(dot);
  }

  return cleanPath(path);
}

function extractCSS(css, base, origin) {
  const results = new Set();

  const regex = /url\(\s*['"]?([^'")]+)['"]?\s*\)/gi;

  let match;

  while ((match = regex.exec(css))) {
    try {
      const url = validateURL(
        new URL(match[1], base).href,
        origin
      );

      if (EXTENSIONS.has(getExtension(url.href))) {
        results.add(url.href);
      }
    } catch {}
  }

  return [...results];
}

function getLinks($, base, origin) {
  const pages = new Set();
  const assets = new Set();

  function add(value, isPage = false) {
    if (!value) return;

    try {
      const url = validateURL(
        new URL(value, base).href,
        origin
      );

      const href = url.href;

      if (isPage) {
        if (!EXTENSIONS.has(getExtension(href))) {
          pages.add(href);
        } else {
          assets.add(href);
        }
      } else {
        assets.add(href);
      }
    } catch {}
  }

  $("a[href], area[href]").each((_, el) => {
    add($(el).attr("href"), true);
  });

  $(
    "script[src], img[src], source[src], video[poster]," +
    "audio[src], iframe[src], link[href]"
  ).each((_, el) => {
    const node = $(el);

    add(
      node.attr("src") ||
      node.attr("poster") ||
      node.attr("href")
    );
  });

  $("[srcset]").each((_, el) => {
    const value = $(el).attr("srcset") || "";

    value.split(",").forEach(item => {
      add(item.trim().split(/\s+/)[0]);
    });
  });

  $("style, [style]").each((_, el) => {
    const css =
      $(el).attr("style") ||
      $(el).html() ||
      "";

    extractCSS(css, base, origin)
      .forEach(url => assets.add(url));
  });

  return {
    pages: [...pages],
    assets: [...assets]
  };
}

async function archiveWebsite(input) {
  const start = validateURL(input);
  const origin = start.origin;

  const started = Date.now();

  const pages = [start.href];
  const visited = new Set();
  const assets = new Set();
  const processedAssets = new Set();
  const files = new Map();

  let total = 0;
  let skipped = 0;

  function expired() {
    return Date.now() - started > CONFIG.MAX_DURATION;
  }

  function save(path, buffer) {
    if (files.size >= CONFIG.MAX_FILES) return false;

    if (total + buffer.length > CONFIG.MAX_TOTAL_SIZE) {
      return false;
    }

    if (files.has(path)) return true;

    files.set(path, buffer);
    total += buffer.length;

    return true;
  }

  // 1. Collect HTML pages.
  while (
    pages.length &&
    visited.size < CONFIG.MAX_PAGES &&
    !expired()
  ) {
    const current = pages.shift();

    if (visited.has(current)) continue;

    visited.add(current);

    try {
      const result = await fetchPublic(
        current,
        origin,
        CONFIG.MAX_FILE_SIZE
      );

      if (!isHTML(result.type)) {
        skipped++;
        continue;
      }

      const $ = cheerio.load(
        result.buffer.toString("utf8")
      );

      const path = filePath(current, result.type);

      if (!save(path, result.buffer)) {
        skipped++;
        continue;
      }

      const found = getLinks($, current, origin);

      for (const page of found.pages) {
        if (
          visited.size + pages.length < CONFIG.MAX_PAGES &&
          !visited.has(page)
        ) {
          pages.push(page);
        }
      }

      found.assets.forEach(x => assets.add(x));

    } catch {
      skipped++;
    }
  }

  // 2. Collect linked files and CSS resources.
  const queue = [...assets];

  while (
    queue.length &&
    files.size < CONFIG.MAX_FILES &&
    !expired()
  ) {
    const asset = queue.shift();

    if (processedAssets.has(asset)) continue;

    processedAssets.add(asset);

    try {
      if (!EXTENSIONS.has(getExtension(asset))) {
        skipped++;
        continue;
      }

      const result = await fetchPublic(
        asset,
        origin,
        CONFIG.MAX_FILE_SIZE
      );

      if (!allowedType(result.type, asset)) {
        skipped++;
        continue;
      }

      const path = filePath(asset, result.type);

      if (!save(path, result.buffer)) {
        skipped++;
        continue;
      }

      // Find resources inside CSS files.
      if (result.type.includes("text/css")) {
        const css = result.buffer.toString("utf8");

        const nested = extractCSS(
          css,
          asset,
          origin
        );

        for (const item of nested) {
          if (!processedAssets.has(item)) {
            queue.push(item);
          }
        }
      }

    } catch {
      skipped++;
    }
  }

  if (!files.size) {
    throw new Error(
      "No publicly accessible source files found."
    );
  }

  // 3. Build ZIP archive.
  const zip = new JSZip();

  for (const [path, buffer] of files) {
    zip.file(path, buffer);
  }

  zip.file(
    "SHARKS-REPORT.txt",
    [
      "SHARKS DOWNLOADER",
      "Website Resource Archive",
      "",
      `Website: ${origin}`,
      `Pages collected: ${visited.size}`,
      `Files collected: ${files.size}`,
      `Total size: ${(total / 1024 / 1024).toFixed(2)} MB`,
      `Skipped: ${skipped}`,
      "",
      "Only publicly accessible linked resources were collected.",
      "Server-side source code is not extracted.",
      "Some dynamic resources may not be included."
    ].join("\n")
  );

  const output = await zip.generateAsync({
    type: "nodebuffer",
    compression: "DEFLATE",
    compressionOptions: { level: 5 }
  });

  if (output.length > CONFIG.MAX_ZIP_SIZE) {
    throw new Error("ZIP exceeds the allowed size.");
  }

  return {
    buffer: output,
    pages: visited.size,
    files: files.size,
    skipped,
    size: output.length
  };
}

// Telegram API
async function telegram(method, body) {
  const response = await fetch(`${TG}/${method}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000)
  });

  const result = await response.json();

  if (!result.ok) {
    throw new Error(
      result.description || "Telegram API error"
    );
  }

  return result.result;
}

async function sendMessage(chatId, text) {
  return telegram("sendMessage", {
    chat_id: chatId,
    text
  });
}

async function sendArchive(chatId, result) {
  const form = new FormData();

  form.append("chat_id", String(chatId));

  form.append(
    "document",
    new Blob([result.buffer], {
      type: "application/zip"
    }),
    "SHARKS-Website-Archive.zip"
  );

  form.append(
    "caption",
    [
      "Website archive completed.",
      "",
      `Pages: ${result.pages}`,
      `Files: ${result.files}`,
      `Skipped: ${result.skipped}`,
      `ZIP: ${(result.size / 1024 / 1024).toFixed(2)} MB`,
      "",
      "Powered by SHARKS"
    ].join("\n")
  );

  const response = await fetch(
    `${TG}/sendDocument`,
    {
      method: "POST",
      body: form,
      signal: AbortSignal.timeout(45000)
    }
  );

  const data = await response.json();

  if (!data.ok) {
    throw new Error(
      data.description || "Telegram upload failed"
    );
  }
}

function extractURL(text) {
  const match = text.match(
    /https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/i
  );

  if (!match) return null;

  let url = match[0].replace(/[),.!?]+$/, "");

  if (url.startsWith("www.")) {
    url = "https://" + url;
  }

  return url;
}

// Vercel handler
export default async function handler(req, res) {
  if (req.method === "GET") {
    return res.status(200).json({
      status: "online",
      bot: "SharksDownloaderBot",
      version: "2.0.0"
    });
  }

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  if (!TOKEN || !SECRET) {
    return res.status(500).json({
      error: "Missing environment variables"
    });
  }

  const receivedSecret =
    req.headers["x-telegram-bot-api-secret-token"];

  if (receivedSecret !== SECRET) {
    return res.status(403).json({
      error: "Unauthorized"
    });
  }

  const msg = req.body?.message;
  const chatId = msg?.chat?.id;
  const text = msg?.text || "";

  if (!chatId) {
    return res.status(200).json({ ok: true });
  }

  try {
    if (text === "/start") {
      await sendMessage(
        chatId,
        [
          "Welcome to SHARKS DOWNLOADER.",
          "",
          "Send a public website URL to archive its linked resources.",
          "",
          "Supported formats:",
          "HTML, CSS, JS, JSON, XML, TXT, MD, Python and more.",
          "",
          "Only publicly accessible resources are collected.",
          "",
          "Use /help for instructions."
        ].join("\n")
      );

      return res.status(200).json({ ok: true });
    }

    if (text === "/help") {
      await sendMessage(
        chatId,
        [
          "How to use SHARKS DOWNLOADER:",
          "",
          "1. Send a public website URL.",
          "2. Wait while resources are collected.",
          "3. Receive a ZIP archive.",
          "",
          `Maximum pages: ${CONFIG.MAX_PAGES}`,
          `Maximum files: ${CONFIG.MAX_FILES}`,
          "Maximum file size: 3 MB",
          "Maximum total resources: 20 MB",
          "",
          "Private server files and hidden source code are not accessible."
        ].join("\n")
      );

      return res.status(200).json({ ok: true });
    }

    const url = extractURL(text);

    if (!url) {
      await sendMessage(
        chatId,
        "Please send a valid public website URL."
      );

      return res.status(200).json({ ok: true });
    }

    await sendMessage(
      chatId,
      "Your website archive is being prepared. Please wait..."
    );

    try {
      const result = await archiveWebsite(url);

      await sendArchive(chatId, result);

    } catch (error) {
      console.error("Archive error:", error.message);

      await sendMessage(
        chatId,
        "Unable to archive this website.\n\n" +
        error.message
      );
    }

    return res.status(200).json({ ok: true });

  } catch (error) {
    console.error("Bot error:", error.message);

    return res.status(200).json({ ok: true });
  }
}
