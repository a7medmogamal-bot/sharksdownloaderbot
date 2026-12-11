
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
  TIMEOUT: 4000,
  MAX_REDIRECTS: 3,
  MAX_DURATION: 38000
};

const EXTENSIONS = new Set([
  ".html", ".htm",
  ".css",
  ".js", ".mjs",
  ".json",
  ".xml",
  ".txt", ".md",
  ".py",
  ".png", ".jpg", ".jpeg",
  ".gif", ".webp", ".svg", ".ico",
  ".woff", ".woff2", ".ttf", ".otf",
  ".eot",
  ".mp3", ".mp4", ".webm",
  ".pdf"
]);

const CONTENT_TYPES = [
  "text/html",
  "text/css",
  "text/javascript",
  "application/javascript",
  "application/json",
  "application/xml",
  "text/xml",
  "text/plain",
  "image/",
  "font/",
  "audio/",
  "video/",
  "application/pdf",
  "application/wasm"
];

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
        addresses.some(item => !safeIP(item.address))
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
      connect: { lookup: safeLookup }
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

function extension(url, type = "") {
  const pathname = new URL(url).pathname.toLowerCase();

  const match = pathname.match(/\.([a-z0-9]{1,8})$/);

  if (match) return "." + match[1];

  if (type.includes("text/html")) return ".html";
  if (type.includes("text/css")) return ".css";
  if (type.includes("javascript")) return ".js";
  if (type.includes("json")) return ".json";
  if (type.includes("xml")) return ".xml";
  if (type.includes("text/plain")) return ".txt";
  if (type.includes("svg")) return ".svg";
  if (type.includes("png")) return ".png";
  if (type.includes("jpeg")) return ".jpg";

  return "";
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
    path += "index";
  }

  let ext = extension(url, type);

  if (!ext) {
    path += "_" + crypto
      .createHash("sha1")
      .update(url)
      .digest("hex")
      .slice(0, 8);
  }

  if (!path.includes(".")) {
    path += ext || ".bin";
  }

  const query = parsed.search
    ? "_" + crypto
        .createHash("sha1")
        .update(parsed.search)
        .digest("hex")
        .slice(0, 7)
    : "";

  if (query) {
    const dot = path.lastIndexOf(".");
    path = path.slice(0, dot) + query + path.slice(dot);
  }

  return cleanPath(path);
}

function allowedType(type, url) {
  if (!type) return false;

  if (
    type.includes("text/html") ||
    type.includes("text/css") ||
    type.includes("javascript") ||
    type.includes("json") ||
    type.includes("xml") ||
    type.includes("text/plain") ||
    type.includes("image/") ||
    type.includes("font/") ||
    type.includes("audio/") ||
    type.includes("video/") ||
    type.includes("application/pdf") ||
    type.includes("application/wasm")
  ) {
    return true;
  }

  return false;
}

function isHTML(type) {
  return type.includes("text/html");
}

function getLinks($, base, origin) {
  const links = new Set();
  const pages = new Set();

  function add(value, isPage = false) {
    if (!value) return;

    try {
      const url = validateURL(
        new URL(value, base).href,
        origin
      );

      if (isPage) {
        pages.add(url.href);
      } else {
        links.add(url.href);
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

    const regex = /url\(\s*['"]?([^'")]+)['"]?\s*\)/gi;

    let match;

    while ((match = regex.exec(css))) {
      add(match[1]);
    }
  });

  return {
    pages: [...pages],
    assets: [...links]
  };
}

function looksLikeResource(url) {
  const ext = extension(url);

  return EXTENSIONS.has(ext);
}

async function archiveWebsite(input) {
  const start = validateURL(input);
  const origin = start.origin;

  const started = Date.now();

  const pages = [start.href];
  const visited = new Set();
  const assets = new Set();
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

  // Collect linked HTML pages and resources.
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
          !visited.has(page) &&
          !looksLikeResource(page)
        ) {
          pages.push(page);
        }
      }

      for (const asset of found.assets) {
        assets.add(asset);
      }

    } catch {
      skipped++;
    }
  }

  // Download publicly linked resources.
  for (const asset of assets) {
    if (expired() || files.size >= CONFIG.MAX_FILES) break;

    try {
      if (!looksLikeResource(asset)) continue;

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
      }

      // Collect files referenced by CSS.
      if (result.type.includes("text/css")) {
        const css = result.buffer.toString("utf8");

        const regex = /url\(\s*['"]?([^'")]+)['"]?\s*\)/gi;

        let match;

        while ((match = regex.exec(css))) {
          try {
            const nested = validateURL(
              new URL(match[1], asset).href,
              origin
            );

            assets.add(nested.href);
          } catch {}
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

async function message(chatId, text) {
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
    /https?:\/\/[^\s<>"']+/i
  );

  if (!match) return null;

  return match[0].replace(/[),.!?]+$/, "");
}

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

  if (
    req.headers["x-telegram-bot-api-secret-token"] !== SECRET
  ) {
    return res.status(403).json({
      error: "Unauthorized"
    });
  }

  const update = req.body;
  const msg = update?.message;
  const chatId = msg?.chat?.id;
  const text = msg?.text || "";

  if (!chatId) {
    return res.status(200).json({ ok: true });
  }

  try {
    if (text === "/start") {
      await message(
        chatId,
        [
          "Welcome to SHARKS DOWNLOADER.",
          "",
          "Send a public website URL to archive its linked resources.",
          "",
          "Supported formats:",
          "HTML, CSS, JS, JSON, XML, TXT, MD, Python and more.",
          "",
          "The bot collects publicly accessible files only.",
          "",
          "Use /help for instructions."
        ].join("\n")
      );

      return res.status(200).json({ ok: true });
    }

    if (text === "/help") {
      await message(
        chatId,
        [
          "How to use SHARKS DOWNLOADER:",
          "",
          "1. Send a public website URL.",
          "2. Wait while the bot collects linked resources.",
          "3. Receive a ZIP archive.",
          "",
          "Maximum limits:",
          `Pages: ${CONFIG.MAX_PAGES}`,
          `Files: ${CONFIG.MAX_FILES}`,
          "File size: 3 MB",
          "Total resources: 20 MB",
          "",
          "Private server files and hidden source code are not accessible."
        ].join("\n")
      );

      return res.status(200).json({ ok: true });
    }

    const url = extractURL(text);

    if (!url) {
      await message(
        chatId,
        "Send a valid public website URL beginning with https:// or http://."
      );

      return res.status(200).json({ ok: true });
    }

    await message(
      chatId,
      "Your website archive is being prepared. Please wait..."
    );

    try {
      const result = await archiveWebsite(url);
      await sendArchive(chatId, result);

    } catch (error) {
      console.error("Archive error:", error.message);

      await message(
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
