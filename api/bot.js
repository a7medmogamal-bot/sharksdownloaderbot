
import * as cheerio from "cheerio";
import ipaddr from "ipaddr.js";
import dns from "node:dns";
import net from "node:net";
import { Agent, fetch, FormData, File } from "undici";

const TOKEN = process.env.BOT_TOKEN;
const SECRET = process.env.WEBHOOK_SECRET;
const TG = `https://api.telegram.org/bot${TOKEN}`;

const CONFIG = {
  MAX_PAGES: 10,
  MAX_FILES: 30,
  MAX_FILE_SIZE: 3 * 1024 * 1024,
  MAX_TOTAL_SIZE: 15 * 1024 * 1024,
  TIMEOUT: 5000,
  MAX_REDIRECTS: 3,
  MAX_DURATION: 35000,
  MAX_SEND_TIME: 18000
};

const EXTENSIONS = new Set([
  ".html", ".htm", ".css",
  ".js", ".mjs", ".cjs", ".ts",
  ".json", ".xml", ".txt", ".md",
  ".py", ".php", ".map",
  ".yaml", ".yml", ".toml", ".csv",
  ".svg", ".png", ".jpg", ".jpeg",
  ".gif", ".webp", ".ico",
  ".woff", ".woff2", ".ttf", ".otf", ".eot",
  ".mp3", ".mp4", ".webm", ".pdf"
]);

function getExtension(value) {
  try {
    const path = new URL(value).pathname.toLowerCase();
    const match = path.match(/\.([a-z0-9]{1,8})$/);
    return match ? "." + match[1] : "";
  } catch {
    return "";
  }
}

function safeIP(address) {
  try {
    let ip = ipaddr.parse(address);

    if (ip.kind() === "ipv6" && ip.isIPv4MappedAddress()) {
      ip = ip.toIPv4Address();
    }

    return ip.range() === "unicast";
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
        return callback(new Error("Restricted IP"));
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
    throw new Error("Unsupported protocol");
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
          "User-Agent": "SharksDownloaderBot/3.0",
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

  return (
    mime.includes("text/") ||
    mime.includes("javascript") ||
    mime.includes("json") ||
    mime.includes("xml") ||
    mime.includes("image/") ||
    mime.includes("font/") ||
    mime.includes("audio/") ||
    mime.includes("video/") ||
    mime.includes("application/pdf") ||
    mime.includes("application/wasm") ||
    mime.includes("application/octet-stream")
  );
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

function filePath(value) {
  const url = new URL(value);
  let path = decodeURIComponent(url.pathname);

  if (!path || path.endsWith("/")) {
    path += "index.html";
  }

  if (url.search) {
    const hash = Buffer.from(url.search)
      .toString("base64url")
      .slice(0, 8);

    const dot = path.lastIndexOf(".");
    path = path.slice(0, dot) + "_" + hash + path.slice(dot);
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

  function add(value, page = false) {
    if (!value) return;

    try {
      const url = validateURL(
        new URL(value, base).href,
        origin
      );

      if (page && !EXTENSIONS.has(getExtension(url.href))) {
        pages.add(url.href);
      } else {
        assets.add(url.href);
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
    ($(el).attr("srcset") || "")
      .split(",")
      .forEach(item => add(item.trim().split(/\s+/)[0]));
  });

  $("style, [style]").each((_, el) => {
    const css = $(el).attr("style") || $(el).html() || "";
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
  const processed = new Set();
  const files = new Map();

  let total = 0;
  let skipped = 0;

  function expired() {
    return Date.now() - started > CONFIG.MAX_DURATION;
  }

  function save(url, result) {
    if (files.size >= CONFIG.MAX_FILES) return false;
    if (total + result.buffer.length > CONFIG.MAX_TOTAL_SIZE) return false;

    const name = filePath(url);

    if (files.has(name)) return true;

    files.set(name, {
      name,
      buffer: result.buffer,
      type: result.type
    });

    total += result.buffer.length;
    return true;
  }

  // Collect linked HTML pages.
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

      if (!result.type.includes("text/html")) {
        skipped++;
        continue;
      }

      const $ = cheerio.load(result.buffer.toString("utf8"));

      if (!save(current, result)) {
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

      found.assets.forEach(url => assets.add(url));

    } catch {
      skipped++;
    }
  }

  // Collect linked public files.
  const queue = [...assets];

  while (
    queue.length &&
    files.size < CONFIG.MAX_FILES &&
    !expired()
  ) {
    const asset = queue.shift();

    if (processed.has(asset)) continue;
    processed.add(asset);

    if (!EXTENSIONS.has(getExtension(asset))) continue;

    try {
      const result = await fetchPublic(
        asset,
        origin,
        CONFIG.MAX_FILE_SIZE
      );

      if (!allowedType(result.type, asset)) {
        skipped++;
        continue;
      }

      if (!save(asset, result)) {
        skipped++;
        continue;
      }

      if (result.type.includes("text/css")) {
        const css = result.buffer.toString("utf8");

        extractCSS(css, asset, origin).forEach(url => {
          if (!processed.has(url)) queue.push(url);
        });
      }

    } catch {
      skipped++;
    }
  }

  if (!files.size) {
    throw new Error("No publicly accessible files found.");
  }

  return {
    filesList: [...files.values()],
    pages: visited.size,
    files: files.size,
    skipped,
    size: total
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

  const data = await response.json();

  if (!data.ok) {
    throw new Error(data.description || "Telegram API error");
  }

  return data.result;
}

async function sendMessage(chatId, text) {
  return telegram("sendMessage", {
    chat_id: chatId,
    text
  });
}

// Send files individually.
async function sendArchive(chatId, result) {
  await sendMessage(
    chatId,
    [
      "Website collection completed.",
      "",
      `Pages: ${result.pages}`,
      `Files: ${result.files}`,
      `Skipped: ${result.skipped}`,
      "",
      "Sending files individually..."
    ].join("\n")
  );

  let sent = 0;
  let failed = 0;

  const started = Date.now();

  for (const file of result.filesList) {
    if (
      Date.now() - started > CONFIG.MAX_SEND_TIME
    ) {
      failed += result.filesList.length - sent - failed;
      break;
    }

    try {
      const form = new FormData();

      const document = new File(
        [file.buffer],
        file.name.split("/").pop(),
        {
          type: file.type || "application/octet-stream"
        }
      );

      form.append("chat_id", String(chatId));
      form.append("document", document);

      const response = await fetch(
        `${TG}/sendDocument`,
        {
          method: "POST",
          body: form,
          signal: AbortSignal.timeout(20000)
        }
      );

      const data = await response.json();

      if (!data.ok) {
        failed++;
        continue;
      }

      sent++;

    } catch (error) {
      failed++;
      console.error("Send error:", error.message);
    }
  }

  await sendMessage(
    chatId,
    [
      "SHARKS DOWNLOAD REPORT",
      "",
      `Successfully sent: ${sent}`,
      `Failed: ${failed}`,
      "",
      "Powered by SHARKS"
    ].join("\n")
  );
}

function extractURL(text) {
  const match = text.match(
    /https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/i
  );

  if (!match) return null;

  let value = match[0].replace(/[),.!?]+$/, "");

  if (value.startsWith("www.")) {
    value = "https://" + value;
  }

  return value;
}

// Vercel handler
export default async function handler(req, res) {
  if (req.method === "GET") {
    return res.status(200).json({
      status: "online",
      bot: "SharksDownloaderBot",
      version: "3.0.0"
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
          "Send a public website URL.",
          "",
          "Supported formats:",
          "HTML, CSS, JS, JSON, XML, TXT, MD, Python and more.",
          "",
          "Files will be sent individually.",
          "",
          "Only publicly accessible linked resources are collected.",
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
          "2. Wait for collection.",
          "3. Receive individual files.",
          "",
          `Maximum pages: ${CONFIG.MAX_PAGES}`,
          `Maximum files: ${CONFIG.MAX_FILES}`,
          "Maximum file size: 3 MB",
          "Maximum total size: 15 MB",
          "",
          "Server-side source code is not accessible."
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
      "Collecting website resources. Please wait..."
    );

    try {
      const result = await archiveWebsite(url);
      await sendArchive(chatId, result);

    } catch (error) {
      console.error("Archive error:", error.message);

      await sendMessage(
        chatId,
        "Unable to collect website resources.\n\n" +
        error.message
      );
    }

    return res.status(200).json({ ok: true });

  } catch (error) {
    console.error("Bot error:", error.message);
    return res.status(200).json({ ok: true });
  }
}
