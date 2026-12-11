
import { load } from "cheerio";
import JSZip from "jszip";
import ipaddr from "ipaddr.js";
import { Agent, fetch } from "undici";
import dns from "node:dns";
import net from "node:net";
import { createHash } from "node:crypto";

const TOKEN = process.env.BOT_TOKEN;
const SECRET = process.env.WEBHOOK_SECRET;

const API = `https://api.telegram.org/bot${TOKEN}`;

const LIMITS = {
  pages: 8,
  files: 40,
  fileSize: 2 * 1024 * 1024,
  totalSize: 12 * 1024 * 1024,
  zipSize: 45 * 1024 * 1024,
  timeout: 8000,
  redirects: 3
};

const dnsLookup = (hostname, options, callback) => {
  dns.lookup(
    hostname,
    { all: true, verbatim: true },
    (error, addresses) => {
      if (error) return callback(error);

      if (!addresses.length) {
        return callback(new Error("DNS lookup failed"));
      }

      try {
        for (const item of addresses) {
          const parsed = ipaddr.parse(item.address);

          let range = parsed.range();

          if (parsed.kind() === "ipv6" &&
              range === "ipv4Mapped") {
            range = parsed.toIPv4Address().range();
          }

          if (range !== "unicast") {
            throw new Error("Private or restricted IP blocked");
          }
        }
      } catch (error) {
        return callback(error);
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
};

function validateURL(value, origin) {
  const url = new URL(value);

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Unsupported protocol");
  }

  if (url.username || url.password) {
    throw new Error("Credentials are not allowed");
  }

  if (net.isIP(url.hostname)) {
    throw new Error("IP addresses are not allowed");
  }

  if (
    url.port &&
    !["80", "443"].includes(url.port)
  ) {
    throw new Error("Unsupported port");
  }

  const host = url.hostname.toLowerCase();

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new Error("Restricted hostname");
  }

  if (origin && url.origin !== origin) {
    throw new Error("External domain blocked");
  }

  url.hash = "";

  return url;
}

async function safeFetch(value, origin, limit) {
  let url = validateURL(value, origin);

  for (let i = 0; i <= LIMITS.redirects; i++) {
    const agent = new Agent({
      connect: {
        lookup: dnsLookup
      }
    });

    let response;

    try {
      response = await fetch(url, {
        dispatcher: agent,
        redirect: "manual",
        signal: AbortSignal.timeout(LIMITS.timeout),
        headers: {
          "User-Agent": "SharksDownloaderBot/1.0",
          "Accept": "text/html,text/css,*/*"
        }
      });

      if (
        [301, 302, 303, 307, 308].includes(response.status)
      ) {
        const location = response.headers.get("location");

        await response.body?.cancel();

        if (!location || i === LIMITS.redirects) {
          throw new Error("Too many redirects");
        }

        url = validateURL(
          new URL(location, url).href,
          origin
        );

        continue;
      }

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const length = Number(
        response.headers.get("content-length") || 0
      );

      if (length > limit) {
        throw new Error("File too large");
      }

      const reader = response.body.getReader();
      const chunks = [];
      let size = 0;

      while (true) {
        const { done, value: chunk } = await reader.read();

        if (done) break;

        size += chunk.length;

        if (size > limit) {
          await reader.cancel();
          throw new Error("File size limit exceeded");
        }

        chunks.push(Buffer.from(chunk));
      }

      return {
        buffer: Buffer.concat(chunks),
        type: response.headers.get("content-type") || "",
        url
      };

    } finally {
      await agent.close();
    }
  }

  throw new Error("Request failed");
}

function cleanName(value) {
  return value
    .replace(/[<>:"/\\|?*\x00-\x1f]/g, "_")
    .replace(/\.\./g, "_")
    .slice(0, 180);
}

function archivePath(url, isPage = false) {
  let pathname = decodeURIComponent(url.pathname);

  let parts = pathname.split("/")
    .filter(Boolean)
    .map(cleanName);

  if (!parts.length) {
    parts = ["index.html"];
  }

  let last = parts[parts.length - 1];

  if (isPage) {
    if (!last.toLowerCase().endsWith(".html")) {
      parts.push("index.html");
    }
  } else if (
    !last.includes(".") ||
    last.endsWith(".")
  ) {
    parts[parts.length - 1] = "resource_" +
      createHash("sha1")
        .update(url.href)
        .digest("hex")
        .slice(0, 8);
  }

  if (url.search) {
    const index = parts.length - 1;
    const item = parts[index];
    const dot = item.lastIndexOf(".");

    const suffix = createHash("sha1")
      .update(url.href)
      .digest("hex")
      .slice(0, 8);

    parts[index] = dot > 0
      ? `${item.slice(0, dot)}_${suffix}${item.slice(dot)}`
      : `${item}_${suffix}`;
  }

  return parts.join("/");
}

function extractURLs($, base, origin) {
  const results = new Set();

  function add(value) {
    if (!value || value.startsWith("#")) return;

    try {
      const url = validateURL(
        new URL(value, base).href,
        origin
      );

      results.add(url.href);
    } catch {}
  }

  $("script[src], img[src], iframe[src], source[src], video[poster], audio[src], link[rel='stylesheet'][href], link[rel='icon'][href], link[rel='preload'][href]")
    .each((_, el) => {
      const node = $(el);

      add(
        node.attr("src") ||
        node.attr("poster") ||
        node.attr("href")
      );
    });

  $("img[srcset], source[srcset]").each((_, el) => {
    const srcset = $(el).attr("srcset") || "";

    srcset.split(",").forEach(item => {
      add(item.trim().split(/\s+/)[0]);
    });
  });

  $("[style]").each((_, el) => {
    const css = $(el).attr("style") || "";
    extractCSSURLs(css, base, origin).forEach(x => results.add(x));
  });

  $("style").each((_, el) => {
    const css = $(el).html() || "";
    extractCSSURLs(css, base, origin).forEach(x => results.add(x));
  });

  $("a[href]").each((_, el) => {
    add($(el).attr("href"));
  });

  return [...results];
}

function extractCSSURLs(css, base, origin) {
  const results = [];

  const regex = /url\(\s*['"]?([^'")]+)['"]?\s*\)/gi;

  let match;

  while ((match = regex.exec(css))) {
    try {
      const url = validateURL(
        new URL(match[1], base).href,
        origin
      );

      results.push(url.href);
    } catch {}
  }

  return results;
}

function isAssetAllowed(type, url) {
  const mime = type.toLowerCase();

  if (
    mime.includes("text/html") ||
    mime.includes("application/json") ||
    mime.includes("application/xml")
  ) {
    return false;
  }

  if (
    mime.startsWith("image/") ||
    mime.startsWith("font/") ||
    mime.startsWith("audio/") ||
    mime.startsWith("video/") ||
    mime.includes("javascript") ||
    mime.includes("text/css") ||
    mime.includes("application/font")
  ) {
    return true;
  }

  return /\.(css|js|mjs|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|otf|eot)$/i
    .test(new URL(url).pathname);
}

async function archiveWebsite(input) {
  const start = validateURL(input);
  const origin = start.origin;

  const pagesQueue = [start.href];
  const visitedPages = new Set();
  const assetsQueue = new Set();

  const files = new Map();

  let totalSize = 0;
  let skipped = 0;

  function addFile(path, buffer) {
    if (files.size >= LIMITS.files) {
      return false;
    }

    if (totalSize + buffer.length > LIMITS.totalSize) {
      return false;
    }

    if (files.has(path)) return true;

    files.set(path, buffer);
    totalSize += buffer.length;

    return true;
  }

  while (
    pagesQueue.length &&
    visitedPages.size < LIMITS.pages
  ) {
    const pageURL = pagesQueue.shift();

    if (visitedPages.has(pageURL)) continue;

    visitedPages.add(pageURL);

    try {
      const result = await safeFetch(
        pageURL,
        origin,
        LIMITS.fileSize
      );

      if (!result.type.toLowerCase().includes("text/html")) {
        skipped++;
        continue;
      }

      const html = result.buffer.toString("utf8");

      const $ = load(html);

      const pagePath = archivePath(
        new URL(pageURL),
        true
      );

      if (!addFile(pagePath, result.buffer)) {
        skipped++;
        break;
      }

      const discovered = extractURLs(
        $,
        pageURL,
        origin
      );

      for (const value of discovered) {
        const url = new URL(value);

        if (
          url.pathname.match(/\.(css|js|mjs|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|otf)$/i)
        ) {
          assetsQueue.add(value);
        } else if (
          !visitedPages.has(value) &&
          pagesQueue.length < LIMITS.pages
        ) {
          pagesQueue.push(value);
        }
      }

    } catch {
      skipped++;
    }
  }

  const processedAssets = new Set();

  while (
    assetsQueue.size &&
    files.size < LIMITS.files
  ) {
    const assetURL = [...assetsQueue].find(
      x => !processedAssets.has(x)
    );

    if (!assetURL) break;

    processedAssets.add(assetURL);

    try {
      const result = await safeFetch(
        assetURL,
        origin,
        LIMITS.fileSize
      );

      if (!isAssetAllowed(result.type, assetURL)) {
        skipped++;
        continue;
      }

      const path = archivePath(
        new URL(assetURL),
        false
      );

      if (!addFile(path, result.buffer)) {
        skipped++;
        continue;
      }

      if (result.type.toLowerCase().includes("text/css")) {
        const css = result.buffer.toString("utf8");

        const nested = extractCSSURLs(
          css,
          assetURL,
          origin
        );

        nested.forEach(x => assetsQueue.add(x));
      }

    } catch {
      skipped++;
    }
  }

  if (!files.size) {
    throw new Error("No downloadable resources found");
  }

  const zip = new JSZip();

  for (const [path, buffer] of files) {
    zip.file(path, buffer);
  }

  zip.file(
    "SHARKS-INFO.txt",
    [
      "SharksDownloaderBot Website Archive",
      `Website: ${origin}`,
      `Pages: ${visitedPages.size}`,
      `Files: ${files.size}`,
      `Skipped: ${skipped}`,
      "This archive contains publicly accessible website resources.",
      "Some dynamic website features may require an internet connection."
    ].join("\n")
  );

  const output = await zip.generateAsync({
    type: "nodebuffer",
    compression: "DEFLATE",
    compressionOptions: { level: 6 }
  });

  if (output.length > LIMITS.zipSize) {
    throw new Error("ZIP file exceeds maximum size");
  }

  return {
    buffer: output,
    pages: visitedPages.size,
    files: files.size,
    skipped
  };
}

async function telegram(method, body) {
  const response = await fetch(`${API}/${method}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000)
  });

  const result = await response.json();

  if (!result.ok) {
    throw new Error(result.description || "Telegram API error");
  }

  return result.result;
}

async function sendMessage(chatId, text) {
  return telegram("sendMessage", {
    chat_id: chatId,
    text
  });
}

async function sendZIP(chatId, result) {
  const form = new FormData();

  form.append("chat_id", String(chatId));

  form.append(
    "document",
    new Blob([result.buffer], {
      type: "application/zip"
    }),
    "Sharks-Website-Archive.zip"
  );

  form.append(
    "caption",
    [
      "Website archive completed.",
      "",
      `Pages: ${result.pages}`,
      `Files: ${result.files}`,
      `Skipped: ${result.skipped}`,
      "",
      "Powered by SharksDownloaderBot"
    ].join("\n")
  );

  const response = await fetch(`${API}/sendDocument`, {
    method: "POST",
    body: form,
    signal: AbortSignal.timeout(45000)
  });

  const data = await response.json();

  if (!data.ok) {
    throw new Error(data.description || "Upload failed");
  }
}

function getURL(text) {
  const match = text.match(
    /https?:\/\/[^\s<>"']+|(?:www\.)[^\s<>"']+/i
  );

  if (!match) return null;

  let value = match[0].replace(/[),.!?]+$/, "");

  if (value.startsWith("www.")) {
    value = "https://" + value;
  }

  return value;
}

export default async function handler(req, res) {
  if (req.method === "GET") {
    return res.status(200).json({
      status: "online",
      bot: "SharksDownloaderBot"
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

  const message = req.body?.message;
  const chatId = message?.chat?.id;
  const text = message?.text || "";

  if (!chatId) {
    return res.status(200).json({ ok: true });
  }

  try {
    if (text === "/start") {
      await sendMessage(
        chatId,
        [
          "Welcome to SharksDownloaderBot.",
          "",
          "Send a public website URL to create a ZIP archive of its accessible pages and resources.",
          "",
          "Maximum limits:",
          "- 8 pages",
          "- 40 files",
          "- 2 MB per file",
          "- 12 MB total resources",
          "",
          "Only public website resources are supported.",
          "Use /help for more information."
        ].join("\n")
      );

      return res.status(200).json({ ok: true });
    }

    if (text === "/help") {
      await sendMessage(
        chatId,
        "Send a website URL starting with https:// or http://. The bot collects accessible resources from the same website and packages them into a ZIP file."
      );

      return res.status(200).json({ ok: true });
    }

    const input = getURL(text);

    if (!input) {
      await sendMessage(
        chatId,
        "Please send a valid website URL."
      );

      return res.status(200).json({ ok: true });
    }

    await sendMessage(
      chatId,
      "Your website is being processed. Please wait..."
    );

    try {
      const result = await archiveWebsite(input);

      await sendZIP(chatId, result);

    } catch (error) {
      await sendMessage(
        chatId,
        `Unable to archive this website.\n\nReason: ${error.message}`
      );
    }

    return res.status(200).json({ ok: true });

  } catch (error) {
    console.error("Bot error:", error.message);

    return res.status(200).json({ ok: true });
  }
}
