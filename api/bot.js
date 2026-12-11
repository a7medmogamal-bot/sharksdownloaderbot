import * as cheerio from "cheerio";
import JSZip from "jszip";
import ipaddr from "ipaddr.js";
import dns from "node:dns/promises";
import net from "node:net";

const BOT_TOKEN = process.env.BOT_TOKEN;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;
const ALLOWED_DOMAINS = (process.env.SITE_ALLOWLIST || "")
  .split(",")
  .map(x => x.trim().toLowerCase())
  .filter(Boolean);

const MAX_PAGES = 8;
const MAX_FILES = 40;
const MAX_FILE_SIZE = 2 * 1024 * 1024;
const MAX_TOTAL_SIZE = 12 * 1024 * 1024;

const API = `https://api.telegram.org/bot${BOT_TOKEN}`;

async function telegram(method, data) {
  const response = await fetch(`${API}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  });

  if (!response.ok) {
    throw new Error("Telegram API error");
  }

  return response.json();
}

async function sendMessage(chatId, text) {
  return telegram("sendMessage", {
    chat_id: chatId,
    text
  });
}

function allowedHost(host) {
  host = host.toLowerCase();

  return ALLOWED_DOMAINS.includes(host);
}

async function validateUrl(input, base) {
  const url = new URL(input, base);

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Invalid protocol");
  }

  if (url.username || url.password) {
    throw new Error("Credentials are not allowed");
  }

  if (!allowedHost(url.hostname)) {
    throw new Error("Domain is not authorized");
  }

  if (net.isIP(url.hostname)) {
    throw new Error("IP addresses are not allowed");
  }

  const records = await dns.lookup(url.hostname, {
    all: true,
    verbatim: true
  });

  if (!records.length) {
    throw new Error("DNS lookup failed");
  }

  for (const record of records) {
    let address = ipaddr.parse(record.address);

    if (address.kind() === "ipv6" &&
        address.isIPv4MappedAddress()) {
      address = address.toIPv4Address();
    }

    if (address.range() !== "unicast") {
      throw new Error("Unsafe destination");
    }
  }

  return url;
}

async function safeFetch(url, maxRedirects = 3) {
  for (let i = 0; i <= maxRedirects; i++) {
    await validateUrl(url.href);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);

    let response;

    try {
      response = await fetch(url, {
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "SharksDownloaderBot/1.0",
          "Accept": "text/html,text/css,application/javascript,image/*,*/*;q=0.5"
        }
      });
    } finally {
      clearTimeout(timer);
    }

    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");

      if (!location || i === maxRedirects) {
        throw new Error("Too many redirects");
      }

      url = await validateUrl(location, url);
      continue;
    }

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const declaredSize = Number(
      response.headers.get("content-length") || 0
    );

    if (declaredSize > MAX_FILE_SIZE) {
      throw new Error("File too large");
    }

    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();

        if (done) break;

        size += value.length;

        if (size > MAX_FILE_SIZE) {
          await reader.cancel();
          throw new Error("File too large");
        }

        chunks.push(value);
      }
    } catch (error) {
      await reader.cancel().catch(() => {});
      throw error;
    }

    return {
      buffer: Buffer.concat(chunks),
      contentType: response.headers.get("content-type") || ""
    };
  }

  throw new Error("Request failed");
}

function pagePath(url) {
  let pathname = decodeURIComponent(url.pathname);

  if (pathname.endsWith("/")) {
    pathname += "index.html";
  } else if (!/\.[a-z0-9]{1,8}$/i.test(pathname)) {
    pathname += "/index.html";
  }

  pathname = pathname.replace(/^\/+/, "");

  if (pathname.includes("..")) {
    throw new Error("Invalid path");
  }

  return `pages/${pathname}`;
}

function assetPath(url) {
  let pathname = decodeURIComponent(url.pathname)
    .replace(/^\/+/, "");

  if (!pathname || pathname.includes("..")) {
    return null;
  }

  return `assets/${pathname}`;
}

async function crawl(startUrl, chatId) {
  const start = await validateUrl(startUrl);

  const queue = [start];
  const visited = new Set();
  const zip = new JSZip();

  let filesCount = 0;
  let totalSize = 0;

  while (queue.length &&
         visited.size < MAX_PAGES &&
         filesCount < MAX_FILES) {

    const current = queue.shift();

    if (visited.has(current.href)) continue;

    visited.add(current.href);

    try {
      await sendMessage(
        chatId,
        `جاري فحص الصفحة ${visited.size}/${MAX_PAGES}\n${current.pathname}`
      );

      const result = await safeFetch(current);

      if (!result.contentType.includes("text/html")) {
        continue;
      }

      totalSize += result.buffer.length;

      if (totalSize > MAX_TOTAL_SIZE) break;

      const html = result.buffer.toString("utf8");
      const $ = cheerio.load(html);

      // Discover internal pages
      $("a[href]").each((_, element) => {
        try {
          const href = $(element).attr("href");
          const target = new URL(href, current);

          target.hash = "";

          if (
            target.origin === start.origin &&
            target.pathname.startsWith("/") &&
            !visited.has(target.href) &&
            !queue.some(x => x.href === target.href)
          ) {
            queue.push(target);
          }
        } catch {}
      });

      // Collect public same-origin resources
      const resources = new Set();

      $("script[src], img[src], source[src], video[poster], audio[src], link[rel='stylesheet'][href], link[rel='icon'][href]")
        .each((_, element) => {
          const $el = $(element);

          const value =
            $el.attr("src") ||
            $el.attr("poster") ||
            $el.attr("href");

          if (!value) return;

          try {
            const target = new URL(value, current);

            if (target.origin === start.origin) {
              resources.add(target.href);
            }
          } catch {}
        });

      // Save HTML
      zip.file(pagePath(current), result.buffer);
      filesCount++;

      for (const resource of resources) {
        if (
          filesCount >= MAX_FILES ||
          totalSize >= MAX_TOTAL_SIZE
        ) break;

        try {
          const target = await validateUrl(resource);

          const asset = await safeFetch(target);

          const path = assetPath(target);

          if (!path) continue;

          totalSize += asset.buffer.length;

          if (totalSize > MAX_TOTAL_SIZE) break;

          if (!zip.file(path)) {
            zip.file(path, asset.buffer);
            filesCount++;
          }
        } catch {
          // Skip unavailable resources
        }
      }

    } catch {
      // Skip unavailable pages
    }
  }

  if (!filesCount) {
    throw new Error("No accessible files found");
  }

  await sendMessage(
    chatId,
    `تم جمع ${filesCount} ملف.\nجاري تجهيز الأرشيف...`
  );

  const archive = await zip.generateAsync({
    type: "nodebuffer",
    compression: "DEFLATE",
    compressionOptions: { level: 5 }
  });

  if (archive.length > 45 * 1024 * 1024) {
    throw new Error("ZIP exceeds Telegram upload limit");
  }

  const form = new FormData();

  form.append("chat_id", String(chatId));

  form.append(
    "document",
    new Blob([archive], {
      type: "application/zip"
    }),
    "SharksDownloader.zip"
  );

  const response = await fetch(`${API}/sendDocument`, {
    method: "POST",
    body: form
  });

  if (!response.ok) {
    throw new Error("Could not upload ZIP");
  }

  await sendMessage(
    chatId,
    `اكتملت العملية.\nالصفحات المفحوصة: ${visited.size}\nالملفات: ${filesCount}`
  );
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  if (
    !BOT_TOKEN ||
    !WEBHOOK_SECRET ||
    !ALLOWED_DOMAINS.length
  ) {
    return res.status(500).json({
      error: "Server configuration missing"
    });
  }

  if (
    req.headers["x-telegram-bot-api-secret-token"] !==
    WEBHOOK_SECRET
  ) {
    return res.status(401).json({
      error: "Unauthorized"
    });
  }

  const message = req.body?.message;
  const chatId = message?.chat?.id;
  const text = message?.text?.trim();

  if (!chatId || !text) {
    return res.status(200).json({ ok: true });
  }

  // Acknowledge webhook before processing.
  res.status(200).json({ ok: true });

  try {
    if (text === "/start") {
      await sendMessage(
        chatId,
        "Welcome to SharksDownloaderBot\n\nأرسل رابط موقع تملكه أو لديك تصريح بفحصه."
      );
      return;
    }

    if (!/^https?:\/\//i.test(text)) {
      await sendMessage(chatId, "أرسل رابطاً صحيحاً يبدأ بـ https://");
      return;
    }

    await sendMessage(
      chatId,
      "تم استلام الرابط. جاري بدء الفحص..."
    );

    await crawl(text, chatId);

  } catch (error) {
    await sendMessage(
      chatId,
      `تعذر إكمال العملية.\n${error.message}`
    ).catch(() => {});
  }
}
