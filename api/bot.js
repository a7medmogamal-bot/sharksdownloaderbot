
import * as cheerio from "cheerio";
import ipaddr from "ipaddr.js";
import dns from "node:dns";
import net from "node:net";
import { Agent, fetch, FormData, File } from "undici";

const TOKEN = process.env.BOT_TOKEN;
const SECRET = process.env.WEBHOOK_SECRET;
const TG = `https://api.telegram.org/bot${TOKEN}`;

const LIMITS = {
  FILE_SIZE: 10 * 1024 * 1024,
  PAGE_SIZE: 2 * 1024 * 1024,
  TOTAL_SIZE: 15 * 1024 * 1024,
  FILES: 3,
  REDIRECTS: 4,
  TIMEOUT: 15000
};

const EXTENSIONS = new Set([
  ".pdf", ".epub", ".mobi",
  ".doc", ".docx", ".xls", ".xlsx",
  ".ppt", ".pptx", ".txt", ".rtf",
  ".csv", ".json", ".xml", ".md",
  ".zip", ".rar", ".7z",
  ".jpg", ".jpeg", ".png", ".gif",
  ".webp", ".svg", ".ico",
  ".mp4", ".webm", ".mov", ".m4v",
  ".mp3", ".wav", ".ogg", ".m4a",
  ".flac", ".aac"
]);

function getExtension(value) {
  try {
    const path = new URL(value).pathname.toLowerCase();
    const match = path.match(/\.[a-z0-9]{1,8}$/);
    return match ? match[0] : "";
  } catch {
    return "";
  }
}

function isPublicIP(address) {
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

async function checkHost(host) {
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    net.isIP(host)
  ) {
    throw new Error("This address is not allowed.");
  }

  const addresses = await dns.promises.lookup(host, {
    all: true,
    verbatim: true
  });

  if (
    !addresses.length ||
    addresses.some(item => !isPublicIP(item.address))
  ) {
    throw new Error("This server address is not allowed.");
  }
}

function validateURL(value) {
  const url = new URL(value);

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only HTTP and HTTPS links are supported.");
  }

  if (url.username || url.password) {
    throw new Error("Links containing credentials are not allowed.");
  }

  if (!["", "80", "443"].includes(url.port)) {
    throw new Error("This port is not allowed.");
  }

  url.hash = "";
  return url;
}

function safeLookup(host, options, callback) {
  dns.lookup(
    host,
    { all: true, verbatim: true },
    (error, addresses) => {
      if (error) return callback(error);

      if (
        !addresses.length ||
        addresses.some(item => !isPublicIP(item.address))
      ) {
        return callback(new Error("Restricted address"));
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

async function requestURL(input, maxSize) {
  let url = validateURL(input);

  for (let i = 0; i <= LIMITS.REDIRECTS; i++) {
    await checkHost(url.hostname);

    const agent = new Agent({
      connect: {
        lookup: safeLookup
      }
    });

    try {
      const response = await fetch(url, {
        dispatcher: agent,
        redirect: "manual",
        signal: AbortSignal.timeout(LIMITS.TIMEOUT),
        headers: {
          "User-Agent": "SHARKS-DOWNLOADER/2.0",
          "Accept": "*/*"
        }
      });

      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");

        await response.body?.cancel();

        if (!location || i === LIMITS.REDIRECTS) {
          throw new Error("Redirect limit reached.");
        }

        url = validateURL(new URL(location, url).href);
        continue;
      }

      if (!response.ok) {
        await response.body?.cancel();
        throw new Error(`Source returned HTTP ${response.status}.`);
      }

      const size = Number(
        response.headers.get("content-length") || 0
      );

      if (size > maxSize) {
        await response.body?.cancel();
        throw new Error("File exceeds the size limit.");
      }

      const reader = response.body.getReader();
      const chunks = [];
      let total = 0;

      while (true) {
        const { done, value } = await reader.read();

        if (done) break;

        total += value.length;

        if (total > maxSize) {
          await reader.cancel();
          throw new Error("File exceeds the size limit.");
        }

        chunks.push(Buffer.from(value));
      }

      return {
        buffer: Buffer.concat(chunks),
        type: (
          response.headers.get("content-type") || ""
        ).split(";")[0].trim().toLowerCase(),
        disposition:
          response.headers.get("content-disposition") || "",
        url: url.href
      };

    } finally {
      await agent.close();
    }
  }

  throw new Error("Unable to retrieve this link.");
}

function getName(result) {
  let name = "";

  const utf8 = result.disposition.match(
    /filename\*=UTF-8''([^;]+)/i
  );

  if (utf8) {
    try {
      name = decodeURIComponent(utf8[1]);
    } catch {}
  }

  if (!name) {
    const regular = result.disposition.match(
      /filename="?([^";]+)"?/i
    );

    if (regular) name = regular[1];
  }

  if (!name) {
    try {
      name = decodeURIComponent(
        new URL(result.url).pathname.split("/").pop()
      );
    } catch {}
  }

  if (!name || name === "/") {
    name = "download";
  }

  return name
    .replace(/[<>:"/\\|?*\x00-\x1f]/g, "_")
    .slice(0, 120);
}

function isDownloadable(result) {
  const ext = getExtension(result.url);

  if (!EXTENSIONS.has(ext)) return false;

  const type = result.type;

  return (
    type === "application/octet-stream" ||
    type.startsWith("application/") ||
    type.startsWith("image/") ||
    type.startsWith("video/") ||
    type.startsWith("audio/") ||
    type.startsWith("text/")
  );
}

function findFileLinks(html, pageURL) {
  const $ = cheerio.load(html);
  const found = new Set();

  const selectors = [
    "a[href]",
    "source[src]",
    "video[src]",
    "audio[src]",
    "iframe[src]",
    "embed[src]",
    "object[data]"
  ];

  for (const selector of selectors) {
    $(selector).each((_, element) => {
      const node = $(element);

      const value =
        node.attr("href") ||
        node.attr("src") ||
        node.attr("data");

      if (!value) return;

      try {
        const url = new URL(value, pageURL);

        if (
          ["http:", "https:"].includes(url.protocol) &&
          EXTENSIONS.has(getExtension(url.href))
        ) {
          found.add(url.href);
        }
      } catch {}
    });
  }

  return [...found].slice(0, LIMITS.FILES);
}

async function collectFiles(input) {
  const page = await requestURL(
    input,
    LIMITS.PAGE_SIZE
  );

  const directFile = isDownloadable(page);

  if (directFile) {
    return [{
      buffer: page.buffer,
      name: getName(page),
      type: page.type || "application/octet-stream"
    }];
  }

  if (
    !page.type.includes("text/html") &&
    !page.type.includes("application/xhtml+xml")
  ) {
    throw new Error(
      "This link does not point to a supported public file or web page."
    );
  }

  const links = findFileLinks(
    page.buffer.toString("utf8"),
    page.url
  );

  if (!links.length) {
    throw new Error(
      "No publicly linked downloadable files were found on this page."
    );
  }

  const files = [];
  let total = 0;

  for (const link of links) {
    if (files.length >= LIMITS.FILES) break;

    try {
      const result = await requestURL(
        link,
        LIMITS.FILE_SIZE
      );

      if (!isDownloadable(result)) continue;

      const file = {
        buffer: result.buffer,
        name: getName(result),
        type: result.type || "application/octet-stream"
      };

      if (total + file.buffer.length > LIMITS.TOTAL_SIZE) {
        break;
      }

      total += file.buffer.length;
      files.push(file);

    } catch (error) {
      console.error("Source skipped:", error.message);
    }
  }

  if (!files.length) {
    throw new Error(
      "No supported downloadable files could be retrieved."
    );
  }

  return files;
}

async function sendMessage(chatId, text) {
  const response = await fetch(`${TG}/sendMessage`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      chat_id: chatId,
      text
    }),
    signal: AbortSignal.timeout(15000)
  });

  const data = await response.json();

  if (!data.ok) {
    throw new Error(data.description || "Telegram message failed.");
  }

  return data.result;
}

async function sendDocument(chatId, file) {
  const form = new FormData();

  const document = new File(
    [file.buffer],
    file.name,
    {
      type: file.type || "application/octet-stream"
    }
  );

  form.append("chat_id", String(chatId));
  form.append("document", document);

  const response = await fetch(`${TG}/sendDocument`, {
    method: "POST",
    body: form,
    signal: AbortSignal.timeout(30000)
  });

  const data = await response.json();

  if (!data.ok) {
    throw new Error(data.description || "Telegram upload failed.");
  }

  return data.result;
}

function extractURL(text) {
  const match = text.match(
    /https?:\/\/[^\s<>"']+/i
  );

  return match
    ? match[0].replace(/[),.!?]+$/, "")
    : null;
}

export default async function handler(req, res) {
  if (req.method === "GET") {
    return res.status(200).json({
      status: "online",
      bot: "SHARKS DOWNLOADER",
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
          "SHARKS DOWNLOADER",
          "",
          "Send a public download link.",
          "",
          "Supported files:",
          "Books, documents, images, videos, audio and archives.",
          "",
          "The bot processes files temporarily.",
          "No permanent file storage.",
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
          "HOW TO USE",
          "",
          "1. Send a public link.",
          "2. Wait for the link to be checked.",
          "3. Receive supported files.",
          "",
          `Maximum file size: ${LIMITS.FILE_SIZE / 1024 / 1024} MB`,
          `Maximum files per request: ${LIMITS.FILES}`,
          "",
          "Protected or unsupported sources may not work."
        ].join("\n")
      );

      return res.status(200).json({ ok: true });
    }

    const url = extractURL(text);

    if (!url) {
      await sendMessage(
        chatId,
        "Please send a valid HTTP or HTTPS link."
      );

      return res.status(200).json({ ok: true });
    }

    await sendMessage(
      chatId,
      "Checking your link. Please wait..."
    );

    try {
      const files = await collectFiles(url);

      await sendMessage(
        chatId,
        `Found ${files.length} downloadable file(s). Sending now...`
      );

      let sent = 0;

      for (const file of files) {
        await sendDocument(chatId, file);
        sent++;
      }

      await sendMessage(
        chatId,
        `Download completed.\nFiles sent: ${sent}`
      );

    } catch (error) {
      console.error("Download error:", error.message);

      await sendMessage(
        chatId,
        `Unable to download this link.\n\n${error.message}`
      );
    }

    return res.status(200).json({ ok: true });

  } catch (error) {
    console.error("Bot error:", error.message);
    return res.status(200).json({ ok: true });
  }
}
