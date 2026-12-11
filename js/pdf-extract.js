/**
 * pdf-extract.js — Zero-Dependency Browser-RAM PDF Text Stream Extractor &
 * Deterministic Residential Lease Signal Parser.
 *
 * Parses uncompressed and FlateDecode (`DecompressionStream('deflate')`) PDF
 * content streams (`BT ... ET`, `Tj`, `TJ`, `'`, `"`) strictly inside local memory.
 * Zero files or bytes are ever uploaded to any server.
 */

function bytesToLatin1(bytes) {
  let out = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const slice = bytes.subarray(i, Math.min(i + chunk, bytes.length));
    out += String.fromCharCode(...slice);
  }
  return out;
}

function indexOfAscii(bytes, needle, fromIndex = 0) {
  const nLen = needle.length;
  const max = bytes.length - nLen;
  const first = needle.charCodeAt(0);
  for (let i = fromIndex; i <= max; i += 1) {
    if (bytes[i] !== first) continue;
    let match = true;
    for (let j = 1; j < nLen; j += 1) {
      if (bytes[i + j] !== needle.charCodeAt(j)) {
        match = false;
        break;
      }
    }
    if (match) return i;
  }
  return -1;
}

async function inflateBytes(compressedBytes) {
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream API is unavailable in this runtime.");
  }
  for (const format of ["deflate", "deflate-raw"]) {
    try {
      const ds = new DecompressionStream(format);
      const writer = ds.writable.getWriter();
      const writePromise = writer.write(compressedBytes).then(() => writer.close());
      const chunks = [];
      const reader = ds.readable.getReader();
      let total = 0;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value) {
          chunks.push(value);
          total += value.length;
        }
      }
      await writePromise;
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        merged.set(c, offset);
        offset += c.length;
      }
      return merged;
    } catch {
      // Try next deflate framing variant
    }
  }
  return null;
}

function decodePdfLiteralString(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    i += 1;
    if (i >= raw.length) break;
    const esc = raw[i];
    if (esc === "n") out += "\n";
    else if (esc === "r") out += "\r";
    else if (esc === "t") out += "\t";
    else if (esc === "b") out += "\b";
    else if (esc === "f") out += "\f";
    else if (esc === "(" || esc === ")" || esc === "\\") out += esc;
    else if (esc === "\r") {
      if (raw[i + 1] === "\n") i += 1;
    } else if (esc === "\n") {
      // Line continuation
    } else if (esc >= "0" && esc <= "7") {
      let oct = esc;
      if (raw[i + 1] >= "0" && raw[i + 1] <= "7") {
        oct += raw[i + 1];
        i += 1;
        if (raw[i + 1] >= "0" && raw[i + 1] <= "7") {
          oct += raw[i + 1];
          i += 1;
        }
      }
      out += String.fromCharCode(parseInt(oct, 8));
    } else {
      out += esc;
    }
  }
  return out;
}

function decodePdfHexString(hexRaw) {
  const cleaned = hexRaw.replace(/[^0-9A-Fa-f]/g, "");
  if (!cleaned.length) return "";
  const padded = cleaned.length % 2 === 1 ? `${cleaned}0` : cleaned;
  const bytes = new Uint8Array(padded.length / 2);
  for (let i = 0; i < padded.length; i += 2) {
    bytes[i / 2] = parseInt(padded.slice(i, i + 2), 16);
  }
  // UTF-16BE BOM check
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = "";
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }
  return bytesToLatin1(bytes);
}

/**
 * Locate the matching isolated `ET` operator for a `BT` text block while skipping
 * over PDF literal strings `(...)` and hex strings `<...>` so words like
 * `MASSACHUSETTS` or `STREET` inside text strings never prematurely terminate the block.
 */
function findMatchingEt(text, fromIndex) {
  let i = fromIndex;
  const len = text.length;
  while (i < len) {
    const ch = text[i];
    if (ch === "(") {
      let depth = 0;
      i += 1;
      while (i < len) {
        if (text[i] === "\\" && i + 1 < len) {
          i += 2;
          continue;
        }
        if (text[i] === "(") depth += 1;
        else if (text[i] === ")") {
          if (depth === 0) {
            i += 1;
            break;
          }
          depth -= 1;
        }
        i += 1;
      }
      continue;
    }
    if (ch === "<" && text[i + 1] !== "<") {
      const end = text.indexOf(">", i + 1);
      i = end === -1 ? len : end + 1;
      continue;
    }
    if (ch === "E" && text[i + 1] === "T") {
      const prevCh = i > 0 ? text[i - 1] : " ";
      const nextCh = text[i + 2] || " ";
      if (/[\s\r\n)\]>]/.test(prevCh) && /[\s\r\n(\[<\/]/.test(nextCh)) {
        return i;
      }
    }
    i += 1;
  }
  return -1;
}

/**
 * Extract readable text tokens from a decoded PDF content stream string.
 */
export function extractTextFromContentStream(streamText) {
  const pieces = [];
  const text = String(streamText || "");
  let cursor = 0;

  while (cursor < text.length) {
    const btStart = text.indexOf("BT", cursor);
    if (btStart === -1) break;
    // Ensure BT is an isolated operator token
    const prevCh = btStart > 0 ? text[btStart - 1] : " ";
    const nextCh = text[btStart + 2] || " ";
    if (!/[\s\r\n]/.test(prevCh) || !/[\s\r\n]/.test(nextCh)) {
      cursor = btStart + 2;
      continue;
    }
    const etEnd = findMatchingEt(text, btStart + 2);
    if (etEnd === -1) break;

    const block = text.slice(btStart + 2, etEnd);
    let i = 0;
    let currentLine = "";

    const flushLine = () => {
      if (currentLine.trim()) {
        pieces.push(currentLine.trim());
      }
      currentLine = "";
    };

    const readLiteral = () => {
      let depth = 0;
      let start = i + 1;
      i += 1;
      while (i < block.length) {
        if (block[i] === "\\" && i + 1 < block.length) {
          i += 2;
          continue;
        }
        if (block[i] === "(") depth += 1;
        else if (block[i] === ")") {
          if (depth === 0) {
            const raw = block.slice(start, i);
            i += 1;
            return decodePdfLiteralString(raw);
          }
          depth -= 1;
        }
        i += 1;
      }
      return "";
    };

    const readHex = () => {
      const end = block.indexOf(">", i + 1);
      if (end === -1) {
        i = block.length;
        return "";
      }
      const raw = block.slice(i + 1, end);
      i = end + 1;
      return decodePdfHexString(raw);
    };

    const readArray = () => {
      let buf = "";
      i += 1; // skip '['
      while (i < block.length && block[i] !== "]") {
        if (block[i] === "(") {
          buf += readLiteral();
        } else if (block[i] === "<" && block[i + 1] !== "<") {
          buf += readHex();
        } else if (block[i] === "-" || (block[i] >= "0" && block[i] <= "9")) {
          const m = block.slice(i).match(/^-?\d+(?:\.\d+)?/);
          if (m) {
            const num = Number(m[0]);
            // Negative kerning > 120 in TJ arrays typically encodes a word space
            if (num <= -120 && buf && !buf.endsWith(" ")) buf += " ";
            i += m[0].length;
          } else {
            i += 1;
          }
        } else {
          i += 1;
        }
      }
      if (block[i] === "]") i += 1;
      return buf;
    };

    let lastOperand = "";
    while (i < block.length) {
      const ch = block[i];
      if (ch === "(") {
        lastOperand = readLiteral();
      } else if (ch === "<" && block[i + 1] !== "<") {
        lastOperand = readHex();
      } else if (ch === "[") {
        lastOperand = readArray();
      } else if (block.startsWith("Tj", i) || block.startsWith("TJ", i)) {
        if (lastOperand) currentLine += lastOperand;
        lastOperand = "";
        i += 2;
      } else if (ch === "'" || ch === '"') {
        flushLine();
        if (lastOperand) currentLine += lastOperand;
        lastOperand = "";
        i += 1;
      } else if (
        (block.startsWith("T*", i) || block.startsWith("Td", i) || block.startsWith("TD", i)) &&
        /[\s\r\n]/.test(block[i + 2] || " ")
      ) {
        if (currentLine && !currentLine.endsWith(" ")) currentLine += " ";
        i += 2;
      } else {
        i += 1;
      }
    }
    flushLine();
    cursor = etEnd + 2;
  }

  return pieces.join("\n").replace(/[ \t]{2,}/g, " ").trim();
}

/**
 * Extract readable text from a PDF file buffer strictly in browser RAM.
 */
export async function extractPdfText(inputBuffer) {
  const bytes =
    inputBuffer instanceof Uint8Array
      ? inputBuffer
      : new Uint8Array(inputBuffer);

  const header = bytesToLatin1(bytes.subarray(0, Math.min(16, bytes.length)));
  if (!header.startsWith("%PDF-")) {
    return {
      ok: false,
      scannedOrEncrypted: false,
      text: "",
      pageCount: 0,
      streamsScanned: 0,
      flateStreamsDecompressed: 0,
      bytesRead: bytes.length,
      reason: "File does not begin with a valid %PDF- header.",
    };
  }

  const rawLatin1 = bytesToLatin1(bytes);
  const encrypted = /\/Encrypt\b/.test(rawLatin1);
  if (encrypted) {
    return {
      ok: false,
      scannedOrEncrypted: true,
      text: "",
      pageCount: 0,
      streamsScanned: 0,
      flateStreamsDecompressed: 0,
      bytesRead: bytes.length,
      reason:
        "This PDF is password-encrypted. Export an unlocked copy or paste the lease text directly — LeaseLight never uploads files to external servers.",
    };
  }

  const pageMatches = rawLatin1.match(/\/Type\s*\/Page\b(?!s)/g);
  const pageCount = pageMatches ? pageMatches.length : 1;

  const extractedBlocks = [];
  let streamsScanned = 0;
  let flateStreamsDecompressed = 0;
  let searchPos = 0;

  while (searchPos < bytes.length) {
    const streamIdx = indexOfAscii(bytes, "stream", searchPos);
    if (streamIdx === -1) break;

    // Look backwards up to 400 bytes for the object dictionary
    const dictStart = Math.max(0, streamIdx - 400);
    const dictText = bytesToLatin1(bytes.subarray(dictStart, streamIdx));
    const isImage = /\/Subtype\s*\/Image\b/.test(dictText);
    const isFlate = /\/FlateDecode\b/.test(dictText);

    // Per PDF spec, stream keyword is followed by CRLF or LF
    let dataStart = streamIdx + 6;
    if (bytes[dataStart] === 0x0d && bytes[dataStart + 1] === 0x0a) dataStart += 2;
    else if (bytes[dataStart] === 0x0a || bytes[dataStart] === 0x0d) dataStart += 1;
    else {
      searchPos = streamIdx + 6;
      continue;
    }

    const endIdx = indexOfAscii(bytes, "endstream", dataStart);
    if (endIdx === -1) break;
    searchPos = endIdx + 9;

    if (isImage) continue;

    // Trim trailing newline immediately preceding endstream
    let dataEnd = endIdx;
    while (dataEnd > dataStart && (bytes[dataEnd - 1] === 0x0a || bytes[dataEnd - 1] === 0x0d)) {
      dataEnd -= 1;
    }

    const rawSlice = bytes.subarray(dataStart, dataEnd);
    streamsScanned += 1;

    let decodedText = "";
    if (isFlate) {
      const inflated = await inflateBytes(rawSlice);
      if (inflated) {
        flateStreamsDecompressed += 1;
        decodedText = bytesToLatin1(inflated);
      }
    } else {
      decodedText = bytesToLatin1(rawSlice);
    }

    if (decodedText && decodedText.includes("BT")) {
      const textChunk = extractTextFromContentStream(decodedText);
      if (textChunk) extractedBlocks.push(textChunk);
    }
  }

  const fullText = extractedBlocks.join("\n").replace(/\n{3,}/g, "\n\n").trim();

  if (!fullText || fullText.replace(/[^A-Za-z0-9]/g, "").length < 8) {
    return {
      ok: false,
      scannedOrEncrypted: true,
      text: "",
      pageCount,
      streamsScanned,
      flateStreamsDecompressed,
      bytesRead: bytes.length,
      reason:
        "No selectable text layer was found — this appears to be a scanned image-only PDF (or custom CID font encoding). Copy-paste the lease excerpt or convert to text locally; LeaseLight never sends files to cloud OCR.",
    };
  }

  return {
    ok: true,
    scannedOrEncrypted: false,
    text: fullText,
    pageCount,
    streamsScanned,
    flateStreamsDecompressed,
    bytesRead: bytes.length,
    reason: null,
  };
}

/**
 * Deterministically parse key lease numbers and jurisdiction clues from raw text
 * dropped via `.txt`, `.md`, or `.pdf` file intake.
 */
export function extractLeaseSignals(rawText) {
  const text = String(rawText || "");
  const parseMoney = (match) => {
    if (!match) return null;
    const n = Number(String(match).replace(/,/g, ""));
    return Number.isFinite(n) && n >= 0 ? n : null;
  };

  let jurisdiction = null;
  if (/\b(?:california|san francisco|los angeles|oakland|san diego|ca\s+civ|ab\s*12|1950\.5)\b/i.test(text)) {
    jurisdiction = "US-CA";
  } else if (/\b(?:new york|brooklyn|manhattan|queens|bronx|nyc|hstpa|7-108|238-a)\b/i.test(text)) {
    jurisdiction = "US-NYC";
  } else if (/\b(?:texas|austin|dallas|houston|san antonio|tx\s+prop|92\.103|92\.019)\b/i.test(text)) {
    jurisdiction = "US-TX";
  } else if (/\b(?:massachusetts|boston|cambridge|somerville|brookline|back bay|m\.?g\.?l\.?|c\.?\s*186\s*§?\s*15b|186\s+§?\s*15b)\b/i.test(text)) {
    jurisdiction = "US-MA";
  } else if (/\b(?:washington|seattle|bellevue|tacoma|spokane|capitol hill|rcw\s*59\.18)\b/i.test(text)) {
    jurisdiction = "US-WA";
  } else if (/\b(?:england|london|uk|united kingdom|camden|manchester|tenant fees act|£|gbp|shorthold)\b/i.test(text)) {
    jurisdiction = "UK-ENG";
  }

  const rentMatch = text.match(
    /(?:monthly\s+rent|base\s+rent|rent\s+of|rent)\s*(?:is|of|:|=)?\s*[$£]?\s*([0-9][0-9,]*(?:\.\d{1,2})?)/i
  );
  const depositMatch = text.match(
    /(?:security\s+deposit|tenancy\s+deposit|damage\s+deposit|deposit)\s*(?:is|of|:|=)?\s*[$£]?\s*([0-9][0-9,]*(?:\.\d{1,2})?)/i
  );
  const returnDaysMatch = text.match(
    /(?:refund(?:ed|able)?|return(?:ed)?|held(?:\s+up\s+to)?|itemiz\w+)[^.\n]{0,40}?\b(\d{1,3})\s*(?:calendar\s+)?days?\b/i
  );
  const entryHoursMatch = text.match(
    /(?:entry|enter|inspection|access)[^.\n]{0,45}?\b(\d{1,3})\s*(?:hours?|hrs?)\b/i
  );
  const lateFeeMatch = text.match(
    /(?:late\s+(?:rent\s+)?fee|default\s+fee)[^.\n]{0,25}?[$£]\s*([0-9][0-9,]*(?:\.\d{1,2})?)/i
  );
  const appFeeMatch = text.match(
    /(?:application|credit[\s-]check|screening|admin(?:istration)?|check[\s-]in)\s+fee[^.\n]{0,25}?[$£]\s*([0-9][0-9,]*(?:\.\d{1,2})?)/i
  );

  return {
    jurisdiction,
    monthlyRent: parseMoney(rentMatch?.[1]),
    securityDeposit: parseMoney(depositMatch?.[1]),
    depositReturnDays: returnDaysMatch ? Number(returnDaysMatch[1]) : null,
    entryNoticeHours: entryHoursMatch ? Number(entryHoursMatch[1]) : null,
    lateFeeAmount: parseMoney(lateFeeMatch?.[1]),
    applicationFeeAmount: parseMoney(appFeeMatch?.[1]),
  };
}

function toPdfLatin1String(text) {
  return String(text || "")
    .replace(/[\u2014\u2013]/g, "-")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/\u00D7/g, "x")
    .replace(/[^\x09\x0A\x0D\x20-\xFF]/g, " ");
}

function escapePdfLiteral(str) {
  return toPdfLatin1String(str)
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function latin1ToBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

function wrapLines(text, maxChars = 84) {
  const words = toPdfLatin1String(text).replace(/\s+/g, " ").trim().split(" ").filter(Boolean);
  const lines = [];
  let current = "";
  for (const word of words) {
    if (!current) {
      current = word;
    } else if (current.length + 1 + word.length <= maxChars) {
      current += ` ${word}`;
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

/**
 * Synthesizes a valid standards-compliant binary `%PDF-1.4` byte buffer in browser RAM
 * from a lease sample or custom lease terms object (complete with Helvetica font,
 * wrapped BT/ET content streams, accurate xref byte-offset table, trailer, and %%EOF).
 * Zero network calls — ideal for 1-click live binary PDF extraction verification.
 */
export function buildSamplePdfBytes(sample = {}) {
  const title = sample.title || "Residential Lease Agreement (Synthesized %PDF-1.4)";
  const body =
    sample.leaseExcerpt ||
    `RESIDENTIAL LEASE AGREEMENT (${sample.jurisdiction || "US-CA"}). Monthly rent is $${sample.monthlyRent || 3000}. Security deposit of $${sample.securityDeposit || 6000} shall be refunded within ${sample.depositReturnDays || 45} days after move-out.`;

  const titleLines = wrapLines(title, 64);
  const bodyLines = wrapLines(body, 84);

  const streamParts = [];
  // Title text object
  let y = 748;
  streamParts.push("BT");
  streamParts.push("/F1 13 Tf");
  streamParts.push(`54 ${y} Td`);
  titleLines.forEach((line, idx) => {
    if (idx > 0) streamParts.push("0 -17 Td");
    streamParts.push(`(${escapePdfLiteral(line)}) Tj`);
  });
  streamParts.push("ET");

  // Body text object (uses Td line stepping so wrapped sentences stay intact on extraction)
  y = 748 - titleLines.length * 17 - 18;
  streamParts.push("BT");
  streamParts.push("/F1 10.5 Tf");
  streamParts.push(`54 ${y} Td`);
  bodyLines.forEach((line, idx) => {
    if (idx > 0) streamParts.push("0 -15 Td");
    streamParts.push(`(${escapePdfLiteral(line)}) Tj`);
  });
  streamParts.push("ET");

  const contentStream = `${streamParts.join("\n")}\n`;
  const contentByteLen = latin1ToBytes(contentStream).length;

  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    `5 0 obj\n<< /Length ${contentByteLen} >>\nstream\n${contentStream}endstream\nendobj\n`,
  ];

  // Binary %PDF-1.4 header with high-bit binary comment line per PDF 1.4 §3.4.1
  let doc = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(doc.length);
    doc += obj;
  }

  const xrefOffset = doc.length;
  doc += `xref\n0 ${objects.length + 1}\n`;
  doc += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    doc += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  doc += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return latin1ToBytes(doc);
}

/**
 * Synthesizes a valid binary `%PDF-1.4` Blob strictly in browser RAM.
 */
export function generateSamplePdfBlob(sample = {}) {
  const bytes = buildSamplePdfBytes(sample);
  return new Blob([bytes], { type: "application/pdf" });
}
