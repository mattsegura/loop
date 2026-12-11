// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Generic HTTP/1.1 framing over any bidirectional Duplex stream (such as LoopNet streams).
//
// Supports BOTH fast buffered JSON/REST calls AND true chunked/SSE streaming (live LLM
// token streaming, MCP Streamable HTTP SSE, large transfers) with zero extra TCP ports.

import http from 'node:http';
import { PassThrough } from 'node:stream';

const MAX_HEADER_BYTES = 64 * 1024;
const MAX_BUFFERED_BODY_BYTES = 16 * 1024 * 1024;
const MAX_CHUNK_LINE_BYTES = 1024;

function toBuffer(chunk, encoding = 'utf8') {
  if (Buffer.isBuffer(chunk)) return chunk;
  if (ArrayBuffer.isView(chunk)) return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  if (chunk instanceof ArrayBuffer) return Buffer.from(chunk);
  return Buffer.from(String(chunk), encoding);
}

function normalizeHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (v === undefined || v === null) continue;
    const cleanKey = String(k).trim();
    if (!cleanKey || /[\r\n:]/.test(cleanKey)) continue;
    const cleanVal = String(v).replace(/[\r\n]+/g, ' ');
    out[cleanKey.toLowerCase()] = cleanVal;
  }
  return out;
}

function parseHeaderBlock(rawText) {
  const lines = rawText.split('\r\n');
  const startLine = lines.shift() || '';
  const headers = {};
  for (const line of lines) {
    if (!line) continue;
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (Object.hasOwn(headers, key)) {
      headers[key] = `${headers[key]}, ${val}`;
    } else {
      headers[key] = val;
    }
  }
  return { startLine, headers };
}

function isChunked(headers) {
  return String(headers['transfer-encoding'] || '')
    .toLowerCase()
    .split(',')
    .some((t) => t.trim() === 'chunked');
}

/**
 * Decodes an HTTP/1.1 chunked body incrementally, pushing each decoded payload chunk
 * immediately into `outStream` (enabling real-time SSE and LLM token streaming).
 */
function createChunkedDecoder(outStream) {
  let buf = Buffer.alloc(0);
  let state = 'size'; // 'size' | 'data' | 'crlf' | 'done'
  let remaining = 0;

  const processBuf = () => {
    while (state !== 'done') {
      if (state === 'size') {
        const nl = buf.indexOf('\r\n');
        if (nl === -1) {
          if (buf.length > MAX_CHUNK_LINE_BYTES) {
            outStream.destroy(new Error('Oversized chunk size line in HTTP stream.'));
          }
          return;
        }
        const sizeLine = buf.subarray(0, nl).toString('ascii').split(';')[0].trim();
        buf = buf.subarray(nl + 2);
        const size = Number.parseInt(sizeLine, 16);
        if (!Number.isFinite(size) || size < 0) {
          outStream.destroy(new Error(`Invalid HTTP chunk size "${sizeLine}".`));
          return;
        }
        if (size === 0) {
          state = 'done';
          outStream.end();
          return;
        }
        remaining = size;
        state = 'data';
      } else if (state === 'data') {
        if (buf.length === 0) return;
        const take = Math.min(remaining, buf.length);
        outStream.write(buf.subarray(0, take));
        buf = buf.subarray(take);
        remaining -= take;
        if (remaining === 0) state = 'crlf';
      } else if (state === 'crlf') {
        if (buf.length < 2) return;
        if (buf[0] !== 0x0d || buf[1] !== 0x0a) {
          outStream.destroy(new Error('Missing CRLF after HTTP chunk.'));
          return;
        }
        buf = buf.subarray(2);
        state = 'size';
      }
    }
  };

  return {
    push(chunk) {
      if (state === 'done' || !chunk || chunk.length === 0) return;
      buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
      processBuf();
    },
    eof() {
      if (state !== 'done') {
        outStream.destroy(new Error('Unexpected EOF inside chunked HTTP stream.'));
      }
    },
    isDone: () => state === 'done',
  };
}

/**
 * Reads HTTP/1.1 headers immediately and returns `{ startLine, headers, bodyStream }`
 * where `bodyStream` yields decoded body bytes live as they arrive (chunked, Content-Length, or EOF).
 */
function readHttpStream(stream, { headerTimeoutMs = 30_000 } = {}) {
  return new Promise((resolve, reject) => {
    let headerBuf = Buffer.alloc(0);
    let headersParsed = false;
    let bodyStream = null;
    let chunkDecoder = null;
    let expectedLen = null;
    let bodyReceived = 0;

    const timer = headerTimeoutMs > 0
      ? setTimeout(() => {
        if (!headersParsed) {
          cleanup();
          reject(new Error('HTTP-over-stream header read timed out.'));
        }
      }, headerTimeoutMs)
      : null;
    timer?.unref?.();

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      stream.off('data', onData);
      stream.off('end', onEnd);
      stream.off('error', onError);
      stream.off('close', onClose);
    };

    const feedBody = (buf) => {
      if (!buf || buf.length === 0 || !bodyStream || bodyStream.writableEnded || bodyStream.destroyed) return;
      if (chunkDecoder) {
        chunkDecoder.push(buf);
        if (chunkDecoder.isDone()) cleanup();
        return;
      }
      if (expectedLen !== null) {
        const take = Math.min(buf.length, expectedLen - bodyReceived);
        if (take > 0) {
          bodyStream.write(buf.subarray(0, take));
          bodyReceived += take;
        }
        if (bodyReceived >= expectedLen) {
          bodyStream.end();
          cleanup();
        }
        return;
      }
      bodyStream.write(buf);
    };

    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (!headersParsed) {
        headerBuf = headerBuf.length ? Buffer.concat([headerBuf, buf]) : buf;
        const marker = headerBuf.indexOf('\r\n\r\n');
        if (marker === -1) {
          if (headerBuf.length > MAX_HEADER_BYTES) {
            cleanup();
            reject(new Error('HTTP-over-stream headers exceed 64 KiB.'));
          }
          return;
        }
        headersParsed = true;
        if (timer) clearTimeout(timer);

        const rawHeaders = headerBuf.subarray(0, marker).toString('utf8');
        const rest = headerBuf.subarray(marker + 4);
        headerBuf = Buffer.alloc(0);

        const parsed = parseHeaderBlock(rawHeaders);
        bodyStream = new PassThrough();

        if (isChunked(parsed.headers)) {
          chunkDecoder = createChunkedDecoder(bodyStream);
        } else if (parsed.headers['content-length'] !== undefined) {
          const n = Number.parseInt(parsed.headers['content-length'], 10);
          if (!Number.isFinite(n) || n < 0) {
            cleanup();
            reject(new Error('Invalid Content-Length on HTTP-over-stream message.'));
            return;
          }
          expectedLen = n;
        }

        resolve({ ...parsed, bodyStream });

        if (expectedLen === 0) {
          bodyStream.end();
          cleanup();
        } else if (rest.length > 0) {
          feedBody(rest);
        }
      } else {
        feedBody(buf);
      }
    };

    const onEnd = () => {
      if (!headersParsed) {
        cleanup();
        reject(new Error('Stream ended before HTTP headers were received.'));
        return;
      }
      if (chunkDecoder) {
        chunkDecoder.eof();
      } else if (expectedLen !== null && bodyReceived < expectedLen) {
        bodyStream.destroy(new Error(`Truncated HTTP-over-stream body (${bodyReceived}/${expectedLen} bytes).`));
      } else if (bodyStream && !bodyStream.writableEnded) {
        bodyStream.end();
      }
      cleanup();
    };

    const onError = (err) => {
      if (!headersParsed) {
        cleanup();
        reject(err);
      } else if (bodyStream && !bodyStream.destroyed) {
        bodyStream.destroy(err);
        cleanup();
      }
    };

    const onClose = () => {
      if (!headersParsed || (bodyStream && !bodyStream.writableEnded && !bodyStream.destroyed)) {
        onEnd();
      }
    };

    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('error', onError);
    stream.on('close', onClose);
  });
}

async function collectStream(readable, maxBytes = MAX_BUFFERED_BODY_BYTES) {
  const chunks = [];
  let len = 0;
  for await (const chunk of readable) {
    const buf = toBuffer(chunk);
    len += buf.length;
    if (len > maxBytes) {
      throw new Error(`HTTP-over-stream body exceeds ${maxBytes} bytes.`);
    }
    chunks.push(buf);
  }
  return chunks.length ? Buffer.concat(chunks) : Buffer.alloc(0);
}

/**
 * Sends an HTTP/1.1 request over a Duplex stream.
 * - Default (`stream: false`): buffers body and returns `{ status, statusText, headers, body, text(), json() }`.
 * - Streaming (`stream: true`): resolves immediately once headers arrive with `{ status, statusText, headers, stream, text(), json() }`
 *   so callers can consume SSE / LLM tokens live chunk-by-chunk!
 */
export async function sendHttpOverStream(
  stream,
  {
    method = 'GET',
    path = '/',
    headers = {},
    body = null,
    stream: streamResponse = false,
    timeoutMs = 30_000,
    maxBodyBytes = MAX_BUFFERED_BODY_BYTES,
  } = {},
) {
  const cleanMethod = String(method || 'GET').toUpperCase();
  const cleanPath = String(path || '/').startsWith('/') ? String(path || '/') : `/${path}`;
  const hdrs = normalizeHeaders(headers);
  if (!hdrs.host) hdrs.host = 'loop.peer';
  hdrs.connection = 'close';

  const isAsyncStreamBody = body && typeof body === 'object' && !Buffer.isBuffer(body) && typeof body[Symbol.asyncIterator] === 'function';
  let bodyBuf = Buffer.alloc(0);

  if (isAsyncStreamBody) {
    hdrs['transfer-encoding'] = 'chunked';
    delete hdrs['content-length'];
  } else {
    if (body !== null && body !== undefined) {
      if (Buffer.isBuffer(body) || ArrayBuffer.isView(body) || body instanceof ArrayBuffer) bodyBuf = toBuffer(body);
      else if (typeof body === 'string') bodyBuf = Buffer.from(body, 'utf8');
      else {
        bodyBuf = Buffer.from(JSON.stringify(body), 'utf8');
        if (!hdrs['content-type']) hdrs['content-type'] = 'application/json';
      }
    }
    hdrs['content-length'] = String(bodyBuf.length);
  }

  const headLines = [`${cleanMethod} ${cleanPath} HTTP/1.1`];
  for (const [k, v] of Object.entries(hdrs)) {
    headLines.push(`${k}: ${v}`);
  }
  const headBuf = Buffer.from(`${headLines.join('\r\n')}\r\n\r\n`, 'utf8');

  const responseHeadPromise = readHttpStream(stream, { headerTimeoutMs: timeoutMs });

  if (isAsyncStreamBody) {
    stream.write(headBuf);
    (async () => {
      try {
        for await (const part of body) {
          const buf = toBuffer(part);
          if (buf.length === 0) continue;
          stream.write(Buffer.concat([Buffer.from(`${buf.length.toString(16)}\r\n`, 'ascii'), buf, Buffer.from('\r\n', 'ascii')]));
        }
        stream.end(Buffer.from('0\r\n\r\n', 'ascii'));
      } catch (err) {
        stream.destroy(err);
      }
    })();
  } else {
    stream.end(Buffer.concat([headBuf, bodyBuf]));
  }

  const resHead = await responseHeadPromise;
  const match = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(resHead.startLine);
  if (!match) {
    resHead.bodyStream.destroy();
    throw new Error(`Invalid HTTP response line over stream: "${resHead.startLine}".`);
  }
  const status = Number.parseInt(match[1], 10);
  const statusText = match[2] || http.STATUS_CODES[status] || '';

  if (streamResponse) {
    return {
      status,
      statusText,
      headers: resHead.headers,
      stream: resHead.bodyStream,
      text: async () => (await collectStream(resHead.bodyStream, maxBodyBytes)).toString('utf8'),
      json: async () => JSON.parse((await collectStream(resHead.bodyStream, maxBodyBytes)).toString('utf8')),
    };
  }

  const fullBody = await collectStream(resHead.bodyStream, maxBodyBytes);
  return {
    status,
    statusText,
    headers: resHead.headers,
    body: fullBody,
    text: () => fullBody.toString('utf8'),
    json: () => JSON.parse(fullBody.toString('utf8')),
  };
}

/**
 * Handles an incoming HTTP/1.1 request on a Duplex stream, passing `(req, res)`
 * to `handler(req, res)`.
 * - Calling `res.end(buf)` directly sends a single `Content-Length` response.
 * - Calling `res.flushHeaders()` or `res.write(chunk)` immediately streams HTTP/1.1
 *   chunked frames live over the peer stream (zero response buffering for SSE / LLMs!).
 */
export async function handleHttpOnStream(stream, handler, { timeoutMs = 30_000, maxBodyBytes = MAX_BUFFERED_BODY_BYTES } = {}) {
  let reqHead;
  try {
    reqHead = await readHttpStream(stream, { headerTimeoutMs: timeoutMs });
  } catch (err) {
    try {
      const body = Buffer.from(JSON.stringify({ ok: false, error: err.message }), 'utf8');
      stream.end(
        `HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n${body.toString('utf8')}`,
      );
    } catch {
      stream.destroy();
    }
    return;
  }

  const reqMatch = /^([A-Z]+)\s+(\S+)\s+HTTP\/\d+\.\d+$/.exec(reqHead.startLine);
  if (!reqMatch) {
    stream.end('HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
    return;
  }

  let reqBodyBuf;
  try {
    reqBodyBuf = await collectStream(reqHead.bodyStream, maxBodyBytes);
  } catch (err) {
    const body = Buffer.from(JSON.stringify({ ok: false, error: err.message }), 'utf8');
    stream.end(
      `HTTP/1.1 413 Payload Too Large\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n${body.toString('utf8')}`,
    );
    return;
  }

  const req = new PassThrough();
  req.end(reqBodyBuf);
  req.method = reqMatch[1];
  req.url = reqMatch[2];
  req.headers = reqHead.headers;
  req.body = reqBodyBuf;
  req.text = () => reqBodyBuf.toString('utf8');
  req.json = () => (reqBodyBuf.length ? JSON.parse(reqBodyBuf.toString('utf8')) : {});

  let statusCode = 200;
  let statusMessage = '';
  const resHeaders = {};
  let headersSent = false;
  let streamingChunked = false;
  let ended = false;

  const formatHead = () => {
    const reason = statusMessage || http.STATUS_CODES[statusCode] || 'OK';
    resHeaders.connection = 'close';
    const lines = [`HTTP/1.1 ${statusCode} ${reason}`];
    for (const [k, v] of Object.entries(resHeaders)) {
      lines.push(`${k}: ${v}`);
    }
    return Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'utf8');
  };

  const ensureStreamingHeaders = () => {
    if (headersSent) return;
    headersSent = true;
    if (resHeaders['content-length'] === undefined) {
      resHeaders['transfer-encoding'] = 'chunked';
      streamingChunked = true;
    }
    stream.write(formatHead());
  };

  const writeChunkedFrame = (buf) => {
    if (buf.length === 0) return;
    if (streamingChunked) {
      stream.write(Buffer.concat([Buffer.from(`${buf.length.toString(16)}\r\n`, 'ascii'), buf, Buffer.from('\r\n', 'ascii')]));
    } else {
      stream.write(buf);
    }
  };

  const res = {
    get statusCode() {
      return statusCode;
    },
    set statusCode(code) {
      statusCode = Number(code) || 200;
    },
    get headersSent() {
      return headersSent;
    },
    setHeader(name, value) {
      if (headersSent) return;
      resHeaders[String(name).toLowerCase()] = String(value);
    },
    getHeader(name) {
      return resHeaders[String(name).toLowerCase()];
    },
    writeHead(code, reasonOrHeaders, maybeHeaders) {
      if (headersSent) return res;
      statusCode = Number(code) || 200;
      if (typeof reasonOrHeaders === 'string') {
        statusMessage = reasonOrHeaders;
        Object.assign(resHeaders, normalizeHeaders(maybeHeaders));
      } else if (reasonOrHeaders && typeof reasonOrHeaders === 'object') {
        Object.assign(resHeaders, normalizeHeaders(reasonOrHeaders));
      }
      return res;
    },
    flushHeaders() {
      ensureStreamingHeaders();
    },
    write(chunk, encoding = 'utf8') {
      if (ended) return false;
      ensureStreamingHeaders();
      const buf = toBuffer(chunk, encoding);
      writeChunkedFrame(buf);
      return true;
    },
    end(chunk, encoding = 'utf8') {
      if (ended) return;
      ended = true;
      const buf = chunk !== undefined && chunk !== null ? toBuffer(chunk, encoding) : Buffer.alloc(0);

      if (!headersSent) {
        headersSent = true;
        delete resHeaders['transfer-encoding'];
        resHeaders['content-length'] = String(buf.length);
        stream.end(Buffer.concat([formatHead(), buf]));
        return;
      }

      if (buf.length > 0) writeChunkedFrame(buf);
      if (streamingChunked) {
        stream.end(Buffer.from('0\r\n\r\n', 'ascii'));
      } else {
        stream.end();
      }
    },
    json(data, code = statusCode) {
      res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(data));
    },
  };

  try {
    await handler(req, res);
    if (!ended) res.end();
  } catch (err) {
    if (!ended) {
      if (!headersSent) {
        res.json({ ok: false, error: String(err?.message || err) }, Number(err?.status) || 500);
      } else {
        stream.destroy(err);
      }
    }
  }
}
