import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';

export const MAX_SOURCE_BYTES = 256 * 1024;

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const fail = code => { throw new Error(code); };
const owns = (x, k) => Object.hasOwn(x, k);
const record = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const sourceExt = /\.(?:c|h|cc|hh|cpp|hpp|cxx|hxx)$/i;

// Match a standalone version header only at the start of the file.
// Includes the two historical Git LFS identifiers. An optional UTF-8 BOM
// or CRLF does not hide the header. This check does not alter the source.
const lfsHeader = /^\uFEFF?version[ \t]+(?:https:\/\/(?:git-lfs|hawser)\.github\.com\/spec\/v1|http:\/\/git-media\.io\/v\/2)[ \t]*(?:\r\n|[\r\n]|$)/u;

// Internal interface: entry comes from the verified tree; resource is the
// single embedded resource from a successful MCP reply. The adapter rejects
// tool errors, ambiguous envelopes and download links.
export function verifySourceResource(entry, resource, maxBytes = MAX_SOURCE_BYTES) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_SOURCE_BYTES)
    fail('INVALID_BYTE_LIMIT');

  if (!record(entry) || entry.type !== 'blob' ||
      !['100644', '100755'].includes(entry.mode)) fail('NOT_REGULAR_BLOB');
  if (typeof entry.path !== 'string' || !sourceExt.test(entry.path) ||
      /[\\\u0000-\u001f\u007f]/u.test(entry.path) ||
      entry.path.split('/').some(p => !p || p === '.' || p === '..'))
    fail('UNSUPPORTED_SOURCE_PATH');
  if (typeof entry.sha !== 'string' || !/^[a-f0-9]{40}$/.test(entry.sha))
    fail('INVALID_TREE_BLOB_ID');
  if (!record(resource)) fail('MISSING_RESOURCE');

  for (const obj of [entry, resource]) {
    for (const key of ['truncated', 'partial', 'incomplete']) {
      if (owns(obj, key) && obj[key] !== false) fail('INCOMPLETE_CONTENT');
    }
    if (owns(obj, 'size')) {
      if (!Number.isSafeInteger(obj.size) || obj.size < 0) fail('INVALID_SIZE');
      if (obj.size > maxBytes) fail('SOURCE_TOO_LARGE');
    }
  }
  if (owns(resource, 'sha') && resource.sha !== entry.sha)
    fail('REPORTED_SHA_MISMATCH');

  if (owns(resource, 'mimeType')) {
    if (typeof resource.mimeType !== 'string') fail('UNSUPPORTED_MEDIA');
    const mime = resource.mimeType.split(';', 1)[0].trim().toLowerCase();
    if (mime !== 'application/octet-stream' &&
        !/^text\/(?:plain|x-(?:c|h|c\+\+|csrc|chdr|c\+\+src|c\+\+hdr))$/.test(mime))
      fail('UNSUPPORTED_MEDIA');
  }

  const hasText = owns(resource, 'text');
  const hasBlob = owns(resource, 'blob');
  if (hasText === hasBlob) fail('EXPECTED_ONE_TEXT_OR_BLOB');

  let bytes;
  if (hasText) {
    const s = resource.text;
    if (typeof s !== 'string') fail('INVALID_TEXT');
    if (s.length > maxBytes || Buffer.byteLength(s, 'utf8') > maxBytes)
      fail('SOURCE_TOO_LARGE');
    if (!s.isWellFormed()) fail('INVALID_TEXT');
    bytes = Buffer.from(s, 'utf8');
  } else {
    const b64 = resource.blob;
    if (typeof b64 !== 'string') fail('INVALID_BASE64');
    if (b64.length > 4 * Math.ceil(maxBytes / 3)) fail('SOURCE_TOO_LARGE');
    bytes = Buffer.from(b64, 'base64');
    if (bytes.toString('base64') !== b64) fail('INVALID_BASE64');
  }

  if (bytes.length > maxBytes) fail('SOURCE_TOO_LARGE');
  for (const obj of [entry, resource]) {
    if (owns(obj, 'size') && obj.size !== bytes.length) fail('SIZE_MISMATCH');
  }

  const blobSha = createHash('sha1')
    .update(`blob ${bytes.length}\0`, 'ascii').update(bytes).digest('hex');
  if (blobSha !== entry.sha) fail('BLOB_SHA_MISMATCH');

  let source;
  try { source = utf8.decode(bytes); } catch { fail('INVALID_UTF8'); }
  if (!Buffer.from(source, 'utf8').equals(bytes)) fail('UTF8_ROUNDTRIP_MISMATCH');
  if (/[\u0000-\u0008\u000e-\u001f\u007f-\u009f]/u.test(source) ||
      /^(?:%PDF-|GIF87a|GIF89a)/.test(source)) fail('BINARY_CONTENT');
  if (!bytes.length) fail('EMPTY_SOURCE');

  // A valid Git blob can still be an LFS pointer. Reject it before dispatch.
  if (lfsHeader.test(source)) fail('GIT_LFS_POINTER');

  return Object.freeze({
    source, byteLength: bytes.length, blobSha,
    sourceSha256: createHash('sha256').update(bytes).digest('hex'),
  });
}
