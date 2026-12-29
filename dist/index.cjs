Object.defineProperty(exports, Symbol.toStringTag, { value: "Module" });
// src/internal.ts
let utf8Encoder;
let utf8Decoder;
let utf8FatalDecoder;
const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_CODES = /* @__PURE__ */ Uint8Array.from(B64_ALPHABET, (ch) => ch.charCodeAt(0));
const B64_VALUES = /* @__PURE__ */ Uint8Array.from({ length: 128 }, (_, code) => B64_ALPHABET.indexOf(String.fromCharCode(code)));
const HEX_TABLE = /* @__PURE__ */ Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));
const B64URL_DECODE_OPTS = { alphabet: "base64url" };
const B64URL_DISALLOWED = /[=\t\n\f\r ]/;
function hasOwn(obj, key) {
	return Object.prototype.hasOwnProperty.call(obj, key);
}
function encodeUtf8(text) {
	if (!utf8Encoder) utf8Encoder = new TextEncoder();
	return utf8Encoder.encode(text);
}
function decodeUtf8(bytes) {
	if (!utf8Decoder) utf8Decoder = new TextDecoder("utf-8", { ignoreBOM: true });
	return utf8Decoder.decode(bytes);
}
function decodeUtf8Fatal(bytes) {
	if (!utf8FatalDecoder) try {
		utf8FatalDecoder = new TextDecoder("utf-8", {
			fatal: true,
			ignoreBOM: true
		});
	} catch (_unused) {
		utf8FatalDecoder = new TextDecoder("utf-8", { ignoreBOM: true });
	}
	return utf8FatalDecoder.decode(bytes);
}
function isWellFormedString(value) {
	for (let i = 0; i < value.length; i++) {
		const code = value.charCodeAt(i);
		if (code >= 55296 && code <= 57343) {
			if (code > 56319 || i + 1 >= value.length) return false;
			const next = value.charCodeAt(++i);
			if (next < 56320 || next > 57343) return false;
		}
	}
	return true;
}
function timingSafeEqual(a, b) {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
	return diff === 0;
}
function encodeHex(bytes) {
	if (bytes.toHex) return bytes.toHex();
	let out = "";
	for (let i = 0; i < bytes.length; i++) out += HEX_TABLE[bytes[i]];
	return out;
}
function decodeBase64urlBody(body) {
	const len = body.length;
	if (len > 96 && Uint8Array.fromBase64) return Uint8Array.fromBase64(body, B64URL_DECODE_OPTS);
	const rem = len & 3;
	const mainEnd = len - rem;
	const out = new Uint8Array(Math.floor(len * 3 / 4));
	let i = 0;
	let j = 0;
	for (; i < mainEnd; i += 4, j += 3) {
		const v0 = B64_VALUES[body.charCodeAt(i)];
		const v1 = B64_VALUES[body.charCodeAt(i + 1)];
		const v2 = B64_VALUES[body.charCodeAt(i + 2)];
		const v3 = B64_VALUES[body.charCodeAt(i + 3)];
		out[j] = v0 << 2 | v1 >> 4;
		out[j + 1] = v1 << 4 | v2 >> 2;
		out[j + 2] = v2 << 6 | v3;
	}
	if (rem === 2) out[j] = B64_VALUES[body.charCodeAt(i)] << 2 | B64_VALUES[body.charCodeAt(i + 1)] >> 4;
	else if (rem === 3) {
		const v1 = B64_VALUES[body.charCodeAt(i + 1)];
		out[j] = B64_VALUES[body.charCodeAt(i)] << 2 | v1 >> 4;
		out[j + 1] = v1 << 4 | B64_VALUES[body.charCodeAt(i + 2)] >> 2;
	}
	return out;
}
function tryDecodeBase64url(text) {
	const len = text.length;
	const rem = len & 3;
	if (rem === 1) return void 0;
	if (len > 96 && Uint8Array.fromBase64) {
		if (B64URL_DISALLOWED.test(text)) return void 0;
		try {
			return Uint8Array.fromBase64(text, B64URL_DECODE_OPTS);
		} catch (_unused2) {
			return;
		}
	}
	const out = new Uint8Array(Math.floor(len * 3 / 4));
	const mainEnd = len - rem;
	let highBits = 0;
	let invalid = 0;
	let i = 0;
	let j = 0;
	for (; i < mainEnd; i += 4, j += 3) {
		const c0 = text.charCodeAt(i);
		const c1 = text.charCodeAt(i + 1);
		const c2 = text.charCodeAt(i + 2);
		const c3 = text.charCodeAt(i + 3);
		highBits |= c0 | c1 | c2 | c3;
		const v0 = B64_VALUES[c0 & 127];
		const v1 = B64_VALUES[c1 & 127];
		const v2 = B64_VALUES[c2 & 127];
		const v3 = B64_VALUES[c3 & 127];
		invalid |= v0 | v1 | v2 | v3;
		out[j] = v0 << 2 | v1 >> 4;
		out[j + 1] = v1 << 4 | v2 >> 2;
		out[j + 2] = v2 << 6 | v3;
	}
	if (rem === 2) {
		const c0 = text.charCodeAt(i);
		const c1 = text.charCodeAt(i + 1);
		highBits |= c0 | c1;
		const v0 = B64_VALUES[c0 & 127];
		const v1 = B64_VALUES[c1 & 127];
		invalid |= v0 | v1;
		out[j] = v0 << 2 | v1 >> 4;
	} else if (rem === 3) {
		const c0 = text.charCodeAt(i);
		const c1 = text.charCodeAt(i + 1);
		const c2 = text.charCodeAt(i + 2);
		highBits |= c0 | c1 | c2;
		const v0 = B64_VALUES[c0 & 127];
		const v1 = B64_VALUES[c1 & 127];
		const v2 = B64_VALUES[c2 & 127];
		invalid |= v0 | v1 | v2;
		out[j] = v0 << 2 | v1 >> 4;
		out[j + 1] = v1 << 4 | v2 >> 2;
	}
	return invalid < 64 && highBits < 128 ? out : void 0;
}
function decodeCanonicalBase64url(text) {
	const rem = text.length & 3;
	if (rem === 1) return void 0;
	if (rem !== 0) {
		const last = text.charCodeAt(text.length - 1);
		if (last > 127) return void 0;
		const val = B64_VALUES[last];
		if (val > 63 || (val & (rem === 2 ? 15 : 3)) !== 0) return void 0;
	}
	return tryDecodeBase64url(text);
}
const typedArrayTagDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(/* @__PURE__ */ Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag);
const arrayBufferByteLengthDesc = /* @__PURE__ */ Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength");
function isArrayBuffer(value) {
	if (value instanceof ArrayBuffer) return true;
	if (Object.prototype.toString.call(value) !== "[object ArrayBuffer]") return false;
	try {
		var _arrayBufferByteLengt;
		arrayBufferByteLengthDesc === null || arrayBufferByteLengthDesc === void 0 || (_arrayBufferByteLengt = arrayBufferByteLengthDesc.get) === null || _arrayBufferByteLengt === void 0 || _arrayBufferByteLengt.call(value);
		return true;
	} catch (_unused3) {
		return false;
	}
}
function isUint8Array(value) {
	var _typedArrayTagDesc$ge;
	if (value instanceof Uint8Array) return true;
	return ArrayBuffer.isView(value) && (typedArrayTagDesc === null || typedArrayTagDesc === void 0 || (_typedArrayTagDesc$ge = typedArrayTagDesc.get) === null || _typedArrayTagDesc$ge === void 0 ? void 0 : _typedArrayTagDesc$ge.call(value)) === "Uint8Array";
}
function isObject(value) {
	return typeof value === "object" && value !== null && !Array.isArray(value) && !ArrayBuffer.isView(value) && !isArrayBuffer(value);
}
function copyBytes(value) {
	if (!isUint8Array(value)) return void 0;
	try {
		return new Uint8Array(value);
	} catch (_unused4) {
		return;
	}
}
// src/utils.ts
const B64URL_ENCODE_OPTS = {
	alphabet: "base64url",
	omitPadding: true
};
const stringToBuffer = (value) => {
	return encodeUtf8(value);
};
const bufferToString = (value) => {
	return decodeUtf8(value);
};
const base64urlDecode = (input) => {
	let end = input.length;
	if (end > 0 && end % 4 === 0 && input.charCodeAt(end - 1) === 61) {
		end--;
		if (end > 0 && input.charCodeAt(end - 1) === 61) end--;
	}
	const len = end;
	if (len % 4 === 1) throw new TypeError("Invalid base64 string length.");
	const body = end === input.length ? input : input.slice(0, end);
	for (let i = 0; i < len; i++) {
		const code = body.charCodeAt(i);
		if (code > 127 || B64_VALUES[code] > 63) throw new TypeError(`Invalid character ${body[i]} in base64 string.`);
	}
	return decodeBase64urlBody(body);
};
const base64urlEncode = (input) => {
	const bytes = typeof input === "string" ? stringToBuffer(input) : input;
	if (bytes.toBase64) return bytes.toBase64(B64URL_ENCODE_OPTS);
	const len = bytes.length;
	const out = new Uint8Array(Math.ceil(len * 4 / 3));
	let i = 0;
	let j = 0;
	for (; i + 2 < len; i += 3) {
		const n = bytes[i] << 16 | bytes[i + 1] << 8 | bytes[i + 2];
		out[j++] = B64_CODES[n >> 18];
		out[j++] = B64_CODES[n >> 12 & 63];
		out[j++] = B64_CODES[n >> 6 & 63];
		out[j++] = B64_CODES[n & 63];
	}
	if (i < len) {
		const n = bytes[i] << 16 | (i + 1 < len ? bytes[i + 1] << 8 : 0);
		out[j++] = B64_CODES[n >> 18];
		out[j++] = B64_CODES[n >> 12 & 63];
		if (i + 1 < len) out[j] = B64_CODES[n >> 6 & 63];
	}
	return bufferToString(out);
};
// src/index.ts
const MAX_UINT32 = 0xffffffff;
const defaults = {
	encryption: {
		saltBits: 256,
		algorithm: "aes-256-cbc",
		iterations: 1,
		minPasswordlength: 32
	},
	integrity: {
		saltBits: 256,
		algorithm: "sha256",
		iterations: 1,
		minPasswordlength: 32
	},
	ttl: 0,
	timestampSkewSec: 60,
	localtimeOffsetMsec: 0
};
const clone = (options) => ({
	...options,
	encryption: { ...options.encryption },
	integrity: { ...options.integrity }
});
const algorithms = /* @__PURE__ */ Object.freeze({
	"aes-128-ctr": /* @__PURE__ */ Object.freeze({
		keyBits: 128,
		ivBits: 128,
		name: "AES-CTR"
	}),
	"aes-256-cbc": /* @__PURE__ */ Object.freeze({
		keyBits: 256,
		ivBits: 128,
		name: "AES-CBC"
	}),
	"sha256": /* @__PURE__ */ Object.freeze({
		keyBits: 256,
		name: "SHA-256"
	})
});
const macFormatVersion = "2";
const macPrefix = "Fe26.2";
const randomBits = (_crypto, bits) => {
	if (!Number.isFinite(bits) || bits < 1) throw new Error("Invalid random bits count");
	const bytes = new Uint8Array(Math.ceil(bits / 8));
	_crypto.getRandomValues(bytes);
	return bytes;
};
function resolveAlgorithm(name, expected) {
	if (typeof name !== "string" || !hasOwn(algorithms, name)) throw new Error(`Unknown algorithm: ${String(name)}`);
	const alg = name;
	const isHmac = alg === "sha256";
	if (expected === "encryption" && isHmac || expected === "integrity" && !isHmac) throw new Error(`Unknown algorithm: ${alg}`);
	if (alg === "sha256") {
		const spec = algorithms.sha256;
		return {
			keyBits: spec.keyBits,
			ivBits: void 0,
			keyParams: {
				name: "HMAC",
				hash: spec.name,
				length: spec.keyBits
			},
			isHmac: true
		};
	}
	const spec = algorithms[alg];
	const keyParams = spec.name === "AES-CTR" ? {
		name: "AES-CTR",
		length: spec.keyBits
	} : {
		name: "AES-CBC",
		length: spec.keyBits
	};
	return {
		keyBits: spec.keyBits,
		ivBits: spec.ivBits,
		keyParams,
		isHmac: false
	};
}
function validatePasswordStepOptions(options) {
	var _options$minPasswordl;
	const { iterations } = options;
	const minPasswordlength = (_options$minPasswordl = options.minPasswordlength) !== null && _options$minPasswordl !== void 0 ? _options$minPasswordl : 0;
	if (!Number.isSafeInteger(iterations) || iterations < 1 || iterations > MAX_UINT32) throw new Error("Bad options: iterations");
	if (!Number.isSafeInteger(minPasswordlength) || minPasswordlength < 0) throw new Error("Bad options: minPasswordlength");
	return {
		iterations,
		minPasswordlength
	};
}
function snapshotSecret(password) {
	if (typeof password === "string") {
		if (password.length === 0) throw new Error("Empty password");
		return password;
	}
	const copied = copyBytes(password);
	if (!copied || copied.length === 0) throw new Error("Empty password");
	return copied;
}
function zeroSecret(secret) {
	if (typeof secret !== "string") secret.fill(0);
}
function importPbkdf2BaseKey(_crypto, password) {
	return _crypto.subtle.importKey("raw", encodeUtf8(password), { name: "PBKDF2" }, false, ["deriveKey"]);
}
function sharedPbkdf2BaseKey(_crypto, a, b) {
	if (typeof a !== "string" || a !== b) return void 0;
	let shared;
	return () => {
		if (!shared) shared = importPbkdf2BaseKey(_crypto, a);
		return shared;
	};
}
async function deriveOrImportKey(_crypto, secret, options, alg, usages, getBaseKey) {
	let iv;
	const { iv: optIv } = options;
	if (optIv != null) {
		const copiedIv = copyBytes(optIv);
		if (!copiedIv) throw new Error("Bad options: iv");
		iv = copiedIv;
	} else if (alg.ivBits !== void 0) iv = randomBits(_crypto, alg.ivBits);
	if (typeof secret === "string") {
		const { iterations, minPasswordlength } = validatePasswordStepOptions(options);
		if (secret.length < minPasswordlength) throw new Error(`Password string too short (min ${minPasswordlength} characters required)`);
		let { salt = "" } = options;
		if (!salt) {
			const { saltBits = 0 } = options;
			if (!saltBits) throw new Error("Missing salt and saltBits options");
			salt = encodeHex(randomBits(_crypto, saltBits));
		}
		const baseKey = await (getBaseKey ? getBaseKey() : importPbkdf2BaseKey(_crypto, secret));
		const pbkdf2Params = {
			name: "PBKDF2",
			hash: "SHA-1",
			salt: encodeUtf8(salt),
			iterations
		};
		return {
			key: await _crypto.subtle.deriveKey(pbkdf2Params, baseKey, alg.keyParams, false, usages),
			salt,
			iv
		};
	}
	if (secret.length < alg.keyBits / 8) throw new Error("Key buffer (password) too small");
	const importParams = alg.isHmac ? {
		name: "HMAC",
		hash: "SHA-256"
	} : alg.keyParams;
	return {
		key: await _crypto.subtle.importKey("raw", secret, importParams, false, usages),
		salt: "",
		iv
	};
}
const generateKey = async (_crypto, password, options) => {
	const secret = snapshotSecret(password);
	if (!isObject(options)) throw new Error("Bad options");
	const alg = resolveAlgorithm(options.algorithm);
	return deriveOrImportKey(_crypto, secret, options, alg, alg.isHmac ? ["sign", "verify"] : ["encrypt", "decrypt"]);
};
function cipherParams(algorithm, iv) {
	return algorithm === "aes-128-ctr" ? {
		name: "AES-CTR",
		counter: iv,
		length: 128
	} : {
		name: "AES-CBC",
		iv
	};
}
function toDataBytes(data) {
	const bytes = typeof data === "string" ? encodeUtf8(data) : copyBytes(data);
	if (!bytes) throw new TypeError("Data must be a string or Uint8Array");
	return bytes;
}
const encrypt = async (_crypto, password, options, data) => {
	const secret = snapshotSecret(password);
	if (!isObject(options)) throw new Error("Bad options");
	const { algorithm } = options;
	const alg = resolveAlgorithm(algorithm, "encryption");
	const dataBytes = toDataBytes(data);
	const key = await deriveOrImportKey(_crypto, secret, options, alg, ["encrypt", "decrypt"]);
	const encrypted = await _crypto.subtle.encrypt(cipherParams(algorithm, key.iv), key.key, dataBytes);
	return {
		encrypted: new Uint8Array(encrypted),
		key
	};
};
const decrypt = async (_crypto, password, options, data) => {
	const secret = snapshotSecret(password);
	try {
		if (!isObject(options)) throw new Error("Bad options");
		const { algorithm } = options;
		const alg = resolveAlgorithm(algorithm, "encryption");
		const dataBytes = toDataBytes(data);
		const key = await deriveOrImportKey(_crypto, secret, options, alg, ["encrypt", "decrypt"]);
		const decrypted = await _crypto.subtle.decrypt(cipherParams(algorithm, key.iv), key.key, dataBytes);
		return bufferToString(new Uint8Array(decrypted));
	} finally {
		zeroSecret(secret);
	}
};
const hmacWithPassword = async (_crypto, password, options, data) => {
	const secret = snapshotSecret(password);
	try {
		if (!isObject(options)) throw new Error("Bad options");
		if (typeof data !== "string" || !isWellFormedString(data)) throw new TypeError("Data must be a well-formed string");
		const key = await deriveOrImportKey(_crypto, secret, options, resolveAlgorithm(options.algorithm, "integrity"), ["sign", "verify"]);
		const signed = await _crypto.subtle.sign({ name: "HMAC" }, key.key, encodeUtf8(data));
		return {
			digest: base64urlEncode(new Uint8Array(signed)),
			salt: key.salt
		};
	} finally {
		zeroSecret(secret);
	}
};
function normalizePassword(raw, readId) {
	if (typeof raw === "string" || isUint8Array(raw)) {
		const single = snapshotSecret(raw);
		return {
			id: "",
			encryption: single,
			integrity: single
		};
	}
	if (!isObject(raw)) throw new Error("Empty password");
	const id = readId ? raw.id : void 0;
	if (id !== void 0 && typeof id !== "string") throw new Error("Invalid password id");
	const { secret } = raw;
	if (secret != null) {
		const single = snapshotSecret(secret);
		return {
			id: id !== null && id !== void 0 ? id : "",
			encryption: single,
			integrity: single
		};
	}
	const encryption = snapshotSecret(raw.encryption);
	try {
		return {
			id: id !== null && id !== void 0 ? id : "",
			encryption,
			integrity: snapshotSecret(raw.integrity)
		};
	} catch (err) {
		zeroSecret(encryption);
		throw err;
	}
}
function pickStepOptions(step) {
	return {
		algorithm: step.algorithm,
		saltBits: step.saltBits,
		iterations: step.iterations,
		minPasswordlength: step.minPasswordlength
	};
}
function getNow(offset) {
	if (offset == null) return Date.now();
	if (typeof offset !== "number" || !Number.isFinite(offset)) throw new Error("Bad options: localtimeOffsetMsec");
	return Math.floor(Date.now() + offset);
}
const seal = async (_crypto, object, password, options) => {
	var _options$ttl;
	if (!password) throw new Error("Empty password");
	if (!isObject(options)) throw new Error("Bad options");
	const now = getNow(options.localtimeOffsetMsec);
	const ttl = (_options$ttl = options.ttl) !== null && _options$ttl !== void 0 ? _options$ttl : 0;
	if (!Number.isFinite(ttl) || Math.abs(ttl) >= 1e21) throw new Error("Bad options: ttl");
	const objectString = JSON.stringify(object);
	const { id, encryption, integrity } = normalizePassword(password, true);
	try {
		if (id && !/^\w+$/.test(id)) throw new Error("Invalid password id");
		const { encryption: encStep, integrity: intStep } = options;
		if (!isObject(encStep) || !isObject(intStep)) throw new Error("Bad options");
		const encOpts = pickStepOptions(encStep);
		const intOpts = pickStepOptions(intStep);
		const encAlg = resolveAlgorithm(encOpts.algorithm, "encryption");
		const intAlg = resolveAlgorithm(intOpts.algorithm, "integrity");
		const getBaseKey = sharedPbkdf2BaseKey(_crypto, encryption, integrity);
		const [encKey, intKey] = await Promise.all([deriveOrImportKey(_crypto, encryption, encOpts, encAlg, ["encrypt"], getBaseKey), deriveOrImportKey(_crypto, integrity, intOpts, intAlg, ["sign"], getBaseKey)]);
		const encrypted = new Uint8Array(await _crypto.subtle.encrypt(cipherParams(encOpts.algorithm, encKey.iv), encKey.key, toDataBytes(objectString)));
		const encryptedB64 = base64urlEncode(encrypted);
		const iv = base64urlEncode(encKey.iv);
		const expiration = ttl ? Math.floor(now + ttl) : "";
		const macBaseString = `${macPrefix}*${id}*${encKey.salt}*${iv}*${encryptedB64}*${expiration}`;
		const signed = await _crypto.subtle.sign({ name: "HMAC" }, intKey.key, encodeUtf8(macBaseString));
		return `${macBaseString}*${intKey.salt}*${base64urlEncode(new Uint8Array(signed))}`;
	} finally {
		zeroSecret(encryption);
		zeroSecret(integrity);
	}
};
const unseal = async (_crypto, sealed, password, options) => {
	var _options$timestampSke;
	if (!password) throw new Error("Empty password");
	if (!isObject(options)) throw new Error("Bad options");
	const now = getNow(options.localtimeOffsetMsec);
	const timestampSkewSec = (_options$timestampSke = options.timestampSkewSec) !== null && _options$timestampSke !== void 0 ? _options$timestampSke : 60;
	if (!Number.isFinite(timestampSkewSec)) throw new Error("Bad options: timestampSkewSec");
	const parts = typeof sealed === "string" ? sealed.split("*", 9) : [];
	if (parts.length !== 8) throw new Error("Incorrect number of sealed components");
	const [prefix, rawPasswordId, encryptionSalt, encryptionIv, encryptedB64, expiration, hmacSalt, hmac] = parts;
	if ("Fe26.2" !== prefix) throw new Error("Wrong mac prefix");
	if (expiration) {
		if (!/^\d+$/.test(expiration)) throw new Error("Invalid expiration");
		if (Number.parseInt(expiration, 10) <= now - timestampSkewSec * 1e3) throw new Error("Expired seal");
	}
	const passwordId = rawPasswordId || "default";
	let rawPass;
	if (typeof password === "string" || isUint8Array(password)) rawPass = password;
	else if (isObject(password)) {
		const entry = hasOwn(password, passwordId) ? password[passwordId] : void 0;
		if (!entry) {
			if (!/^\w+$/.test(passwordId)) throw new Error("Cannot find password: [invalid]");
			const label = passwordId.length > 64 ? `${passwordId.slice(0, 64)}...` : passwordId;
			throw new Error(`Cannot find password: ${label}`);
		}
		rawPass = entry;
	} else throw new Error("Empty password");
	const { encryption, integrity } = normalizePassword(rawPass, false);
	try {
		const { encryption: encStep, integrity: intStep } = options;
		if (!isObject(encStep) || !isObject(intStep)) throw new Error("Bad options");
		const encOpts = pickStepOptions(encStep);
		const intOpts = pickStepOptions(intStep);
		const intAlg = resolveAlgorithm(intOpts.algorithm, "integrity");
		const encAlg = resolveAlgorithm(encOpts.algorithm, "encryption");
		if (typeof integrity !== "string" && hmacSalt !== "") throw new Error("Bad hmac value");
		const tag = decodeCanonicalBase64url(hmac);
		if (!tag || tag.length !== 32) throw new Error("Bad hmac value");
		const getBaseKey = sharedPbkdf2BaseKey(_crypto, integrity, encryption);
		const macKey = await deriveOrImportKey(_crypto, integrity, {
			...intOpts,
			salt: hmacSalt
		}, intAlg, ["sign"], getBaseKey);
		const macBaseString = `${prefix}*${rawPasswordId}*${encryptionSalt}*${encryptionIv}*${encryptedB64}*${expiration}`;
		if (!timingSafeEqual(new Uint8Array(await _crypto.subtle.sign({ name: "HMAC" }, macKey.key, encodeUtf8(macBaseString))), tag)) throw new Error("Bad hmac value");
		const encrypted = base64urlDecode(encryptedB64);
		const iv = base64urlDecode(encryptionIv);
		const encKey = await deriveOrImportKey(_crypto, encryption, {
			...encOpts,
			salt: encryptionSalt,
			iv
		}, encAlg, ["decrypt"], getBaseKey);
		const decrypted = decodeUtf8Fatal(await _crypto.subtle.decrypt(cipherParams(encOpts.algorithm, encKey.iv), encKey.key, encrypted));
		if (decrypted) return JSON.parse(decrypted);
		return null;
	} finally {
		zeroSecret(encryption);
		zeroSecret(integrity);
	}
};
exports.algorithms = algorithms;
exports.base64urlDecode = base64urlDecode;
exports.base64urlEncode = base64urlEncode;
exports.bufferToString = bufferToString;
exports.clone = clone;
exports.decrypt = decrypt;
exports.defaults = defaults;
exports.encrypt = encrypt;
exports.generateKey = generateKey;
exports.hmacWithPassword = hmacWithPassword;
exports.macFormatVersion = macFormatVersion;
exports.macPrefix = macPrefix;
exports.randomBits = randomBits;
exports.seal = seal;
exports.stringToBuffer = stringToBuffer;
exports.unseal = unseal;
