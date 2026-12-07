import { generateKeyPairSync, createECDH, createHash } from "crypto";
const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const ecdh = createECDH("prime256v1");
const h = createHash("sha1");
const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
