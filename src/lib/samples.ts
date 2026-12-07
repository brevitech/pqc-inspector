import type { SourceFile } from './types'

// Small illustrative project used by "Try the demo". Not real code from any product.
export const DEMO_FILES: SourceFile[] = [
  {
    path: 'demo-app/backend/crypto_utils.py',
    text: `from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import hashlib

def new_keypair():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def legacy_fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

def sign(key, msg):
    return key.sign(msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
`,
  },
  {
    path: 'demo-app/server/session.js',
    text: `const crypto = require('crypto')

// Ephemeral key agreement for the session channel
const alice = crypto.createECDH('prime256v1')
alice.generateKeys()

const token = jwt.sign(payload, privateKey, { algorithm: 'RS256' })
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
`,
  },
  {
    path: 'demo-app/deploy/nginx.conf',
    text: `server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;
}
`,
  },
  {
    path: 'demo-app/legacy/Payments.java',
    text: `import javax.crypto.Cipher;
import java.security.KeyPairGenerator;

public class Payments {
    Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    java.security.Signature s = java.security.Signature.getInstance("SHA1withRSA");
}
`,
  },
  {
    path: 'demo-app/pq/kem.go',
    text: `package pq

import "crypto/mlkem"

func NewKey() (*mlkem.DecapsulationKey768, error) {
	// ML-KEM-768 (FIPS 203)
	return mlkem.GenerateKey768()
}
`,
  },
]
