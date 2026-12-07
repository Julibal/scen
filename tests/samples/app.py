import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
# rsa.generate_private_key(public_exponent=65537, key_size=4096)  (commented out, must be ignored)
key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
ec_key = ec.generate_private_key(ec.SECP256R1())
digest = hashlib.md5(b"data").hexdigest()
token = jwt.encode(payload, key, algorithm="RS256")
