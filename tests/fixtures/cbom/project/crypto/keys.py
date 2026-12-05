"""pyca/cryptography key generation and use the CBOM inventory reads (fixture, never run)."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key


def make_keys():
    signing = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    legacy = generate_private_key(65537, 2048)
    curve_key = ec.generate_private_key(ec.SECP384R1())
    params = dh.generate_parameters(generator=2, key_size=2048)
    old = dsa.generate_private_key(key_size=2048)
    edwards = ed25519.Ed25519PrivateKey.generate()
    agree = x25519.X25519PrivateKey.generate()
    kem = mlkem.MLKEM768PrivateKey.generate()
    pq_sig = mldsa.MLDSA65PrivateKey.generate()
    return signing, legacy, curve_key, params, old, edwards, agree, kem, pq_sig


def use(signing, curve_key, peer, data):
    sig = signing.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    ct = signing.public_key().encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    ec_sig = curve_key.sign(data, ec.ECDSA(hashes.SHA384()))
    shared = curve_key.exchange(ec.ECDH(), peer)
    return sig, ct, ec_sig, shared
