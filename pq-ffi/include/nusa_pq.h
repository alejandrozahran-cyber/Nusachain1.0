/*
 * nusa_pq.h — C ABI for Nusachain1.0 pq-ffi (libnusa_pq).
 *
 * Detached signatures: Ed25519, Dilithium2/3/5 and
 * SPHINCS+-SHA2-{128,192,256}{f,s}-simple.
 *
 * NOTE: the Dilithium/SPHINCS+ implementations are the pre-standard
 * parameter sets (PQClean via pqcrypto-dilithium 0.5 /
 * pqcrypto-sphincsplus 0.7), NOT FIPS 204 ML-DSA / FIPS 205 SLH-DSA.
 * Keys and signatures are not guaranteed interoperable with
 * ML-DSA/SLH-DSA implementations.
 *
 * Buffer protocol (every output buffer):
 *   - Before the call, set *<name>_len to the capacity of <name>.
 *   - On NUSA_PQ_OK, *<name>_len holds the actual length written.
 *   - On NUSA_PQ_BUFFER_TOO_SMALL, *<name>_len holds the required
 *     length and the data buffer(s) are left untouched; resize and
 *     retry. (Keypair calls report both required lengths.)
 *
 * Pointers: input pointers must be valid for their declared length.
 * A message pointer may be NULL only when its length is 0 (empty
 * message). Scheme names are NUL-terminated, case-insensitive:
 *   "dilithium2" | "dilithium3" | "dilithium5"
 *   "sphincs+-sha2-128f-simple" | "sphincs+-sha2-128s-simple"
 *   "sphincs+-sha2-192f-simple" | "sphincs+-sha2-192s-simple"
 *   "sphincs+-sha2-256f-simple" | "sphincs+-sha2-256s-simple"
 * The former "dilithium{2,3,5}-aes" aliases are NOT supported (they
 * silently meant the non-AES scheme) and return
 * NUSA_PQ_UNSUPPORTED_SCHEME.
 *
 * Sizes (public key / secret key / signature, bytes):
 *   ed25519                     32 / 32 (seed) / 64
 *   dilithium2                1312 / 2560 / 2420
 *   dilithium3                1952 / 4032 / 3309
 *   dilithium5                2592 / 4896 / 4627
 *   sphincs+-sha2-128f-simple   32 / 64 / 17088
 *   sphincs+-sha2-128s-simple   32 / 64 / 7856
 *   sphincs+-sha2-192f-simple   48 / 96 / 35664
 *   sphincs+-sha2-192s-simple   48 / 96 / 16224
 *   sphincs+-sha2-256f-simple   64 / 128 / 49856
 *   sphincs+-sha2-256s-simple   64 / 128 / 29792
 * Do not hard-code these blindly: the BUFFER_TOO_SMALL protocol above
 * reports the required size at runtime.
 */
#ifndef NUSA_PQ_H
#define NUSA_PQ_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes. */
enum {
    NUSA_PQ_OK = 0,
    NUSA_PQ_NULL_PTR = 1,
    NUSA_PQ_UNSUPPORTED_SCHEME = 2,
    NUSA_PQ_BUFFER_TOO_SMALL = 3,
    NUSA_PQ_INVALID_KEY = 4,
    NUSA_PQ_SIGN_FAILED = 5,
    NUSA_PQ_VERIFY_FAILED = 6,
    /* A panic was caught at the FFI boundary instead of unwinding. */
    NUSA_PQ_INTERNAL_ERROR = 7
};

/* Ed25519: public key 32 B, private key = 32 B seed, signature 64 B. */
int32_t nusa_ed25519_keypair(uint8_t *pub_key, uint32_t *pub_key_len,
                             uint8_t *priv_key, uint32_t *priv_key_len);
int32_t nusa_ed25519_public_from_seed(const uint8_t *seed, uint32_t seed_len,
                                      uint8_t *pub_key, uint32_t *pub_key_len);
int32_t nusa_ed25519_sign(const uint8_t *msg, uint32_t msg_len,
                          const uint8_t *priv_key, uint32_t priv_key_len,
                          uint8_t *sig_out, uint32_t *sig_len);
int32_t nusa_ed25519_verify(const uint8_t *msg, uint32_t msg_len,
                            const uint8_t *pub_key, uint32_t pub_key_len,
                            const uint8_t *sig, uint32_t sig_len);

/* Post-quantum schemes (names above). */
int32_t nusa_pq_keypair(const char *scheme,
                        uint8_t *pub_key, uint32_t *pub_key_len,
                        uint8_t *priv_key, uint32_t *priv_key_len);
int32_t nusa_pq_sign(const char *scheme,
                     const uint8_t *msg, uint32_t msg_len,
                     const uint8_t *priv_key, uint32_t priv_key_len,
                     uint8_t *sig_out, uint32_t *sig_len);
int32_t nusa_pq_verify(const char *scheme,
                       const uint8_t *msg, uint32_t msg_len,
                       const uint8_t *pub_key, uint32_t pub_key_len,
                       const uint8_t *sig, uint32_t sig_len);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* NUSA_PQ_H */
