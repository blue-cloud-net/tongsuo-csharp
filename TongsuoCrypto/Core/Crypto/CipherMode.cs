namespace TongsuoCrypto.Core.Crypto;

/// <summary>
/// Cipher block modes of operation
/// </summary>
public enum CipherMode
{
    /// <summary>
    /// Stream cipher mode (no blocks)
    /// Used by stream ciphers like RC4, ChaCha20
    /// </summary>
    Stream = 0x0,

    /// <summary>
    /// Electronic Codebook (ECB) mode
    /// Warning: Not recommended - deterministic, no IV, same plaintext produces same ciphertext
    /// </summary>
    ECB = 0x1,

    /// <summary>
    /// Cipher Block Chaining (CBC) mode
    /// Most common mode - each block depends on previous block
    /// Requires IV, supports padding
    /// </summary>
    CBC = 0x2,

    /// <summary>
    /// Cipher Feedback (CFB) mode
    /// Turns block cipher into self-synchronizing stream cipher
    /// Requires IV, no padding needed
    /// </summary>
    CFB = 0x3,

    /// <summary>
    /// Output Feedback (OFB) mode
    /// Turns block cipher into synchronous stream cipher
    /// Requires IV, no padding needed
    /// </summary>
    OFB = 0x4,

    /// <summary>
    /// Counter (CTR) mode
    /// Turns block cipher into stream cipher using counter
    /// Requires nonce/IV, no padding needed, parallelizable
    /// </summary>
    CTR = 0x5,

    /// <summary>
    /// Galois/Counter Mode (GCM)
    /// Authenticated encryption with associated data (AEAD)
    /// Provides confidentiality and authenticity
    /// Requires nonce, produces authentication tag
    /// </summary>
    GCM = 0x6,

    /// <summary>
    /// Counter with CBC-MAC (CCM)
    /// Authenticated encryption mode
    /// Provides confidentiality and authenticity
    /// Requires nonce, produces authentication tag
    /// </summary>
    CCM = 0x7,

    /// <summary>
    /// XEX-based Tweaked CodeBook mode with ciphertext Stealing (XTS)
    /// Used for disk encryption (e.g., BitLocker, LUKS)
    /// Requires tweak key and data unit number
    /// </summary>
    XTS = 0x10001,

    /// <summary>
    /// Key Wrap mode (WRAP)
    /// Used to encrypt cryptographic keys
    /// Provides key confidentiality and integrity
    /// </summary>
    Wrap = 0x10002,

    /// <summary>
    /// Offset Codebook (OCB) mode
    /// Authenticated encryption mode
    /// Single-pass, efficient AEAD
    /// </summary>
    OCB = 0x10003,

    /// <summary>
    /// Synthetic Initialization Vector (SIV) mode
    /// Deterministic authenticated encryption
    /// Misuse-resistant AEAD
    /// </summary>
    SIV = 0x10004,

    /// <summary>
    /// GCM-SIV mode
    /// Combines GCM and SIV characteristics
    /// Nonce-misuse resistant authenticated encryption
    /// </summary>
    GCM_SIV = 0x10005
}
