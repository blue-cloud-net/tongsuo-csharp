namespace TongsuoCrypto.Core;

/// <summary>
/// OpenSSL object name types for algorithm lookup
/// </summary>
public enum ObjectNameType
{
    /// <summary>
    /// Undefined type
    /// </summary>
    Undefined = 0x00,

    /// <summary>
    /// Message digest method (hash algorithms like MD5, SHA, SM3)
    /// </summary>
    MessageDigest = 0x01,

    /// <summary>
    /// Cipher method (encryption algorithms like AES, DES, SM4)
    /// </summary>
    Cipher = 0x02,

    /// <summary>
    /// Public key method (asymmetric algorithms like RSA, EC, SM2)
    /// </summary>
    PublicKey = 0x03,

    /// <summary>
    /// Compression method
    /// </summary>
    Compression = 0x04,

    /// <summary>
    /// MAC method (Message Authentication Code like HMAC, CMAC)
    /// </summary>
    Mac = 0x05,

    /// <summary>
    /// KDF method (Key Derivation Function)
    /// </summary>
    Kdf = 0x06,

    /// <summary>
    /// Number of defined object name types
    /// </summary>
    Num = 0x07
}
