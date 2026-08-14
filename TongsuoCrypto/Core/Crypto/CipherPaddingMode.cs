namespace TongsuoCrypto.Core.Crypto;

/// <summary>
/// Cipher padding modes for block ciphers
/// </summary>
public enum CipherPaddingMode
{
    /// <summary>
    /// No padding - input must be multiple of block size
    /// </summary>
    None = 0,

    /// <summary>
    /// PKCS#7 padding (default) - adds N bytes with value N
    /// Example: if 5 bytes needed, add [05 05 05 05 05]
    /// </summary>
    PKCS7 = 1,

    /// <summary>
    /// ISO/IEC 7816-4 padding - adds 0x80 followed by 0x00 bytes
    /// Example: if 5 bytes needed, add [80 00 00 00 00]
    /// </summary>
    ISO7816_4 = 2,

    /// <summary>
    /// ANSI X9.23 padding - adds zeros followed by length byte
    /// Example: if 5 bytes needed, add [00 00 00 00 05]
    /// </summary>
    ANSI923 = 3,

    /// <summary>
    /// ISO 10126 padding - adds random bytes followed by length byte
    /// Example: if 5 bytes needed, add [XX XX XX XX 05] (XX = random)
    /// </summary>
    ISO10126 = 4,

    /// <summary>
    /// Zero padding - adds 0x00 bytes
    /// Example: if 5 bytes needed, add [00 00 00 00 00]
    /// Note: Not recommended as it's ambiguous with data ending in zeros
    /// </summary>
    Zero = 5
}
