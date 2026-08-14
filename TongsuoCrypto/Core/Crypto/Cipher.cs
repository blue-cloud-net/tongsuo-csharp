namespace TongsuoCrypto.Core.Crypto;

/// <summary>
/// Represents a cipher algorithm (EVP_CIPHER)
/// </summary>
public class Cipher : BaseWapper
{
    /// <summary>
    /// Creates a Cipher instance from an existing EVP_CIPHER pointer
    /// </summary>
    /// <param name="ptr">Pointer to EVP_CIPHER structure</param>
    /// <param name="takeOwnership">Whether to free the pointer on disposal</param>
    public Cipher(IntPtr ptr, bool takeOwnership = false) 
        : base(ptr, takeOwnership)
    {
    }

    /// <summary>
    /// Gets the block size of the cipher in bytes
    /// </summary>
    public int BlockSize => TongsuoCryptoNative.EVP_CIPHER_get_block_size(Handle);

    /// <summary>
    /// Gets the key length of the cipher in bytes
    /// </summary>
    public int KeyLength => TongsuoCryptoNative.EVP_CIPHER_get_key_length(Handle);

    /// <summary>
    /// Gets the IV (Initialization Vector) length of the cipher in bytes
    /// </summary>
    public int IVLength => TongsuoCryptoNative.EVP_CIPHER_get_iv_length(Handle);

    /// <summary>
    /// Gets the cipher mode (ECB, CBC, CTR, GCM, etc.)
    /// </summary>
    public int Mode => TongsuoCryptoNative.EVP_CIPHER_get_mode(Handle);

    /// <summary>
    /// Gets the cipher flags
    /// </summary>
    public ulong Flags => TongsuoCryptoNative.EVP_CIPHER_get_flags(Handle);

    /// <summary>
    /// Gets the long name of the cipher
    /// </summary>
    public string LongName =>
        Marshal.PtrToStringAnsi(TongsuoCryptoNative.OBJ_nid2ln(TongsuoCryptoNative.EVP_CIPHER_get_nid(Handle)))
        ?? string.Empty;

    /// <summary>
    /// Gets the short name of the cipher
    /// </summary>
    public string Name =>
        Marshal.PtrToStringAnsi(TongsuoCryptoNative.OBJ_nid2sn(TongsuoCryptoNative.EVP_CIPHER_get_nid(Handle)))
        ?? string.Empty;

    public string TypeName =>
        Marshal.PtrToStringAnsi(TongsuoCryptoNative.OBJ_nid2sn(TongsuoCryptoNative.EVP_CIPHER_get_type(Handle)))
        ?? string.Empty;

    /// <summary>
    /// EVP_CIPHER 为 OpenSSL 内置的常量算法描述符，不拥有所有权，无需释放。
    /// 即使外部以 takeOwnership: true 构造，也不会释放底层指针（避免误释放静态描述符）。
    /// </summary>
    protected override void OnDispose()
    {
    }

    /// <summary>
    /// Gets a cipher algorithm by name
    /// </summary>
    /// <param name="name">Cipher algorithm name (e.g., "AES-256-CBC", "SM4-CBC")</param>
    /// <returns>Cipher instance or null if not found</returns>
    public static Cipher? CreateByName(string name)
    {
        var nameBuf = Encoding.ASCII.GetBytes(name);
        var ptr = TongsuoCryptoNative.EVP_get_cipherbyname(nameBuf);

        if (ptr == IntPtr.Zero)
            return null;

        return new Cipher(ptr, false);
    }

    #region Cipher Algorithms

    /// <summary>
    /// AES-128-ECB cipher
    /// </summary>
    public static readonly Cipher AES_128_ECB = new(TongsuoCryptoNative.EVP_aes_128_ecb(), false);

    /// <summary>
    /// AES-128-CBC cipher
    /// </summary>
    public static readonly Cipher AES_128_CBC = new(TongsuoCryptoNative.EVP_aes_128_cbc(), false);

    /// <summary>
    /// AES-128-CTR cipher
    /// </summary>
    public static readonly Cipher AES_128_CTR = new(TongsuoCryptoNative.EVP_aes_128_ctr(), false);

    /// <summary>
    /// AES-128-GCM cipher
    /// </summary>
    public static readonly Cipher AES_128_GCM = new(TongsuoCryptoNative.EVP_aes_128_gcm(), false);

    /// <summary>
    /// AES-256-ECB cipher
    /// </summary>
    public static readonly Cipher AES_256_ECB = new(TongsuoCryptoNative.EVP_aes_256_ecb(), false);

    /// <summary>
    /// AES-256-CBC cipher
    /// </summary>
    public static readonly Cipher AES_256_CBC = new(TongsuoCryptoNative.EVP_aes_256_cbc(), false);

    /// <summary>
    /// AES-256-CTR cipher
    /// </summary>
    public static readonly Cipher AES_256_CTR = new(TongsuoCryptoNative.EVP_aes_256_ctr(), false);

    /// <summary>
    /// AES-256-GCM cipher
    /// </summary>
    public static readonly Cipher AES_256_GCM = new(TongsuoCryptoNative.EVP_aes_256_gcm(), false);

    /// <summary>
    /// SM4-ECB cipher (Chinese national standard)
    /// </summary>
    public static readonly Cipher SM4_ECB = new(TongsuoCryptoNative.EVP_sm4_ecb(), false);

    /// <summary>
    /// SM4-CBC cipher (Chinese national standard)
    /// </summary>
    public static readonly Cipher SM4_CBC = new(TongsuoCryptoNative.EVP_sm4_cbc(), false);

    /// <summary>
    /// SM4-CTR cipher (Chinese national standard)
    /// </summary>
    public static readonly Cipher SM4_CTR = new(TongsuoCryptoNative.EVP_sm4_ctr(), false);

    /// <summary>
    /// SM4-GCM cipher (Chinese national standard)
    /// </summary>
    public static readonly Cipher SM4_GCM = new(TongsuoCryptoNative.EVP_sm4_gcm(), false);

    #endregion
}
