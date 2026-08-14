namespace TongsuoCrypto.Native;

/// <summary>
/// Tongsuo crypto native interop - Cipher functions
/// </summary>
internal static partial class TongsuoCryptoNative
{
    #region Cipher Lookup Functions

    /// <summary>
    /// Get cipher algorithm by name
    /// </summary>
    /// <param name="name">Algorithm name as byte span (null-terminated ASCII)</param>
    /// <returns>Pointer to EVP_CIPHER structure, or IntPtr.Zero if not found</returns>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_get_cipherbyname(ReadOnlySpan<byte> name);

    #endregion

    #region Cipher Properties
    
    /// <summary>
    /// Get the NID (numeric identifier) of the cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_get_nid(IntPtr cipher);

    /// <summary>
    /// Get the NID (numeric identifier) of the cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_get_type(IntPtr cipher);

    /// <summary>
    /// Get the block size of the cipher in bytes
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_get_block_size(IntPtr cipher);

    /// <summary>
    /// Get the key length of the cipher in bytes
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_get_key_length(IntPtr cipher);

    /// <summary>
    /// Get the IV length of the cipher in bytes
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_get_iv_length(IntPtr cipher);

    /// <summary>
    /// Get the cipher flags
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial ulong EVP_CIPHER_get_flags(IntPtr cipher);

    /// <summary>
    /// Get the cipher mode (ECB, CBC, CTR, GCM, etc.)
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_get_mode(IntPtr cipher);

    /// <summary>
    /// Free cipher structure (for dynamically allocated ciphers)
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial void EVP_CIPHER_free(IntPtr cipher);

    #endregion

    #region Cipher Context Management

    /// <summary>
    /// Creates a new cipher context
    /// </summary>
    /// <returns>Pointer to EVP_CIPHER_CTX structure, or IntPtr.Zero on failure</returns>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_CIPHER_CTX_new();

    /// <summary>
    /// Resets a cipher context (clears all data and prepares for reuse)
    /// </summary>
    /// <param name="ctx">Cipher context pointer</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_CTX_reset(IntPtr ctx);

    /// <summary>
    /// Frees a cipher context and all associated resources
    /// </summary>
    /// <param name="ctx">Cipher context pointer</param>
    [LibraryImport(LibraryName)]
    public static partial void EVP_CIPHER_CTX_free(IntPtr ctx);

    #endregion

    #region Generic Cipher Functions

    /// <summary>
    /// Initialize cipher context (generic for both encryption and decryption)
    /// </summary>
    /// <param name="ctx">Cipher context pointer</param>
    /// <param name="cipher">Cipher algorithm pointer</param>
    /// <param name="impl">Engine implementation pointer (usually IntPtr.Zero for default)</param>
    /// <param name="key">Encryption/Decryption key (can be null to set later)</param>
    /// <param name="iv">Initialization vector (can be null to set later)</param>
    /// <param name="enc">1 for encryption, 0 for decryption, -1 to keep current setting</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CipherInit_ex(IntPtr ctx, IntPtr cipher, IntPtr impl, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, int enc);

    /// <summary>
    /// GCM 两步初始化专用重载：仅设置算法（key 和 iv 均为 NULL）。
    /// GCM 必须先用此重载设置算法，再通过 <see cref="EVP_CipherInit_ex"/> 设置密钥和 Nonce，
    /// 以便在两步之间调用 <see cref="EVP_CIPHER_CTX_ctrl"/> 调整 IV 长度。
    /// </summary>
    /// <param name="ctx">已分配的 EVP_CIPHER_CTX 指针</param>
    /// <param name="cipher">加密算法指针（如 EVP_sm4_gcm() 返回值）</param>
    /// <param name="impl">引擎指针，通常传 IntPtr.Zero</param>
    /// <param name="key">密钥指针，传 IntPtr.Zero 表示暂不设置</param>
    /// <param name="iv">IV 指针，传 IntPtr.Zero 表示暂不设置</param>
    /// <param name="enc">1=加密，0=解密</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName, EntryPoint = "EVP_CipherInit_ex")]
    internal static partial int EVP_CipherInit_ex_WithNullKeyIv(IntPtr ctx, IntPtr cipher, IntPtr impl, IntPtr key, IntPtr iv, int enc);

    /// <summary>
    /// Process data (generic for both encryption and decryption)
    /// </summary>
    /// <param name="ctx">Cipher context pointer</param>
    /// <param name="output">Output buffer for processed data</param>
    /// <param name="outl">Number of bytes written to output buffer</param>
    /// <param name="input">Input data to process</param>
    /// <param name="inl">Number of bytes to process</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CipherUpdate(IntPtr ctx, Span<byte> output, out int outl, ReadOnlySpan<byte> input, int inl);

    /// <summary>
    /// GCM AAD（附加认证数据）专用重载：output 传 IntPtr.Zero 时 OpenSSL 将输入视为 AAD 处理，不产生密文输出。
    /// </summary>
    /// <param name="ctx">已完成 GCM 初始化的 EVP_CIPHER_CTX 指针</param>
    /// <param name="output">输出缓冲区指针，传 IntPtr.Zero 表示处理 AAD</param>
    /// <param name="outl">写入输出缓冲区的字节数（AAD 模式下始终为 0）</param>
    /// <param name="input">AAD 数据</param>
    /// <param name="inl">AAD 数据长度（字节）</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName, EntryPoint = "EVP_CipherUpdate")]
    internal static partial int EVP_CipherUpdate_Aad(IntPtr ctx, IntPtr output, out int outl, ReadOnlySpan<byte> input, int inl);

    /// <summary>
    /// Finalize cipher operation (generic for both encryption and decryption)
    /// </summary>
    /// <param name="ctx">Cipher context pointer</param>
    /// <param name="output">Output buffer for final processed data</param>
    /// <param name="outl">Number of bytes written to output buffer</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CipherFinal_ex(IntPtr ctx, Span<byte> output, ref int outl);

    #endregion

    #region Cipher Context Control

    /// <summary>
    /// Set key length for cipher context
    /// </summary>
    /// <param name="ctx">Cipher context pointer</param>
    /// <param name="keylen">Key length in bytes</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_CTX_set_key_length(IntPtr ctx, int keylen);

    /// <summary>
    /// Set padding mode for cipher context
    /// </summary>
    /// <param name="ctx">Cipher context pointer</param>
    /// <param name="padding">1 to enable padding (default), 0 to disable</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_CIPHER_CTX_set_padding(IntPtr ctx, int padding);

    /// <summary>
    /// 通用 GCM / CCM 等 AEAD 模式控制函数（EVP_CIPHER_CTX_ctrl）。
    /// 常用于获取或设置 GCM 认证标签、调整 IV 长度等。
    /// </summary>
    /// <param name="ctx">已初始化的 EVP_CIPHER_CTX 指针</param>
    /// <param name="type">
    /// 控制操作类型，常用值：
    /// <list type="bullet">
    ///   <item><see cref="EvpCtrlGcmSetIvLen"/>（0x9）：设置 GCM IV 长度</item>
    ///   <item><see cref="EvpCtrlGcmGetTag"/>（0x10）：加密完成后获取认证标签</item>
    ///   <item><see cref="EvpCtrlGcmSetTag"/>（0x11）：解密前设置期望的认证标签</item>
    /// </list>
    /// </param>
    /// <param name="arg">与 <paramref name="type"/> 相关的整数参数，通常为标签或 IV 的字节长度</param>
    /// <param name="ptr">与 <paramref name="type"/> 相关的缓冲区指针，可为 null（如仅设置长度时）</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    public static unsafe partial int EVP_CIPHER_CTX_ctrl(IntPtr ctx, int type, int arg, void* ptr);

    /// <summary>GCM IV/Nonce 长度控制类型（EVP_CTRL_GCM_SET_IVLEN = 0x9）</summary>
    internal const int EvpCtrlGcmSetIvLen = 0x9;

    /// <summary>GCM 加密后获取认证标签控制类型（EVP_CTRL_GCM_GET_TAG = 0x10）</summary>
    internal const int EvpCtrlGcmGetTag = 0x10;

    /// <summary>GCM 解密前设置期望认证标签控制类型（EVP_CTRL_GCM_SET_TAG = 0x11）</summary>
    internal const int EvpCtrlGcmSetTag = 0x11;

    #endregion
    
    #region Standard Cipher Algorithms

    /// <summary>
    /// Get AES-128-ECB cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_aes_128_ecb();

    /// <summary>
    /// Get AES-128-CBC cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_aes_128_cbc();

    /// <summary>
    /// Get AES-128-CTR cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_aes_128_ctr();

    /// <summary>
    /// Get AES-128-GCM cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_aes_128_gcm();

    /// <summary>
    /// Get AES-256-ECB cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_aes_256_ecb();

    /// <summary>
    /// Get AES-256-CBC cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_aes_256_cbc();

    /// <summary>
    /// Get AES-256-CTR cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_aes_256_ctr();

    /// <summary>
    /// Get AES-256-GCM cipher
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_aes_256_gcm();

    #endregion

    #region Chinese National Standard Cipher Algorithms

    /// <summary>
    /// Get SM4-ECB cipher (Chinese national standard)
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sm4_ecb();

    /// <summary>
    /// Get SM4-CBC cipher (Chinese national standard)
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sm4_cbc();

    /// <summary>
    /// Get SM4-CTR cipher (Chinese national standard)
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sm4_ctr();

    /// <summary>
    /// Get SM4-GCM cipher (Chinese national standard)
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sm4_gcm();

    #endregion
}
