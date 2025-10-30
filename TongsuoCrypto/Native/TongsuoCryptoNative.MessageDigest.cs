namespace TongsuoCrypto.Native;

/// <summary>
/// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - MessageDigest 部分
/// </summary>
internal static partial class TongsuoCryptoNative
{
    #region Message Digest Lookup Functions

    /// <summary>
    /// Get digest algorithm by name
    /// </summary>
    /// <param name="name">Algorithm name as byte array (null-terminated ASCII)</param>
    /// <returns>Pointer to EVP_MD structure, or IntPtr.Zero if not found</returns>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_get_digestbyname(ReadOnlySpan<byte> name);

    #endregion

    #region Message Digest Functions

    /// <summary>
    /// Initialize a digest context
    /// </summary>
    /// <param name="ctx">Digest context pointer</param>
    /// <param name="type">Digest algorithm pointer (from EVP_get_digestbyname, EVP_sm3, etc.)</param>
    /// <param name="impl">Engine implementation pointer (usually IntPtr.Zero for default)</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_DigestInit_ex(IntPtr ctx, IntPtr type, IntPtr impl);

    /// <summary>
    /// Update digest context with data
    /// </summary>
    /// <param name="ctx">Digest context pointer</param>
    /// <param name="d">Data buffer to hash</param>
    /// <param name="cnt">Number of bytes to hash from buffer</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_DigestUpdate(IntPtr ctx, ReadOnlySpan<byte> d, nuint cnt);

    /// <summary>
    /// Finalize digest and retrieve hash value
    /// </summary>
    /// <param name="ctx">Digest context pointer</param>
    /// <param name="md">Output buffer for hash value</param>
    /// <param name="s">Actual number of bytes written to md buffer</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_DigestFinal_ex(IntPtr ctx, Span<byte> md, ref uint s);
    #endregion

    #region Message Digest Context Functions

    /// <summary>
    /// Creates a new message digest context
    /// </summary>
    /// <returns>Pointer to EVP_MD_CTX structure, or IntPtr.Zero on failure</returns>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_MD_CTX_new();

    /// <summary>
    /// Resets a message digest context (clears all data and prepares for reuse)
    /// </summary>
    /// <param name="ctx">Digest context pointer</param>
    /// <returns>1 for success, 0 for failure</returns>
    [LibraryImport(LibraryName)]
    public static partial int EVP_MD_CTX_reset(IntPtr ctx);

    /// <summary>
    /// Frees a message digest context and all associated resources
    /// </summary>
    /// <param name="ctx">Digest context pointer</param>
    [LibraryImport(LibraryName)]
    public static partial void EVP_MD_CTX_free(IntPtr ctx);
    #endregion

    #region Message Digest Properties

    /// <summary>
    /// Get the NID (numeric identifier) of the message digest
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_MD_get_type(IntPtr md);

    /// <summary>
    /// Get the public key type associated with the message digest
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_MD_pkey_type(IntPtr md);

    /// <summary>
    /// Get the output size of the message digest in bytes
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_MD_get_size(IntPtr md);

    /// <summary>
    /// Get the block size of the message digest in bytes
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial int EVP_MD_block_size(IntPtr md);

    #endregion

    #region Standard Hash Algorithms

    /// <summary>
    /// Get MD5 message digest algorithm
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_md5();

    /// <summary>
    /// Get SHA-1 message digest algorithm
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sha1();

    /// <summary>
    /// Get SHA-224 message digest algorithm
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sha224();

    /// <summary>
    /// Get SHA-256 message digest algorithm
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sha256();

    /// <summary>
    /// Get SHA-384 message digest algorithm
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sha384();

    /// <summary>
    /// Get SHA-512 message digest algorithm
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sha512();

    /// <summary>
    /// Get SM3 message digest algorithm (Chinese national standard)
    /// </summary>
    [LibraryImport(LibraryName)]
    public static partial IntPtr EVP_sm3();

    #endregion
}