namespace TongsuoCrypto.Core.Crypto;

public class MessageDigest : BaseWapper
{
    public MessageDigest(IntPtr ptr, bool takeOwnership = false) 
        : base(ptr, takeOwnership)
    {
    }

    public int BlockSize => TongsuoCryptoNative.EVP_MD_block_size(base.Handle);

    public int Size => TongsuoCryptoNative.EVP_MD_get_size(base.Handle);

    public string LongName => Marshal.PtrToStringAnsi(TongsuoCryptoNative.OBJ_nid2ln(TongsuoCryptoNative.EVP_MD_get_type(base.Handle))) ?? string.Empty;

    public string Name => Marshal.PtrToStringAnsi(TongsuoCryptoNative.OBJ_nid2sn(TongsuoCryptoNative.EVP_MD_get_type(base.Handle))) ?? string.Empty;

    /// <summary>
    /// EVP_MD 为 OpenSSL 内置的常量算法描述符，不拥有所有权，无需释放。
    /// 即使外部以 takeOwnership: true 构造，也不会释放底层指针（避免误释放静态描述符）。
    /// </summary>
    protected override void OnDispose()
    {
    }

    /// <summary>
    /// Calls EVP_get_digestbyname()
    /// </summary>
    /// <param name="name"></param>
    /// <returns></returns>
    public static MessageDigest? CreateByName(string name)
    {
        var nameBuf = Encoding.ASCII.GetBytes(name);
        var ptr = TongsuoCryptoNative.EVP_get_digestbyname(nameBuf);

        if (ptr == IntPtr.Zero)
            return null;

        return new MessageDigest(ptr, false);
    }


    #region MessageDigests

    /// <summary>
    /// EVP_md5()
    /// </summary>
    public static readonly MessageDigest MD5 = new MessageDigest(TongsuoCryptoNative.EVP_md5(), false);

    /// <summary>
    /// EVP_sha1()
    /// </summary>
    public static readonly MessageDigest SHA1 = new MessageDigest(TongsuoCryptoNative.EVP_sha1(), false);

    /// <summary>
    /// EVP_sha224()
    /// </summary>
    public static readonly MessageDigest SHA224 = new MessageDigest(TongsuoCryptoNative.EVP_sha224(), false);

    /// <summary>
    /// EVP_sha256()
    /// </summary>
    public static readonly MessageDigest SHA256 = new MessageDigest(TongsuoCryptoNative.EVP_sha256(), false);

    /// <summary>
    /// EVP_sha384()
    /// </summary>
    public static readonly MessageDigest SHA384 = new MessageDigest(TongsuoCryptoNative.EVP_sha384(), false);

    /// <summary>
    /// EVP_sha512()
    /// </summary>
    public static readonly MessageDigest SHA512 = new MessageDigest(TongsuoCryptoNative.EVP_sha512(), false);
    
    /// <summary>
    /// EVP_sm3()
    /// </summary>
    public static readonly MessageDigest SM3 = new MessageDigest(TongsuoCryptoNative.EVP_sm3(), false);
    
    #endregion
}
