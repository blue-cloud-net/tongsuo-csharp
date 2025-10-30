namespace TongsuoCrypto.Crypto.Digest;

public class MessageDigest : BaseWapper
{
    public MessageDigest(IntPtr ptr, bool takeOwnership = true) : base(ptr, takeOwnership)
    {
    }

    public int BlockSize => TongsuoCryptoNative.EVP_MD_block_size(base.Handle);

    public int Size => TongsuoCryptoNative.EVP_MD_get_size(base.Handle);

    public string LongName => Marshal.PtrToStringAnsi(TongsuoCryptoNative.OBJ_nid2ln(TongsuoCryptoNative.EVP_MD_get_type(base.Handle))) ?? string.Empty;

    public string Name => Marshal.PtrToStringAnsi(TongsuoCryptoNative.OBJ_nid2sn(TongsuoCryptoNative.EVP_MD_get_type(base.Handle))) ?? string.Empty;

    protected override void OnDispose()
    {
        throw new NotImplementedException();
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
    public static MessageDigest MD5 = new MessageDigest(TongsuoCryptoNative.EVP_md5(), false);

    /// <summary>
    /// EVP_sha1()
    /// </summary>
    public static MessageDigest SHA1 = new MessageDigest(TongsuoCryptoNative.EVP_sha1(), false);

    /// <summary>
    /// EVP_sha224()
    /// </summary>
    public static MessageDigest SHA224 = new MessageDigest(TongsuoCryptoNative.EVP_sha224(), false);

    /// <summary>
    /// EVP_sha256()
    /// </summary>
    public static MessageDigest SHA256 = new MessageDigest(TongsuoCryptoNative.EVP_sha256(), false);

    /// <summary>
    /// EVP_sha384()
    /// </summary>
    public static MessageDigest SHA384 = new MessageDigest(TongsuoCryptoNative.EVP_sha384(), false);

    /// <summary>
    /// EVP_sha512()
    /// </summary>
    public static MessageDigest SHA512 = new MessageDigest(TongsuoCryptoNative.EVP_sha512(), false);
    
    /// <summary>
    /// EVP_sm3()
    /// </summary>
    public static MessageDigest SM3 = new MessageDigest(TongsuoCryptoNative.EVP_sm3(), false);
    
    #endregion
}