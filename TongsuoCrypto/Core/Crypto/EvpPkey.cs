namespace TongsuoCrypto.Core.Crypto;

/// <summary>
/// EVP_PKEY 非托管句柄的托管包装，代表一个非对称密钥对或公钥。
/// 使用完毕后必须 <see cref="BaseWapper.Dispose"/>。
/// </summary>
public class EvpPkey : BaseWapper
{
    /// <summary>
    /// 包装已有的 EVP_PKEY 指针。
    /// </summary>
    /// <param name="ptr">EVP_PKEY 指针，不得为 IntPtr.Zero</param>
    /// <param name="takeOwnership">是否拥有指针所有权（默认为 true）</param>
    /// <exception cref="OpenSSLCryptoException">ptr 为 IntPtr.Zero 时抛出</exception>
    public EvpPkey(IntPtr ptr, bool takeOwnership = true)
        : base(ptr, takeOwnership)
    {
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("EVP_PKEY 指针为空，密钥操作失败。");
    }

    /// <summary>
    /// 获取密钥类型的 NID（如 <see cref="TongsuoCryptoNative.EvpPkeySm2"/>、<see cref="TongsuoCryptoNative.EvpPkeyRsa"/>）。
    /// </summary>
    public int KeyType => TongsuoCryptoNative.EVP_PKEY_get_id(Handle);

    /// <summary>
    /// 获取密钥长度（位数）。SM2/P256 返回 256，RSA-2048 返回 2048。
    /// </summary>
    public int Bits => TongsuoCryptoNative.EVP_PKEY_get_bits(Handle);

    /// <summary>
    /// 判断是否为 SM2 密钥。
    /// </summary>
    public bool IsSm2 => KeyType == TongsuoCryptoNative.EvpPkeySm2;

    /// <summary>
    /// 判断是否为 RSA 密钥。
    /// </summary>
    public bool IsRsa => KeyType == TongsuoCryptoNative.EvpPkeyRsa;

    /// <summary>
    /// 判断是否为 EC 密钥。
    /// </summary>
    public bool IsEc => KeyType == TongsuoCryptoNative.EvpPkeyEc;

    protected override void OnDispose()
        => TongsuoCryptoNative.EVP_PKEY_free(Handle);

    #region 静态密钥生成工厂

    /// <summary>生成 SM2 密钥对。</summary>
    public static EvpPkey GenerateSm2()
    {
        using var ctx = new EvpPkeyContext(TongsuoCryptoNative.EvpPkeySm2);
        ctx.KeygenInit();
        return ctx.Keygen();
    }

    /// <summary>生成 RSA 密钥对。</summary>
    public static EvpPkey GenerateRsa(int keySize = 2048)
    {
        using var ctx = new EvpPkeyContext(TongsuoCryptoNative.EvpPkeyRsa);
        ctx.KeygenInit();
        ctx.SetRsaKeygenBits(keySize);
        return ctx.Keygen();
    }

    /// <summary>生成 P-256 EC 密钥对。</summary>
    public static EvpPkey GenerateEcP256()
    {
        using var ctx = new EvpPkeyContext(TongsuoCryptoNative.EvpPkeyEc);
        ctx.KeygenInit();
        ctx.SetEcCurve(TongsuoCryptoNative.NidP256);
        return ctx.Keygen();
    }

    /// <summary>生成 P-384 EC 密钥对。</summary>
    public static EvpPkey GenerateEcP384()
    {
        using var ctx = new EvpPkeyContext(TongsuoCryptoNative.EvpPkeyEc);
        ctx.KeygenInit();
        ctx.SetEcCurve(TongsuoCryptoNative.NidP384);
        return ctx.Keygen();
    }

    #endregion

    #region 非对称加密 / 解密

    /// <summary>SM2 / EC 无额外填充加密（EVP_PKEY_encrypt）。</summary>
    public byte[] AsymmetricEncrypt(ReadOnlySpan<byte> plaintext)
    {
        using var ctx = new EvpPkeyContext(this);
        ctx.EncryptInit();
        return ctx.Encrypt(plaintext);
    }

    /// <summary>SM2 / EC 无额外填充解密（EVP_PKEY_decrypt）。</summary>
    public byte[] AsymmetricDecrypt(ReadOnlySpan<byte> ciphertext)
    {
        using var ctx = new EvpPkeyContext(this);
        ctx.DecryptInit();
        return ctx.Decrypt(ciphertext);
    }

    /// <summary>RSA OAEP 加密（EVP_PKEY_encrypt，RSA_PKCS1_OAEP_PADDING）。</summary>
    public byte[] RsaOaepEncrypt(ReadOnlySpan<byte> plaintext)
    {
        using var ctx = new EvpPkeyContext(this);
        ctx.EncryptInit();
        ctx.SetRsaPadding(TongsuoCryptoNative.RsaOaepPadding);
        return ctx.Encrypt(plaintext);
    }

    /// <summary>RSA OAEP 解密（EVP_PKEY_decrypt，RSA_PKCS1_OAEP_PADDING）。</summary>
    public byte[] RsaOaepDecrypt(ReadOnlySpan<byte> ciphertext)
    {
        using var ctx = new EvpPkeyContext(this);
        ctx.DecryptInit();
        ctx.SetRsaPadding(TongsuoCryptoNative.RsaOaepPadding);
        return ctx.Decrypt(ciphertext);
    }

    /// <summary>ECDH 密钥协商，返回原始共享密钥字节（EVP_PKEY_derive）。</summary>
    public byte[] DeriveEcdhSecret(EvpPkey peerPublicKey)
    {
        using var ctx = new EvpPkeyContext(this);
        ctx.DeriveInit();
        ctx.DeriveSetPeer(peerPublicKey);
        return ctx.Derive();
    }

    #endregion

    #region PEM 导入导出

    /// <summary>从不加密 PEM 私钥字符串导入。</summary>
    public static EvpPkey ImportFromPrivateKeyPem(string pem)
    {
        using var bio = Bio.FromPemString(pem);
        var ptr = TongsuoCryptoNative.PEM_read_bio_PrivateKey(bio.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("PEM_read_bio_PrivateKey 失败：无效的私钥 PEM。");
        return new EvpPkey(ptr, true);
    }

    /// <summary>从 PEM 公钥字符串（SubjectPublicKeyInfo）导入。</summary>
    public static EvpPkey ImportFromPublicKeyPem(string pem)
    {
        using var bio = Bio.FromPemString(pem);
        var ptr = TongsuoCryptoNative.PEM_read_bio_PUBKEY(bio.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("PEM_read_bio_PUBKEY 失败：无效的公钥 PEM。");
        return new EvpPkey(ptr, true);
    }

    /// <summary>从 DER 私钥字节导入。</summary>
    public static EvpPkey ImportFromPrivateKeyDer(ReadOnlySpan<byte> der)
    {
        using var bio = Bio.FromReadOnlyMemory(der);
        var ptr = TongsuoCryptoNative.d2i_PrivateKey_bio(bio.Handle, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("d2i_PrivateKey_bio 失败：无效的私钥 DER。");
        return new EvpPkey(ptr, true);
    }

    /// <summary>从 DER 公钥字节（SubjectPublicKeyInfo）导入。</summary>
    public static EvpPkey ImportFromPublicKeyDer(ReadOnlySpan<byte> der)
    {
        using var bio = Bio.FromReadOnlyMemory(der);
        var ptr = TongsuoCryptoNative.d2i_PUBKEY_bio(bio.Handle, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("d2i_PUBKEY_bio 失败：无效的公钥 DER。");
        return new EvpPkey(ptr, true);
    }

    /// <summary>导出私钥为不加密 PEM 字符串。</summary>
    public string ExportPrivateKeyPem()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.PEM_write_bio_PrivateKey(bio.Handle, Handle, IntPtr.Zero, IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero);
        if (code <= 0) throw new OpenSSLCryptoException("PEM_write_bio_PrivateKey 失败。", code);
        return bio.GetPemString();
    }

    /// <summary>导出公钥为 SubjectPublicKeyInfo PEM 字符串。</summary>
    public string ExportPublicKeyPem()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.PEM_write_bio_PUBKEY(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("PEM_write_bio_PUBKEY 失败。", code);
        return bio.GetPemString();
    }

    /// <summary>导出私钥为 DER 字节。</summary>
    public byte[] ExportPrivateKeyDer()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.i2d_PrivateKey_bio(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("i2d_PrivateKey_bio 失败。", code);
        return bio.GetMemData();
    }

    /// <summary>导出公钥为 DER 字节（SubjectPublicKeyInfo）。</summary>
    public byte[] ExportPublicKeyDer()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.i2d_PUBKEY_bio(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("i2d_PUBKEY_bio 失败。", code);
        return bio.GetMemData();
    }

    #endregion

    #region 签名 / 验签（EVP_DigestSign）

    /// <summary>
    /// 使用本密钥对数据进行摘要签名。
    /// </summary>
    /// <param name="data">待签名数据</param>
    /// <param name="md">摘要算法</param>
    /// <param name="sm2UserId">SM2 用户 ID（仅 SM2 密钥有效，null 时使用默认值）</param>
    /// <returns>签名字节</returns>
    public byte[] DigestSign(ReadOnlySpan<byte> data, MessageDigest md, byte[]? sm2UserId = null)
    {
        using var mdCtx = new MessageDigestContext(md);
        var code = TongsuoCryptoNative.EVP_DigestSignInit(mdCtx.Handle, out var pkeyCtx, md.Handle, IntPtr.Zero, Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_DigestSignInit 失败。", code);

        if (sm2UserId != null)
        {
            code = TongsuoCryptoNative.EVP_PKEY_CTX_set1_id(pkeyCtx, sm2UserId, sm2UserId.Length);
            if (code <= 0)
                throw new OpenSSLCryptoException("EVP_PKEY_CTX_set1_id 失败（SM2 用户 ID）。", code);
        }

        nuint sigLen = 0;
        code = TongsuoCryptoNative.EVP_DigestSign(mdCtx.Handle, IntPtr.Zero, ref sigLen, data, (nuint)data.Length);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_DigestSign（查询长度）失败。", code);

        var sig = new byte[(int)sigLen];
        code = TongsuoCryptoNative.EVP_DigestSign_Write(mdCtx.Handle, sig, ref sigLen, data, (nuint)data.Length);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_DigestSign 失败。", code);

        if ((int)sigLen != sig.Length)
            Array.Resize(ref sig, (int)sigLen);
        return sig;
    }

    /// <summary>
    /// 使用本密钥验证摘要签名。
    /// </summary>
    /// <param name="data">原始数据</param>
    /// <param name="signature">签名字节</param>
    /// <param name="md">摘要算法</param>
    /// <param name="sm2UserId">SM2 用户 ID（仅 SM2 密钥有效，null 时使用默认值）</param>
    /// <returns>签名有效返回 true</returns>
    public bool DigestVerify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, MessageDigest md, byte[]? sm2UserId = null)
    {
        using var mdCtx = new MessageDigestContext(md);
        var code = TongsuoCryptoNative.EVP_DigestVerifyInit(mdCtx.Handle, out var pkeyCtx, md.Handle, IntPtr.Zero, Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_DigestVerifyInit 失败。", code);

        if (sm2UserId != null)
        {
            code = TongsuoCryptoNative.EVP_PKEY_CTX_set1_id(pkeyCtx, sm2UserId, sm2UserId.Length);
            if (code <= 0)
                throw new OpenSSLCryptoException("EVP_PKEY_CTX_set1_id 失败（SM2 用户 ID）。", code);
        }

        return TongsuoCryptoNative.EVP_DigestVerify(mdCtx.Handle, signature, (nuint)signature.Length, data, (nuint)data.Length) == 1;
    }

    #endregion
}
