namespace TongsuoCrypto.Core.Crypto;

/// <summary>
/// EVP_PKEY_CTX 非托管句柄的托管包装，用于非对称密钥操作（生成、加密、解密、签名、验签、ECDH）。
/// 使用完毕后必须 <see cref="BaseWapper.Dispose"/>。
/// </summary>
public class EvpPkeyContext : BaseWapper
{
    /// <summary>
    /// 基于已有密钥创建操作上下文（EVP_PKEY_CTX_new）。
    /// 用于签名、验签、加密、解密等操作。
    /// </summary>
    /// <param name="key">密钥对象</param>
    /// <exception cref="OpenSSLCryptoException">创建失败时抛出</exception>
    public EvpPkeyContext(EvpPkey key)
        : base(CreateFromKey(key), true)
    {
    }

    /// <summary>
    /// 基于密钥类型 NID 创建操作上下文（EVP_PKEY_CTX_new_id）。
    /// 用于密钥对生成，如 <see cref="TongsuoCryptoNative.EvpPkeySm2"/>、<see cref="TongsuoCryptoNative.EvpPkeyRsa"/>。
    /// </summary>
    /// <param name="keyTypeId">密钥类型 NID</param>
    /// <exception cref="OpenSSLCryptoException">创建失败时抛出</exception>
    public EvpPkeyContext(int keyTypeId)
        : base(CreateFromId(keyTypeId), true)
    {
    }

    private static IntPtr CreateFromKey(EvpPkey key)
    {
        var ptr = TongsuoCryptoNative.EVP_PKEY_CTX_new(key.Handle, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("EVP_PKEY_CTX_new 失败。");
        return ptr;
    }

    private static IntPtr CreateFromId(int keyTypeId)
    {
        var ptr = TongsuoCryptoNative.EVP_PKEY_CTX_new_id(keyTypeId, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException($"EVP_PKEY_CTX_new_id(NID={keyTypeId}) 失败。");
        return ptr;
    }

    #region 密钥生成

    /// <summary>
    /// 初始化密钥生成上下文（EVP_PKEY_keygen_init）。
    /// </summary>
    /// <exception cref="OpenSSLCryptoException">失败时抛出</exception>
    public void KeygenInit()
    {
        var code = TongsuoCryptoNative.EVP_PKEY_keygen_init(Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_keygen_init 失败。", code);
    }

    /// <summary>
    /// 执行密钥对生成（EVP_PKEY_keygen）。
    /// </summary>
    /// <returns>生成的密钥对（调用方负责 Dispose）</returns>
    /// <exception cref="OpenSSLCryptoException">生成失败时抛出</exception>
    public EvpPkey Keygen()
    {
        var code = TongsuoCryptoNative.EVP_PKEY_keygen(Handle, out var pkeyPtr);
        if (code <= 0 || pkeyPtr == IntPtr.Zero)
            throw new OpenSSLCryptoException("EVP_PKEY_keygen 失败。", code);
        return new EvpPkey(pkeyPtr, true);
    }

    /// <summary>
    /// 设置 RSA 密钥生成的位长（EVP_PKEY_CTX_set_rsa_keygen_bits）。
    /// </summary>
    /// <param name="bits">密钥位长（如 2048、4096）</param>
    public void SetRsaKeygenBits(int bits)
    {
        var code = TongsuoCryptoNative.EVP_PKEY_CTX_set_rsa_keygen_bits(Handle, bits);
        if (code <= 0)
            throw new OpenSSLCryptoException($"EVP_PKEY_CTX_set_rsa_keygen_bits({bits}) 失败。", code);
    }

    /// <summary>
    /// 设置 EC 密钥生成的曲线（EVP_PKEY_CTX_set_ec_paramgen_curve_nid）。
    /// </summary>
    /// <param name="curveNid">曲线 NID，如 <see cref="TongsuoCryptoNative.NidP256"/></param>
    public void SetEcCurve(int curveNid)
    {
        var code = TongsuoCryptoNative.EVP_PKEY_CTX_set_ec_paramgen_curve_nid(Handle, curveNid);
        if (code <= 0)
            throw new OpenSSLCryptoException($"EVP_PKEY_CTX_set_ec_paramgen_curve_nid(NID={curveNid}) 失败。", code);
    }

    #endregion

    #region SM2 专用

    /// <summary>
    /// 设置 SM2 用户 ID（EVP_PKEY_CTX_set1_id）。
    /// 必须在 EVP_DigestSignInit/EVP_DigestVerifyInit 后、签名/验签前调用。
    /// </summary>
    /// <param name="userId">用户 ID（默认为 "1234567812345678"）</param>
    public void SetSm2UserId(ReadOnlySpan<byte> userId)
    {
        var code = TongsuoCryptoNative.EVP_PKEY_CTX_set1_id(Handle, userId, userId.Length);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_CTX_set1_id 失败。", code);
    }

    #endregion

    #region RSA 参数

    /// <summary>
    /// 设置 RSA 填充模式（EVP_PKEY_CTX_set_rsa_padding）。
    /// </summary>
    public void SetRsaPadding(int padding)
    {
        var code = TongsuoCryptoNative.EVP_PKEY_CTX_set_rsa_padding(Handle, padding);
        if (code <= 0)
            throw new OpenSSLCryptoException($"EVP_PKEY_CTX_set_rsa_padding({padding}) 失败。", code);
    }

    /// <summary>
    /// 设置 RSA-PSS 盐长度（EVP_PKEY_CTX_set_rsa_pss_saltlen）。
    /// </summary>
    public void SetRsaPssSaltLen(int saltLen)
    {
        var code = TongsuoCryptoNative.EVP_PKEY_CTX_set_rsa_pss_saltlen(Handle, saltLen);
        if (code <= 0)
            throw new OpenSSLCryptoException($"EVP_PKEY_CTX_set_rsa_pss_saltlen({saltLen}) 失败。", code);
    }

    /// <summary>
    /// 设置签名/验签的摘要算法（EVP_PKEY_CTX_set_signature_md）。
    /// </summary>
    public void SetSignatureMd(MessageDigest md)
    {
        var code = TongsuoCryptoNative.EVP_PKEY_CTX_set_signature_md(Handle, md.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_CTX_set_signature_md 失败。", code);
    }

    #endregion

    #region 加密/解密

    /// <summary>
    /// 初始化加密操作（EVP_PKEY_encrypt_init）。
    /// </summary>
    public void EncryptInit()
    {
        var code = TongsuoCryptoNative.EVP_PKEY_encrypt_init(Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_encrypt_init 失败。", code);
    }

    /// <summary>
    /// 执行非对称加密（EVP_PKEY_encrypt）。
    /// </summary>
    /// <param name="plaintext">明文</param>
    /// <returns>密文</returns>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        nuint outLen = 0;
        var code = TongsuoCryptoNative.EVP_PKEY_encrypt(Handle, IntPtr.Zero, ref outLen, plaintext, (nuint)plaintext.Length);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_encrypt（查询长度）失败。", code);

        var output = new byte[(int)outLen];
        code = TongsuoCryptoNative.EVP_PKEY_encrypt_Write(Handle, output, ref outLen, plaintext, (nuint)plaintext.Length);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_encrypt 失败。", code);

        if ((int)outLen != output.Length)
            Array.Resize(ref output, (int)outLen);
        return output;
    }

    /// <summary>
    /// 初始化解密操作（EVP_PKEY_decrypt_init）。
    /// </summary>
    public void DecryptInit()
    {
        var code = TongsuoCryptoNative.EVP_PKEY_decrypt_init(Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_decrypt_init 失败。", code);
    }

    /// <summary>
    /// 执行非对称解密（EVP_PKEY_decrypt）。
    /// </summary>
    /// <param name="ciphertext">密文</param>
    /// <returns>明文</returns>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext)
    {
        nuint outLen = 0;
        var code = TongsuoCryptoNative.EVP_PKEY_decrypt(Handle, IntPtr.Zero, ref outLen, ciphertext, (nuint)ciphertext.Length);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_decrypt（查询长度）失败。", code);

        var output = new byte[(int)outLen];
        code = TongsuoCryptoNative.EVP_PKEY_decrypt_Write(Handle, output, ref outLen, ciphertext, (nuint)ciphertext.Length);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_decrypt 失败。", code);

        if ((int)outLen != output.Length)
            Array.Resize(ref output, (int)outLen);
        return output;
    }

    #endregion

    #region ECDH 密钥协商

    /// <summary>
    /// 初始化 ECDH 密钥协商（EVP_PKEY_derive_init）。
    /// </summary>
    public void DeriveInit()
    {
        var code = TongsuoCryptoNative.EVP_PKEY_derive_init(Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_derive_init 失败。", code);
    }

    /// <summary>
    /// 设置 ECDH 对端公钥（EVP_PKEY_derive_set_peer）。
    /// </summary>
    public void DeriveSetPeer(EvpPkey peerKey)
    {
        var code = TongsuoCryptoNative.EVP_PKEY_derive_set_peer(Handle, peerKey.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_derive_set_peer 失败。", code);
    }

    /// <summary>
    /// 执行 ECDH 密钥协商，返回共享密钥（EVP_PKEY_derive）。
    /// </summary>
    /// <returns>原始共享密钥字节</returns>
    public byte[] Derive()
    {
        nuint keyLen = 0;
        var code = TongsuoCryptoNative.EVP_PKEY_derive(Handle, IntPtr.Zero, ref keyLen);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_derive（查询长度）失败。", code);

        var key = new byte[(int)keyLen];
        code = TongsuoCryptoNative.EVP_PKEY_derive_Write(Handle, key, ref keyLen);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_PKEY_derive 失败。", code);

        if ((int)keyLen != key.Length)
            Array.Resize(ref key, (int)keyLen);
        return key;
    }

    #endregion

    protected override void OnDispose()
        => TongsuoCryptoNative.EVP_PKEY_CTX_free(Handle);
}
