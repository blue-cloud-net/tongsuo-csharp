namespace TongsuoCrypto.Core.Crypto;

/// <summary>
/// 表示加密/解密操作上下文（EVP_CIPHER_CTX 的托管包装）。
/// 封装 OpenSSL EVP 对称加密接口的 Init / Update / DoFinal 完整流程。
/// 使用完毕后必须调用 <see cref="BaseWapper.Dispose"/> 释放底层句柄。
/// </summary>
public class CipherContext : BaseWapper
{
    private readonly Cipher _cipher;

    /// <summary>
    /// 创建新的加密上下文并绑定指定算法。
    /// </summary>
    /// <param name="cipher">要使用的加密算法（如 <see cref="Cipher.SM4_CBC"/>）</param>
    public CipherContext(Cipher cipher)
        : base(TongsuoCryptoNative.EVP_CIPHER_CTX_new(), true)
    {
        _cipher = cipher;
    }

    /// <summary>
    /// 获取当前上下文绑定的加密算法。
    /// </summary>
    public Cipher Cipher => _cipher;

    /// <summary>
    /// 初始化加密/解密上下文（ECB / CBC / CTR 等标准模式）。
    /// </summary>
    /// <param name="key">密钥，长度必须符合所用算法要求</param>
    /// <param name="iv">初始化向量，ECB 模式可传 null</param>
    /// <param name="forEncryption">true 为加密，false 为解密</param>
    /// <param name="paddingMode">填充模式，默认为 PKCS7</param>
    /// <exception cref="OpenSSLCryptoException">底层 EVP_CipherInit_ex 失败时抛出</exception>
    public void Init(byte[] key, byte[]? iv, bool forEncryption, CipherPaddingMode paddingMode = CipherPaddingMode.PKCS7)
    {
        var code = TongsuoCryptoNative.EVP_CipherInit_ex(this.Handle, _cipher.Handle, IntPtr.Zero, key, iv, forEncryption ? 1 : 0);
        if (code <= 0)
        {
            throw new OpenSSLCryptoException("EVP_CipherInit_ex failed.", code);
        }

        // Set padding mode
        code = TongsuoCryptoNative.EVP_CIPHER_CTX_set_padding(this.Handle, (int)paddingMode);
        if (code <= 0)
        {
            throw new OpenSSLCryptoException("EVP_CIPHER_CTX_set_padding failed.", code);
        }
    }

    /// <summary>
    /// GCM 模式专用初始化（两步法）：先设置算法，再设置密钥和 Nonce。
    /// GCM 不使用填充，内部自动禁用。
    /// </summary>
    /// <param name="key">密钥，长度必须符合所用算法要求</param>
    /// <param name="nonce">
    /// GCM Nonce（初始化向量），推荐使用 12 字节（96 位）。
    /// <b>同一密钥下 Nonce 不得重复使用，否则破坏 GCM 安全性。</b>
    /// </param>
    /// <param name="forEncryption">true 为加密，false 为解密</param>
    /// <exception cref="OpenSSLCryptoException">底层 OpenSSL 操作失败时抛出</exception>
    public void InitGcm(byte[] key, byte[] nonce, bool forEncryption)
    {
        int enc = forEncryption ? 1 : 0;

        // 步骤 1：仅设置算法，key 和 iv 暂不设置
        var code = TongsuoCryptoNative.EVP_CipherInit_ex_WithNullKeyIv(
            this.Handle, _cipher.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, enc);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_CipherInit_ex (GCM step1: set cipher) failed.", code);

        // 步骤 2：设置 IV 长度（支持非默认 12 字节的 Nonce）
        unsafe
        {
            code = TongsuoCryptoNative.EVP_CIPHER_CTX_ctrl(
                this.Handle, TongsuoCryptoNative.EvpCtrlGcmSetIvLen, nonce.Length, null);
        }
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_CIPHER_CTX_ctrl (GCM SET_IVLEN) failed.", code);

        // 步骤 3：设置密钥和 Nonce
        code = TongsuoCryptoNative.EVP_CipherInit_ex(
            this.Handle, IntPtr.Zero, IntPtr.Zero, key, nonce, enc);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_CipherInit_ex (GCM step2: set key/nonce) failed.", code);

        // GCM 是流式模式，无需填充
        code = TongsuoCryptoNative.EVP_CIPHER_CTX_set_padding(this.Handle, 0);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_CIPHER_CTX_set_padding (GCM disable padding) failed.", code);
    }

    /// <summary>
    /// 设置 GCM 附加认证数据（AAD）。
    /// 必须在 <see cref="InitGcm"/> 之后、<see cref="Update"/> 处理密文/明文之前调用。
    /// AAD 参与认证但不参与加密，解密时必须传入与加密时完全相同的 AAD。
    /// </summary>
    /// <param name="aad">附加认证数据，不能为空</param>
    /// <exception cref="OpenSSLCryptoException">底层操作失败时抛出</exception>
    public void SetAad(ReadOnlySpan<byte> aad)
    {
        // 传 IntPtr.Zero 作为 output 告知 OpenSSL 这是 AAD 数据
        var code = TongsuoCryptoNative.EVP_CipherUpdate_Aad(
            this.Handle, IntPtr.Zero, out _, aad, aad.Length);
        if (code <= 0)
            throw new OpenSSLCryptoException("EVP_CipherUpdate (AAD) failed.", code);
    }

    /// <summary>
    /// 加密完成后获取 GCM 认证标签。必须在 <see cref="DoFinal"/> 之后调用。
    /// </summary>
    /// <param name="tag">接收标签的缓冲区，长度决定标签大小（通常为 16 字节）</param>
    /// <exception cref="OpenSSLCryptoException">底层操作失败时抛出</exception>
    public unsafe void GetGcmTag(Span<byte> tag)
    {
        fixed (byte* tagPtr = tag)
        {
            var code = TongsuoCryptoNative.EVP_CIPHER_CTX_ctrl(
                this.Handle, TongsuoCryptoNative.EvpCtrlGcmGetTag, tag.Length, tagPtr);
            if (code <= 0)
                throw new OpenSSLCryptoException("EVP_CIPHER_CTX_ctrl (GCM GET_TAG) failed.", code);
        }
    }

    /// <summary>
    /// 解密前设置期望的 GCM 认证标签。必须在 <see cref="DoFinal"/> 之前调用。
    /// <see cref="DoFinal"/> 会验证标签，若不匹配则返回失败。
    /// </summary>
    /// <param name="tag">期望的认证标签，长度必须与加密时产生的标签相同</param>
    /// <exception cref="OpenSSLCryptoException">底层操作失败时抛出</exception>
    public unsafe void SetGcmTag(ReadOnlySpan<byte> tag)
    {
        fixed (byte* tagPtr = tag)
        {
            var code = TongsuoCryptoNative.EVP_CIPHER_CTX_ctrl(
                this.Handle, TongsuoCryptoNative.EvpCtrlGcmSetTag, tag.Length, tagPtr);
            if (code <= 0)
                throw new OpenSSLCryptoException("EVP_CIPHER_CTX_ctrl (GCM SET_TAG) failed.", code);
        }
    }

    /// <summary>
    /// 处理数据块（加密或解密），可多次调用。
    /// </summary>
    /// <param name="data">输入数据</param>
    /// <param name="output">
    /// 输出缓冲区，大小至少为 <c>data.Length + 块大小 - 1</c>（流式模式等于 data.Length）
    /// </param>
    /// <param name="outputLength">实际写入 <paramref name="output"/> 的字节数</param>
    /// <exception cref="OpenSSLCryptoException">底层操作失败时抛出</exception>
    public void Update(ReadOnlySpan<byte> data, Span<byte> output, out int outputLength)
    {
        var code = TongsuoCryptoNative.EVP_CipherUpdate(this.Handle, output, out outputLength, data, data.Length);
        if (code <= 0)
        {
            throw new OpenSSLCryptoException("EVP_CipherUpdate failed.", code);
        }
    }

    /// <summary>
    /// 完成加密/解密操作，输出剩余数据（如填充块）。
    /// 对于 GCM 解密，此方法同时验证认证标签；验证失败则抛出异常。
    /// </summary>
    /// <param name="output">接收最终输出的缓冲区，大小至少为一个块大小</param>
    /// <param name="outputLength">实际写入 <paramref name="output"/> 的字节数</param>
    /// <exception cref="OpenSSLCryptoException">底层操作失败（含 GCM 标签验证失败）时抛出</exception>
    public void DoFinal(Span<byte> output, out int outputLength)
    {
        outputLength = 0;
        var code = TongsuoCryptoNative.EVP_CipherFinal_ex(this.Handle, output, ref outputLength);
        if (code <= 0)
        {
            throw new OpenSSLCryptoException("EVP_CipherFinal_ex failed.", code);
        }
    }

    /// <inheritdoc/>
    protected override void OnDispose()
    {
        TongsuoCryptoNative.EVP_CIPHER_CTX_free(Handle);
    }
}
