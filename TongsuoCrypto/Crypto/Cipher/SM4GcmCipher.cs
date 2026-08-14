using System.Security.Cryptography;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Crypto.Cipher;

/// <summary>
/// SM4-GCM 认证加密（AEAD）实现。
/// GCM（Galois/Counter Mode）在提供加密的同时，通过认证标签保证数据完整性和真实性。
/// </summary>
/// <remarks>
/// <para>安全注意事项：</para>
/// <list type="bullet">
///   <item>同一密钥下 Nonce <b>绝对不能重复使用</b>，否则将完全破坏 GCM 的机密性和认证性。</item>
///   <item>标签长度建议使用最大值 <see cref="TagSize"/>（16 字节），更短的标签会降低安全性。</item>
///   <item>解密时若标签验证失败，<b>不得使用</b>已解密的数据。</item>
/// </list>
/// </remarks>
public sealed class SM4GcmCipher : IDisposable
{
    /// <summary>SM4 密钥长度（字节）：128 位</summary>
    public const int KeySize = 16;

    /// <summary>GCM 认证标签长度（字节）：128 位（GCM 最大标签长度）</summary>
    public const int TagSize = 16;

    /// <summary>GCM Nonce 推荐长度（字节）：96 位（GCM 标准推荐长度，性能最优）</summary>
    public const int NonceSize = 12;

    /// <summary>
    /// 初始化 <see cref="SM4GcmCipher"/> 类的新实例。
    /// </summary>
    public SM4GcmCipher() { }

    /// <summary>
    /// SM4-GCM 加密，同时生成认证标签。
    /// </summary>
    /// <param name="key">SM4 密钥，必须为 <see cref="KeySize"/>（16）字节</param>
    /// <param name="nonce">
    /// GCM Nonce，必须为 <see cref="NonceSize"/>（12）字节。
    /// 每次加密必须使用唯一的 Nonce，推荐通过 <see cref="RandomNumberGenerator.GetBytes(int)"/> 生成。
    /// </param>
    /// <param name="plaintext">待加密的明文数据</param>
    /// <param name="ciphertext">密文输出缓冲区，长度必须等于 <paramref name="plaintext"/> 长度</param>
    /// <param name="tag">
    /// 认证标签输出缓冲区，长度必须等于 <see cref="TagSize"/>（16）字节。
    /// 需将此标签与密文一同存储或传输，解密时需提供。
    /// </param>
    /// <param name="associatedData">
    /// 附加认证数据（AAD），仅参与完整性认证，不被加密，可为空。
    /// 典型用途：加密数据包头（如版本、地址）而无需加密内容。
    /// 解密时必须提供与加密时完全相同的 AAD。
    /// </param>
    /// <exception cref="ArgumentException">参数长度不符合要求时抛出</exception>
    /// <exception cref="OpenSSLCryptoException">底层 OpenSSL 操作失败时抛出</exception>
    /// <example>
    /// <code>
    /// var sm4gcm = new SM4GcmCipher();
    /// byte[] key   = RandomNumberGenerator.GetBytes(SM4GcmCipher.KeySize);
    /// byte[] nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
    /// byte[] plaintext  = Encoding.UTF8.GetBytes("Hello, SM4-GCM!");
    /// byte[] ciphertext = new byte[plaintext.Length];
    /// byte[] tag        = new byte[SM4GcmCipher.TagSize];
    /// sm4gcm.Encrypt(key, nonce, plaintext, ciphertext, tag);
    /// </code>
    /// </example>
    public void Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData = default)
    {
        ValidateParameters(key, nonce, ciphertext, plaintext.Length, tag);

        using var ctx = new CipherContext(Core.Crypto.Cipher.SM4_GCM);
        ctx.InitGcm(key.ToArray(), nonce.ToArray(), forEncryption: true);

        if (!associatedData.IsEmpty)
            ctx.SetAad(associatedData);

        // GCM 是流式模式，输出长度等于输入长度
        ctx.Update(plaintext, ciphertext, out _);

        // GCM 加密 DoFinal 不产生额外数据，但需调用以完成内部状态
        Span<byte> finalBuf = stackalloc byte[16];
        ctx.DoFinal(finalBuf, out _);

        // 获取认证标签
        ctx.GetGcmTag(tag);
    }

    /// <summary>
    /// SM4-GCM 解密并验证认证标签。
    /// </summary>
    /// <param name="key">SM4 密钥，必须为 <see cref="KeySize"/>（16）字节</param>
    /// <param name="nonce">加密时使用的 Nonce，必须为 <see cref="NonceSize"/>（12）字节</param>
    /// <param name="ciphertext">待解密的密文数据</param>
    /// <param name="tag">
    /// 加密时生成的认证标签，长度必须为 <see cref="TagSize"/>（16）字节。
    /// 若标签验证失败，方法将抛出 <see cref="CryptographicException"/>。
    /// </param>
    /// <param name="plaintext">明文输出缓冲区，长度必须等于 <paramref name="ciphertext"/> 长度</param>
    /// <param name="associatedData">附加认证数据（AAD），必须与加密时传入的值完全相同</param>
    /// <exception cref="ArgumentException">参数长度不符合要求时抛出</exception>
    /// <exception cref="CryptographicException">认证标签验证失败（数据被篡改或密钥/Nonce/AAD 不匹配）时抛出</exception>
    /// <exception cref="OpenSSLCryptoException">其他底层 OpenSSL 操作失败时抛出</exception>
    public void Decrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData = default)
    {
        ValidateParameters(key, nonce, plaintext, ciphertext.Length, tag);

        using var ctx = new CipherContext(Core.Crypto.Cipher.SM4_GCM);
        ctx.InitGcm(key.ToArray(), nonce.ToArray(), forEncryption: false);

        if (!associatedData.IsEmpty)
            ctx.SetAad(associatedData);

        ctx.Update(ciphertext, plaintext, out _);

        // 设置期望的认证标签（必须在 DoFinal 之前）
        ctx.SetGcmTag(tag);

        // DoFinal 验证标签：失败时抛出 OpenSSLCryptoException
        Span<byte> finalBuf = stackalloc byte[16];
        try
        {
            ctx.DoFinal(finalBuf, out _);
        }
        catch (OpenSSLCryptoException ex)
        {
            throw new CryptographicException("SM4-GCM 认证标签验证失败：数据可能已被篡改，或密钥/Nonce/AAD 不匹配。", ex);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        GC.SuppressFinalize(this);
    }

    /// <summary>验证公共参数约束</summary>
    private static void ValidateParameters(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        Span<byte> outputBuf,
        int expectedOutputLen,
        ReadOnlySpan<byte> tag)
    {
        if (key.Length != KeySize)
            throw new ArgumentException($"SM4-GCM 密钥长度必须为 {KeySize} 字节。", nameof(key));
        if (nonce.Length != NonceSize)
            throw new ArgumentException($"SM4-GCM Nonce 长度必须为 {NonceSize} 字节。", nameof(nonce));
        if (outputBuf.Length != expectedOutputLen)
            throw new ArgumentException("输出缓冲区长度必须等于输入数据长度。");
        if (tag.Length != TagSize)
            throw new ArgumentException($"SM4-GCM 标签长度必须为 {TagSize} 字节。", nameof(tag));
    }
}
