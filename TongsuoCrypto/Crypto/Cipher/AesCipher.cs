using System.Security.Cryptography;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Crypto.Cipher;

/// <summary>
/// AES 对称加密算法实现，基于铜锁（Tongsuo）原生库。
/// 支持 128 位和 256 位密钥，支持 ECB 和 CBC 加密模式。
/// CTR 模式通过 <see cref="CreateCtrTransform"/> 静态方法暴露。
/// </summary>
/// <remarks>
/// 本类继承 <see cref="SymmetricAlgorithm"/>，可直接用于 <see cref="CryptoStream"/>。
/// 若需要 GCM 认证加密，请使用 <see cref="System.Security.Cryptography.AesGcm"/>（.NET 内置）。
/// </remarks>
public sealed class AesCipher : SymmetricAlgorithm
{
    private static readonly KeySizes[] s_legalBlockSizes = { new KeySizes(128, 128, 0) };
    private static readonly KeySizes[] s_legalKeySizes   = { new KeySizes(128, 256, 128) };

    /// <summary>
    /// 初始化 <see cref="AesCipher"/> 类的新实例，默认使用 256 位密钥 + CBC 模式 + PKCS7 填充。
    /// </summary>
    public AesCipher()
    {
        LegalBlockSizesValue = s_legalBlockSizes;
        LegalKeySizesValue   = s_legalKeySizes;

        BlockSizeValue   = 128;
        KeySizeValue     = 256;          // 默认 256 位密钥
        FeedbackSizeValue = BlockSizeValue;

        ModeValue    = System.Security.Cryptography.CipherMode.CBC;
        PaddingValue = System.Security.Cryptography.PaddingMode.PKCS7;
    }

    /// <summary>
    /// 创建 AES 加密器，使用实例的 <see cref="SymmetricAlgorithm.Mode"/>、
    /// <see cref="SymmetricAlgorithm.Padding"/> 和 <see cref="SymmetricAlgorithm.KeySize"/> 设置。
    /// </summary>
    /// <param name="rgbKey">AES 密钥，必须为 16 字节（128 位）或 32 字节（256 位）</param>
    /// <param name="rgbIV">初始化向量，ECB 模式传 null，其他模式必须为 16 字节（128 位）</param>
    /// <returns>加密转换器</returns>
    public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[]? rgbIV)
        => CreateTransform(rgbKey, rgbIV, forEncryption: true);

    /// <summary>
    /// 创建 AES 解密器，使用实例的 <see cref="SymmetricAlgorithm.Mode"/>、
    /// <see cref="SymmetricAlgorithm.Padding"/> 和 <see cref="SymmetricAlgorithm.KeySize"/> 设置。
    /// </summary>
    /// <param name="rgbKey">AES 密钥，必须为 16 字节（128 位）或 32 字节（256 位）</param>
    /// <param name="rgbIV">初始化向量，ECB 模式传 null，其他模式必须为 16 字节（128 位）</param>
    /// <returns>解密转换器</returns>
    public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[]? rgbIV)
        => CreateTransform(rgbKey, rgbIV, forEncryption: false);

    /// <summary>
    /// 生成符合当前 <see cref="SymmetricAlgorithm.KeySize"/> 的随机 AES 密钥。
    /// </summary>
    public override void GenerateKey()
        => KeyValue = RandomNumberGenerator.GetBytes(KeySizeValue / 8);

    /// <summary>
    /// 生成随机 AES 初始化向量（128 位）。
    /// </summary>
    public override void GenerateIV()
        => IVValue = RandomNumberGenerator.GetBytes(BlockSizeValue / 8);

    /// <summary>
    /// 创建 AES-CTR 模式的加密/解密转换器。
    /// CTR 为流密码，加密与解密操作相同，不需要填充。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 16 字节（128 位）或 32 字节（256 位）</param>
    /// <param name="iv">计数器初始值（IV），必须为 16 字节（128 位）</param>
    /// <returns>实现 <see cref="ICryptoTransform"/> 的 CTR 转换器</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> 或 <paramref name="iv"/> 为 null 时抛出</exception>
    /// <exception cref="ArgumentException">密钥长度不为 16 或 32 字节，或 IV 长度不为 16 字节时抛出</exception>
    public static ICryptoTransform CreateCtrTransform(byte[] key, byte[] iv)
    {
        if (key is null) throw new ArgumentNullException(nameof(key));
        if (iv is null)  throw new ArgumentNullException(nameof(iv));
        if (key.Length != 16 && key.Length != 32)
            throw new ArgumentException("AES-CTR 密钥长度必须为 16 字节（128 位）或 32 字节（256 位）。", nameof(key));
        if (iv.Length != 16)
            throw new ArgumentException("AES-CTR IV 长度必须为 16 字节（128 位）。", nameof(iv));

        var cipher = key.Length == 16 ? Core.Crypto.Cipher.AES_128_CTR : Core.Crypto.Cipher.AES_256_CTR;
        return new AesCryptoTransform(cipher, key, iv, forEncryption: true, CipherPaddingMode.None, blockSize: 16);
    }

    /// <summary>
    /// 使用 AES-CTR 模式加密或解密数据（两者操作相同）。
    /// </summary>
    /// <param name="data">输入数据</param>
    /// <param name="key">AES 密钥，16 或 32 字节</param>
    /// <param name="iv">计数器初始值，16 字节</param>
    /// <returns>输出数据，长度等于输入数据长度</returns>
    public static byte[] TransformCtr(byte[] data, byte[] key, byte[] iv)
    {
        using var transform = CreateCtrTransform(key, iv);
        return transform.TransformFinalBlock(data, 0, data.Length);
    }

    /// <summary>内部创建加密/解密转换器</summary>
    private ICryptoTransform CreateTransform(byte[] key, byte[]? iv, bool forEncryption)
    {
        if (key is null) throw new ArgumentNullException(nameof(key));
        if (key.Length != 16 && key.Length != 32)
            throw new ArgumentException("AES 密钥长度必须为 16 字节（128 位）或 32 字节（256 位）。", nameof(key));

        // 根据模式和密钥长度选择 Cipher 预定义实例
        var cipher = (ModeValue, key.Length) switch
        {
            (System.Security.Cryptography.CipherMode.ECB, 16) => Core.Crypto.Cipher.AES_128_ECB,
            (System.Security.Cryptography.CipherMode.ECB, 32) => Core.Crypto.Cipher.AES_256_ECB,
            (System.Security.Cryptography.CipherMode.CBC, 16) => Core.Crypto.Cipher.AES_128_CBC,
            (System.Security.Cryptography.CipherMode.CBC, 32) => Core.Crypto.Cipher.AES_256_CBC,
            (System.Security.Cryptography.CipherMode.CFB, _)  => throw new CryptographicException("AES-CFB 模式暂未支持，请使用 CreateCtrTransform 或 AesGcm。"),
            (System.Security.Cryptography.CipherMode.OFB, _)  => throw new CryptographicException("AES-OFB 模式暂未支持，请使用 CreateCtrTransform 或 AesGcm。"),
            _ => throw new CryptographicException($"AES 不支持 {ModeValue} 模式与 {key.Length * 8} 位密钥的组合。")
        };

        if (ModeValue != System.Security.Cryptography.CipherMode.ECB)
        {
            if (iv is null)
                throw new ArgumentNullException(nameof(iv), $"{ModeValue} 模式需要 IV。");
            if (iv.Length != 16)
                throw new ArgumentException("AES IV 长度必须为 16 字节（128 位）。", nameof(iv));
        }

        var paddingMode = PaddingValue switch
        {
            System.Security.Cryptography.PaddingMode.None     => CipherPaddingMode.None,
            System.Security.Cryptography.PaddingMode.PKCS7    => CipherPaddingMode.PKCS7,
            System.Security.Cryptography.PaddingMode.Zeros    => CipherPaddingMode.Zero,
            System.Security.Cryptography.PaddingMode.ANSIX923 => CipherPaddingMode.ANSI923,
            System.Security.Cryptography.PaddingMode.ISO10126 => CipherPaddingMode.ISO10126,
            _ => throw new CryptographicException($"不支持的填充模式：{PaddingValue}。")
        };

        return new AesCryptoTransform(cipher, key, iv, forEncryption, paddingMode, BlockSizeValue / 8);
    }

    /// <summary>
    /// AES 加密/解密转换器（内部实现）。
    /// </summary>
    private sealed class AesCryptoTransform : ICryptoTransform
    {
        private readonly CipherContext _ctx;
        private readonly int _blockSize;
        private bool _disposed;

        /// <summary>
        /// 创建 AES 转换器并完成初始化。
        /// </summary>
        internal AesCryptoTransform(
            Core.Crypto.Cipher cipher,
            byte[] key,
            byte[]? iv,
            bool forEncryption,
            CipherPaddingMode paddingMode,
            int blockSize)
        {
            _ctx = new CipherContext(cipher);
            _ctx.Init(key, iv, forEncryption, paddingMode);
            _blockSize = blockSize;
        }

        /// <inheritdoc/>
        public bool CanReuseTransform => false;

        /// <inheritdoc/>
        public bool CanTransformMultipleBlocks => true;

        /// <inheritdoc/>
        public int InputBlockSize => _blockSize;

        /// <inheritdoc/>
        public int OutputBlockSize => _blockSize;

        /// <inheritdoc/>
        public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
        {
            if (inputBuffer is null)  throw new ArgumentNullException(nameof(inputBuffer));
            if (outputBuffer is null) throw new ArgumentNullException(nameof(outputBuffer));

            var inputSpan  = inputBuffer.AsSpan(inputOffset, inputCount);
            var outputSpan = outputBuffer.AsSpan(outputOffset);
            _ctx.Update(inputSpan, outputSpan, out int outputLength);
            return outputLength;
        }

        /// <inheritdoc/>
        public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
        {
            if (inputBuffer is null) throw new ArgumentNullException(nameof(inputBuffer));

            // 分配足够缓冲区（输入 + 可能的填充块）
            var buffer = new byte[inputCount + _blockSize];
            int totalOutput = 0;

            if (inputCount > 0)
            {
                var inputSpan = inputBuffer.AsSpan(inputOffset, inputCount);
                _ctx.Update(inputSpan, buffer.AsSpan(), out int updateLen);
                totalOutput += updateLen;
            }

            _ctx.DoFinal(buffer.AsSpan(totalOutput), out int finalLen);
            totalOutput += finalLen;

            return buffer[..totalOutput];
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            if (!_disposed)
            {
                _ctx.Dispose();
                _disposed = true;
            }
        }
    }
}
