using System.Security.Cryptography;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Crypto.Cipher
{
    /// <summary>
    /// SM4对称加密算法实现
    /// SM4是中国国家密码管理局发布的分组密码算法标准，密钥长度128位，分组长度128位
    /// </summary>
    public sealed class SM4Cipher : SymmetricAlgorithm
    {
        private static readonly KeySizes[] s_legalBlockSizes = { new KeySizes(128, 128, 0) };
        private static readonly KeySizes[] s_legalKeySizes = { new KeySizes(128, 128, 0) };

        /// <summary>
        /// 初始化 <see cref="SM4Cipher"/> 类的新实例
        /// </summary>
        public SM4Cipher()
        {
            LegalBlockSizesValue = s_legalBlockSizes;
            LegalKeySizesValue = s_legalKeySizes;
            
            BlockSizeValue = 128;
            KeySizeValue = 128;
            FeedbackSizeValue = BlockSizeValue;
            
            // 默认使用CBC模式
            ModeValue = System.Security.Cryptography.CipherMode.CBC;
            PaddingValue = System.Security.Cryptography.PaddingMode.PKCS7;
        }

        /// <summary>
        /// 创建对称加密器对象
        /// </summary>
        /// <param name="rgbKey">用于对称算法的密钥</param>
        /// <param name="rgbIV">用于对称算法的初始化向量</param>
        /// <returns>对称加密器对象</returns>
        public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[]? rgbIV)
        {
            return CreateTransform(rgbKey, rgbIV, true);
        }

        /// <summary>
        /// 创建对称解密器对象
        /// </summary>
        /// <param name="rgbKey">用于对称算法的密钥</param>
        /// <param name="rgbIV">用于对称算法的初始化向量</param>
        /// <returns>对称解密器对象</returns>
        public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[]? rgbIV)
        {
            return CreateTransform(rgbKey, rgbIV, false);
        }

        /// <summary>
        /// 生成用于该算法的随机密钥
        /// </summary>
        public override void GenerateKey()
        {
            KeyValue = RandomNumberGenerator.GetBytes(KeySizeValue / 8);
        }

        /// <summary>
        /// 生成用于该算法的随机初始化向量
        /// </summary>
        public override void GenerateIV()
        {
            IVValue = RandomNumberGenerator.GetBytes(BlockSizeValue / 8);
        }

        /// <summary>
        /// 创建加密/解密转换器
        /// </summary>
        private ICryptoTransform CreateTransform(byte[] key, byte[]? iv, bool forEncryption)
        {
            if (key == null)
                throw new ArgumentNullException(nameof(key));

            if (key.Length != 16) // 128 bits = 16 bytes
                throw new ArgumentException("SM4 requires a 128-bit (16 bytes) key.", nameof(key));

            // 获取对应模式的Cipher
            var cipher = ModeValue switch
            {
                System.Security.Cryptography.CipherMode.ECB => Core.Crypto.Cipher.SM4_ECB,
                System.Security.Cryptography.CipherMode.CBC => Core.Crypto.Cipher.SM4_CBC,
                System.Security.Cryptography.CipherMode.CFB => throw new CryptographicException("SM4-CFB 模式暂未支持。"),
                System.Security.Cryptography.CipherMode.OFB => throw new CryptographicException("SM4-OFB 模式暂未支持。"),
                System.Security.Cryptography.CipherMode.CTS => throw new CryptographicException("SM4-CTS 模式不受支持。"),
                _ => throw new CryptographicException($"SM4 不支持 {ModeValue} 模式。")
            };

            // ECB模式不需要IV
            if (ModeValue != System.Security.Cryptography.CipherMode.ECB && iv == null)
                throw new ArgumentNullException(nameof(iv), $"IV is required for {ModeValue} mode.");

            if (iv != null && iv.Length != 16) // 128 bits = 16 bytes
                throw new ArgumentException("SM4 requires a 128-bit (16 bytes) IV.", nameof(iv));

            // 转换PaddingMode
            var paddingMode = PaddingValue switch
            {
                System.Security.Cryptography.PaddingMode.None => CipherPaddingMode.None,
                System.Security.Cryptography.PaddingMode.PKCS7 => CipherPaddingMode.PKCS7,
                System.Security.Cryptography.PaddingMode.Zeros => CipherPaddingMode.Zero,
                System.Security.Cryptography.PaddingMode.ANSIX923 => CipherPaddingMode.ANSI923,
                System.Security.Cryptography.PaddingMode.ISO10126 => CipherPaddingMode.ISO10126,
                _ => throw new CryptographicException($"Padding mode {PaddingValue} is not supported.")
            };

            return new SM4CryptoTransform(cipher, key, iv, forEncryption, paddingMode, BlockSizeValue / 8);
        }

        /// <summary>
        /// SM4加密/解密转换器
        /// </summary>
        private sealed class SM4CryptoTransform : ICryptoTransform
        {
            private readonly CipherContext _ctx;
            private readonly int _blockSize;
            private bool _disposed;

            public SM4CryptoTransform(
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

            public bool CanReuseTransform => false;
            public bool CanTransformMultipleBlocks => true;
            public int InputBlockSize => _blockSize;
            public int OutputBlockSize => _blockSize;

            public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
            {
                if (inputBuffer == null)
                    throw new ArgumentNullException(nameof(inputBuffer));
                if (outputBuffer == null)
                    throw new ArgumentNullException(nameof(outputBuffer));
                if (inputOffset < 0)
                    throw new ArgumentOutOfRangeException(nameof(inputOffset));
                if (inputCount < 0 || inputCount > inputBuffer.Length)
                    throw new ArgumentOutOfRangeException(nameof(inputCount));
                if (inputBuffer.Length - inputCount < inputOffset)
                    throw new ArgumentException("Invalid input buffer length.");
                
                var inputSpan = inputBuffer.AsSpan().Slice(inputOffset, inputCount);
                var outputSpan = outputBuffer.AsSpan().Slice(outputOffset);
                
                _ctx.Update(inputSpan, outputSpan, out int outputLength);
                return outputLength;
            }

            public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
            {
                if (inputBuffer == null)
                    throw new ArgumentNullException(nameof(inputBuffer));
                if (inputOffset < 0)
                    throw new ArgumentOutOfRangeException(nameof(inputOffset));
                if (inputCount < 0 || inputCount > inputBuffer.Length)
                    throw new ArgumentOutOfRangeException(nameof(inputCount));
                if (inputBuffer.Length - inputCount < inputOffset)
                    throw new ArgumentException("Invalid input buffer length.");

                // 分配足够的缓冲区（输入数据 + 可能的填充块）
                var buffer = new byte[inputCount + _blockSize];
                var bufferSpan = buffer.AsSpan();
                
                int totalOutput = 0;

                // 处理输入数据
                if (inputCount > 0)
                {
                    var inputSpan = inputBuffer.AsSpan().Slice(inputOffset, inputCount);
                    _ctx.Update(inputSpan, bufferSpan, out int outputLength);
                    totalOutput += outputLength;
                }

                // 完成加密/解密（处理填充）
                _ctx.DoFinal(bufferSpan.Slice(totalOutput), out int finalLength);
                totalOutput += finalLength;

                // 返回实际输出大小的数组
                var result = new byte[totalOutput];
                buffer.AsSpan(0, totalOutput).CopyTo(result);
                return result;
            }

            public void Dispose()
            {
                if (!_disposed)
                {
                    _ctx.Dispose();
                    _disposed = true;
                }
            }
        }

        /// <summary>
        /// 使用SM4-ECB模式加密数据
        /// </summary>
        /// <param name="data">要加密的数据</param>
        /// <param name="key">128位密钥（16字节）</param>
        /// <returns>加密后的数据</returns>
        public static byte[] EncryptECB(byte[] data, byte[] key)
        {
            using var sm4 = new SM4Cipher();
            sm4.Mode = System.Security.Cryptography.CipherMode.ECB;
            sm4.Key = key;
            sm4.Padding = System.Security.Cryptography.PaddingMode.PKCS7;
            
            using var encryptor = sm4.CreateEncryptor();
            return encryptor.TransformFinalBlock(data, 0, data.Length);
        }

        /// <summary>
        /// 使用SM4-ECB模式解密数据
        /// </summary>
        /// <param name="data">要解密的数据</param>
        /// <param name="key">128位密钥（16字节）</param>
        /// <returns>解密后的数据</returns>
        public static byte[] DecryptECB(byte[] data, byte[] key)
        {
            using var sm4 = new SM4Cipher();
            sm4.Mode = System.Security.Cryptography.CipherMode.ECB;
            sm4.Key = key;
            sm4.Padding = System.Security.Cryptography.PaddingMode.PKCS7;
            
            using var decryptor = sm4.CreateDecryptor();
            return decryptor.TransformFinalBlock(data, 0, data.Length);
        }

        /// <summary>
        /// 使用SM4-CBC模式加密数据
        /// </summary>
        /// <param name="data">要加密的数据</param>
        /// <param name="key">128位密钥（16字节）</param>
        /// <param name="iv">128位初始化向量（16字节）</param>
        /// <returns>加密后的数据</returns>
        public static byte[] EncryptCBC(byte[] data, byte[] key, byte[] iv)
        {
            using var sm4 = new SM4Cipher();
            sm4.Mode = System.Security.Cryptography.CipherMode.CBC;
            sm4.Key = key;
            sm4.IV = iv;
            sm4.Padding = System.Security.Cryptography.PaddingMode.PKCS7;
            
            using var encryptor = sm4.CreateEncryptor();
            return encryptor.TransformFinalBlock(data, 0, data.Length);
        }

        /// <summary>
        /// 使用SM4-CBC模式解密数据
        /// </summary>
        /// <param name="data">要解密的数据</param>
        /// <param name="key">128位密钥（16字节）</param>
        /// <param name="iv">128位初始化向量（16字节）</param>
        /// <returns>解密后的数据</returns>
        public static byte[] DecryptCBC(byte[] data, byte[] key, byte[] iv)
        {
            using var sm4 = new SM4Cipher();
            sm4.Mode = System.Security.Cryptography.CipherMode.CBC;
            sm4.Key = key;
            sm4.IV = iv;
            sm4.Padding = System.Security.Cryptography.PaddingMode.PKCS7;
            
            using var decryptor = sm4.CreateDecryptor();
            return decryptor.TransformFinalBlock(data, 0, data.Length);
        }

        /// <summary>
        /// 创建 SM4-CTR 模式的加密/解密转换器。
        /// CTR 模式为流密码，加密与解密操作完全相同，不需要填充。
        /// </summary>
        /// <param name="key">SM4 密钥，必须为 16 字节（128 位）</param>
        /// <param name="iv">计数器初始值（IV），必须为 16 字节（128 位）</param>
        /// <returns>实现 <see cref="ICryptoTransform"/> 的 CTR 转换器</returns>
        /// <exception cref="ArgumentNullException"><paramref name="key"/> 或 <paramref name="iv"/> 为 null 时抛出</exception>
        /// <exception cref="ArgumentException">密钥或 IV 长度不为 16 字节时抛出</exception>
        public static ICryptoTransform CreateCtrTransform(byte[] key, byte[] iv)
        {
            if (key is null) throw new ArgumentNullException(nameof(key));
            if (iv is null) throw new ArgumentNullException(nameof(iv));
            if (key.Length != 16)
                throw new ArgumentException("SM4-CTR 密钥长度必须为 16 字节（128 位）。", nameof(key));
            if (iv.Length != 16)
                throw new ArgumentException("SM4-CTR IV 长度必须为 16 字节（128 位）。", nameof(iv));

            return new SM4CryptoTransform(
                Core.Crypto.Cipher.SM4_CTR, key, iv,
                forEncryption: true,          // CTR 模式加密 == 解密
                CipherPaddingMode.None,
                blockSize: 16);
        }

        /// <summary>
        /// 使用 SM4-CTR 模式加密或解密数据（CTR 模式加密与解密操作相同）。
        /// </summary>
        /// <param name="data">输入数据（明文或密文）</param>
        /// <param name="key">SM4 密钥，必须为 16 字节</param>
        /// <param name="iv">计数器初始值，必须为 16 字节</param>
        /// <returns>输出数据（密文或明文），长度等于输入数据长度</returns>
        public static byte[] TransformCtr(byte[] data, byte[] key, byte[] iv)
        {
            using var transform = CreateCtrTransform(key, iv);
            return transform.TransformFinalBlock(data, 0, data.Length);
        }
    }
}
