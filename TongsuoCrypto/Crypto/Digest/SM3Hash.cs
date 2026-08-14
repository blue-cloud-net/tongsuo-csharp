using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Crypto.Digest
{
    /// <summary>
    /// SM3哈希算法实现
    /// SM3是中国国家密码管理局发布的哈希算法标准，输出256位(32字节)哈希值
    /// </summary>
    public sealed class SM3Hash : HashAlgorithm
    {
        private MessageDigestContext _ctx;
        private bool _disposed;

        /// <summary>
        /// 初始化 <see cref="SM3Hash"/> 类的新实例
        /// </summary>
        public SM3Hash()
        {
            Initialize();
        }

        /// <summary>
        /// 初始化SM3哈希算法
        /// </summary>
        [MemberNotNull(nameof(_ctx))]
        public override void Initialize()
        {
            this.HashSizeValue = MessageDigest.SM3.Size * 8;
            
            _ctx = new MessageDigestContext(MessageDigest.SM3);
            _ctx.Init();
        }

        /// <summary>
        /// 将数据路由到哈希算法以计算哈希值
        /// </summary>
        /// <param name="array">要计算哈希代码的输入数据</param>
        /// <param name="ibStart">字节数组中的偏移量，从该位置开始使用数据</param>
        /// <param name="cbSize">字节数组中用作数据的字节数</param>
        protected override void HashCore(byte[] array, int ibStart, int cbSize)
            => _ctx.Update(array.AsSpan().Slice(ibStart, cbSize));

        protected override void HashCore(ReadOnlySpan<byte> source)
            => _ctx.Update(source);

        /// <summary>
        /// 在加密流对象处理完最后的数据后完成哈希计算
        /// </summary>
        /// <returns>计算所得的哈希代码</returns>
        protected override byte[] HashFinal() 
            => _ctx.DoFinal();

        /// <summary>
        /// 计算指定字节数组的SM3哈希值
        /// </summary>
        /// <param name="data">要计算哈希的数据</param>
        /// <returns>计算所得的哈希代码</returns>
        public static byte[] HashData(byte[] data)
        {
            using var sm3 = new SM3Hash();
            return sm3.ComputeHash(data);
        }

        /// <summary>
        /// 计算指定字节数组指定区域的SM3哈希值
        /// </summary>
        /// <param name="data">要计算哈希的数据</param>
        /// <param name="offset">字节数组中的偏移量，从该位置开始使用数据</param>
        /// <param name="count">字节数组中用作数据的字节数</param>
        /// <returns>计算所得的哈希代码</returns>
        public static byte[] HashData(byte[] data, int offset, int count)
        {
            using var sm3 = new SM3Hash();
            return sm3.ComputeHash(data, offset, count);
        }

        /// <summary>
        /// 释放由 <see cref="SM3Hash"/> 使用的非托管资源，并可选择释放托管资源
        /// </summary>
        /// <param name="disposing">如果要释放托管资源，为 true；否则为 false</param>
        protected override void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                _ctx.Dispose();

                _disposed = true;
            }

            base.Dispose(disposing);
        }
    }
}
