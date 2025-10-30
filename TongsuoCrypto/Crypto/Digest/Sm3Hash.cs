// using System;
// using System.Security.Cryptography;

// namespace TongsuoCrypto.Core
// {
//     /// <summary>
//     /// SM3哈希算法实现
//     /// SM3是中国国家密码管理局发布的哈希算法标准，输出256位(32字节)哈希值
//     /// </summary>
//     public sealed class Sm3Hash : HashAlgorithm
//     {
//         private IntPtr _ctx;
//         private bool _disposed;
//         private const int SM3_DIGEST_LENGTH = 32;
//         // SM3_CTX结构大小: 8个uint(A-H) + 2个uint(Nl,Nh) + 16个uint(data) + 1个uint(num) = 27 * 4 = 108字节
//         private const int SM3_CTX_SIZE = 108;

//         /// <summary>
//         /// 获取SM3哈希的输出大小（以位为单位）
//         /// </summary>
//         public override int HashSize => 256;

//         /// <summary>
//         /// 初始化 <see cref="Sm3Hash"/> 类的新实例
//         /// </summary>
//         public Sm3Hash()
//         {
//             Initialize();
//         }

//         /// <summary>
//         /// 初始化SM3哈希算法
//         /// </summary>
//         public override void Initialize()
//         {
//             if (_ctx == IntPtr.Zero)
//             {
//                 _ctx = Marshal.AllocHGlobal(SM3_CTX_SIZE);
//                 if (_ctx == IntPtr.Zero)
//                 {
//                     throw new CryptographicException("无法分配SM3_CTX内存");
//                 }
//             }

//             int result = TongsuoCryptoNative.SM3_Init(_ctx);
//             if (result != 1)
//             {
//                 throw new CryptographicException("SM3_Init初始化失败");
//             }
//         }

//         /// <summary>
//         /// 将数据路由到哈希算法以计算哈希值
//         /// </summary>
//         /// <param name="array">要计算哈希代码的输入数据</param>
//         /// <param name="ibStart">字节数组中的偏移量，从该位置开始使用数据</param>
//         /// <param name="cbSize">字节数组中用作数据的字节数</param>
//         protected override void HashCore(byte[] array, int ibStart, int cbSize)
//         {
//             if (_ctx == IntPtr.Zero)
//             {
//                 throw new ObjectDisposedException(nameof(Sm3Hash));
//             }

//             if (array == null)
//             {
//                 throw new ArgumentNullException(nameof(array));
//             }

//             if (ibStart < 0 || ibStart > array.Length)
//             {
//                 throw new ArgumentOutOfRangeException(nameof(ibStart));
//             }

//             if (cbSize < 0 || ibStart + cbSize > array.Length)
//             {
//                 throw new ArgumentOutOfRangeException(nameof(cbSize));
//             }

//             if (cbSize > 0)
//             {
//                 byte[] data = array;
//                 if (ibStart != 0)
//                 {
//                     data = new byte[cbSize];
//                     Buffer.BlockCopy(array, ibStart, data, 0, cbSize);
//                 }

//                 int result = TongsuoCryptoNative.SM3_Update(_ctx, data, (nuint)cbSize);
//                 if (result != 1)
//                 {
//                     throw new CryptographicException("SM3_Update更新失败");
//                 }
//             }
//         }

//         /// <summary>
//         /// 在加密流对象处理完最后的数据后完成哈希计算
//         /// </summary>
//         /// <returns>计算所得的哈希代码</returns>
//         protected override byte[] HashFinal()
//         {
//             if (_ctx == IntPtr.Zero)
//             {
//                 throw new ObjectDisposedException(nameof(Sm3Hash));
//             }

//             byte[] hash = new byte[SM3_DIGEST_LENGTH];

//             int result = TongsuoCryptoNative.SM3_Final(hash, _ctx);
//             if (result != 1)
//             {
//                 throw new CryptographicException("SM3_Final最终化失败");
//             }

//             return hash;
//         }

//         /// <summary>
//         /// 计算指定字节数组的SM3哈希值
//         /// </summary>
//         /// <param name="data">要计算哈希的数据</param>
//         /// <returns>计算所得的哈希代码</returns>
//         public static byte[] HashData(byte[] data)
//         {
//             if (data == null)
//             {
//                 throw new ArgumentNullException(nameof(data));
//             }

//             using (var sm3 = new Sm3Hash())
//             {
//                 return sm3.ComputeHash(data);
//             }
//         }

//         /// <summary>
//         /// 计算指定字节数组指定区域的SM3哈希值
//         /// </summary>
//         /// <param name="data">要计算哈希的数据</param>
//         /// <param name="offset">字节数组中的偏移量，从该位置开始使用数据</param>
//         /// <param name="count">字节数组中用作数据的字节数</param>
//         /// <returns>计算所得的哈希代码</returns>
//         public static byte[] HashData(byte[] data, int offset, int count)
//         {
//             if (data is null)
//             {
//                 throw new ArgumentNullException(nameof(data));
//             }

//             using (var sm3 = new Sm3Hash())
//             {
//                 return sm3.ComputeHash(data, offset, count);
//             }
//         }

//         /// <summary>
//         /// 释放由 <see cref="Sm3Hash"/> 使用的非托管资源，并可选择释放托管资源
//         /// </summary>
//         /// <param name="disposing">如果要释放托管资源，为 true；否则为 false</param>
//         protected override void Dispose(bool disposing)
//         {
//             if (!_disposed)
//             {
//                 if (_ctx != IntPtr.Zero)
//                 {
//                     // 使用Marshal.FreeHGlobal释放手动分配的内存
//                     Marshal.FreeHGlobal(_ctx);
//                     _ctx = IntPtr.Zero;
//                 }
//                 _disposed = true;
//             }

//             base.Dispose(disposing);
//         }
//     }
// }
