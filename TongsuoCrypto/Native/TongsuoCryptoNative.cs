namespace TongsuoCrypto.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - 主入口文件
    /// 此文件包含库路径定义和基础常量，具体功能分布在其他分部文件中
    /// </summary>
    internal static partial class TongsuoCryptoNative
    {
        // 根据系统选择不同的动态库名称
#if WINDOWS
        private const string LibraryName = "libcrypto.dll";
#elif MACOS
        private const string LibraryName = "libcrypto.dylib";  
#else
        private const string LibraryName = "/opt/tongsuo/lib64/libcrypto.so.3";
#endif

        #region 常量定义

        #endregion

        #region 基础函数        
        /// <summary>
        /// 释放 OpenSSL 分配的内存（CRYPTO_free）。
        /// OPENSSL_free 是 C 宏，不能直接 P/Invoke，实际调用底层 CRYPTO_free。
        /// </summary>
        [LibraryImport(LibraryName)]
        public static partial void CRYPTO_free(IntPtr ptr, IntPtr file, int line);

        /// <summary>便捷包装，传入 IntPtr.Zero / 0 作为调试位置信息。</summary>
        public static void OPENSSL_free(IntPtr ptr) => CRYPTO_free(ptr, IntPtr.Zero, 0);
        #endregion

    }
}
