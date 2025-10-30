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
        [LibraryImport(LibraryName)]
        public static partial void OPENSSL_free(IntPtr p);
        #endregion

    }
}
