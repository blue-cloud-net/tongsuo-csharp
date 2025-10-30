using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - 主入口文件
    /// 此文件包含库路径定义和基础常量，具体功能分布在其他分部文件中
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        // 根据系统选择不同的动态库名称
#if WINDOWS
        private const string LibraryName = "libcrypto.dll";
#elif MACOS
        private const string LibraryName = "libcrypto.dylib";  
#else
        private const string LibraryName = "/opt/tongsuo/lib64/libcrypto.so";
#endif

        #region 常量定义

        // 初始化选项
        public const ulong OpensslInitLoadCryptoStrings = 0x00000002;
        public const ulong OpensslInitAddAllCiphers = 0x00000004;
        public const ulong OpensslInitAddAllDigests = 0x00000008;
        public const ulong OpensslInitNoLoadConfig = 0x00000080;

        // SM3 常量
        public const int Sm3DigestLength = 32;
        public const int Sm3BlockSize = 64;

        // 常用的NID定义
        public const int NidSm2 = 1172;
        public const int NidSm2WithSm3 = 1204;
        public const int NidSecp256R1 = 415;
        public const int NidSecp384R1 = 715;
        public const int NidSecp521R1 = 716;
        
        // EVP_PKEY类型
        public const int EvpPkeySm2 = 1172;
        public const int EvpPkeyRsa = 6;
        public const int EvpPkeyEc = 408;
        
        // X.509相关常量
        public const int MbstringUtf8 = 0x1000;
        public const int VAsn1Utf8String = 12;

        // X509_NAME打印标志
        public const ulong XnFlagOneline = 0;
        public const ulong XnFlagMultiline = 1;
        public const ulong XnFlagRfc2253 = 2;

        // RSA填充常量
        public const int RsaPkcs1Padding = 1;
        public const int RsaSslv23Padding = 2;
        public const int RsaNoPadding = 3;
        public const int RsaPkcs1OaepPadding = 4;
        public const int RsaX931Padding = 5;
        public const int RsaPkcs1PssPadding = 6;

        #endregion
    }
}
