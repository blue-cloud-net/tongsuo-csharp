using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - 常量定义
    /// </summary>
    public static partial class TongsuoSslNative
    {
        #region SSL验证模式常量
        public const int SslVerifyNone = 0x00;
        public const int SslVerifyPeer = 0x01;
        public const int SslVerifyFailIfNoPeerCert = 0x02;
        public const int SslVerifyClientOnce = 0x04;
        #endregion

        #region 证书文件类型常量
        public const int SslFiletypePem = 1;
        public const int SslFiletypeAsn1 = 2;
        #endregion

        #region SSL错误代码常量
        public const int SslErrorNone = 0;
        public const int SslErrorSsl = 1;
        public const int SslErrorWantRead = 2;
        public const int SslErrorWantWrite = 3;
        public const int SslErrorWantX509Lookup = 4;
        public const int SslErrorSyscall = 5;
        public const int SslErrorZeroReturn = 6;
        public const int SslErrorWantConnect = 7;
        public const int SslErrorWantAccept = 8;
        #endregion

        #region SSL选项常量
        public const long SslOpNoSsLv2 = 0x01000000L;
        public const long SslOpNoSsLv3 = 0x02000000L;
        public const long SslOpNoTlSv1 = 0x04000000L;
        public const long SslOpNoTlSv11 = 0x10000000L;
        public const long SslOpNoTlSv12 = 0x08000000L;
        public const long SslOpNoTlSv13 = 0x20000000L;
        public const long SslOpSingleDhUse = 0x00100000L;
        public const long SslOpSingleEcdhUse = 0x00080000L;
        public const long SslOpNoCompression = 0x00020000L;
        #endregion

        #region 初始化选项常量
        public const ulong OpensslInitLoadSslStrings = 0x00200000L;
        public const ulong OpensslInitLoadCryptoStrings = 0x00000002L;
        #endregion

        #region SNI类型常量
        public const int TlsextNametypeHostName = 0;
        #endregion

        #region 会话缓存模式常量
        public const int SslSessCacheOff = 0x0000;
        public const int SslSessCacheClient = 0x0001;
        public const int SslSessCacheServer = 0x0002;
        public const int SslSessCacheBoth = (SslSessCacheClient | SslSessCacheServer);
        public const int SslSessCacheNoAutoClear = 0x0080;
        public const int SslSessCacheNoInternalLookup = 0x0100;
        public const int SslSessCacheNoInternalStore = 0x0200;
        public const int SslSessCacheNoInternal = (SslSessCacheNoInternalLookup | SslSessCacheNoInternalStore);
        #endregion

        #region SSL协议版本常量
        public const int Tls1Version = 0x0301;
        public const int Tls11Version = 0x0302;
        public const int Tls12Version = 0x0303;
        public const int Tls13Version = 0x0304;
        public const int Dtls1Version = 0xFEFF;
        public const int Dtls12Version = 0xFEFD;
        #endregion
    }
}
