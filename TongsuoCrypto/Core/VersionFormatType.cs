namespace TongsuoCrypto.Core
{
    /// <summary>
    /// OpenSSL/Tongsuo版本信息格式类型
    /// </summary>
    public enum VersionFormatType
    {
        /// <summary>
        /// OpenSSL版本字符串
        /// </summary>
        OpenSSLVersion = 0,

        /// <summary>
        /// 编译标志
        /// </summary>
        OpenSSLCFlags = 1,

        /// <summary>
        /// 构建日期
        /// </summary>
        OpenSSLBuiltOn = 2,

        /// <summary>
        /// 平台信息
        /// </summary>
        OpenSSLPlatform = 3,

        /// <summary>
        /// 安装目录
        /// </summary>
        OpenSSLDir = 4,

        /// <summary>
        /// 引擎目录
        /// </summary>
        OpenSSLEnginesDir = 5,

        /// <summary>
        /// 版本字符串
        /// </summary>
        OpenSSLVersionString = 6,

        /// <summary>
        /// 完整版本字符串
        /// </summary>
        OpenSSLFullVersionString = 7,

        /// <summary>
        /// 模块目录
        /// </summary>
        OpenSSLModulesDir = 8,

        /// <summary>
        /// CPU信息
        /// </summary>
        OpenSSLCpuInfo = 9,

        /// <summary>
        /// Tongsuo版本信息
        /// </summary>
        TongsuoVersion = 11,

        /// <summary>
        /// QUIC信息 (如果启用)
        /// </summary>
        OpenSSLInfoQuic = 2000
    }
}
