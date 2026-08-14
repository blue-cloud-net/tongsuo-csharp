namespace TongsuoCrypto.Native;

/// <summary>
/// 铜锁(Tongsuo) EVP_PKEY 非对称密钥相关的 P/Invoke 接口定义
/// </summary>
internal static partial class TongsuoCryptoNative
{
    #region 密钥类型常量

    /// <summary>RSA 密钥类型（EVP_PKEY_RSA）</summary>
    internal const int EvpPkeyRsa = 6;

    /// <summary>EC 密钥类型（EVP_PKEY_EC）</summary>
    internal const int EvpPkeyEc = 408;

    /// <summary>SM2 密钥类型（NID_sm2）</summary>
    internal const int EvpPkeySm2 = 1172;

    /// <summary>NIST P-256 曲线 NID（NID_X9_62_prime256v1）</summary>
    internal const int NidP256 = 415;

    /// <summary>NIST P-384 曲线 NID（NID_secp384r1）</summary>
    internal const int NidP384 = 715;

    /// <summary>RSA PKCS#1 v1.5 填充（RSA_PKCS1_PADDING）</summary>
    internal const int RsaPkcs1Padding = 1;

    /// <summary>RSA OAEP 填充（RSA_PKCS1_OAEP_PADDING）</summary>
    internal const int RsaOaepPadding = 4;

    /// <summary>RSA-PSS 填充（RSA_PKCS1_PSS_PADDING）</summary>
    internal const int RsaPssPadding = 6;

    #endregion

    #region EVP_PKEY 生命周期

    /// <summary>
    /// 释放 EVP_PKEY 对象（EVP_PKEY_free）。
    /// 当引用计数降为 0 时才真正释放内存。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial void EVP_PKEY_free(IntPtr pkey);

    /// <summary>
    /// 获取 EVP_PKEY 的类型 NID（EVP_PKEY_get_id）。
    /// 返回值如 <see cref="EvpPkeyRsa"/>、<see cref="EvpPkeySm2"/>。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_get_id(IntPtr pkey);

    /// <summary>
    /// 获取密钥长度（位数，EVP_PKEY_get_bits）。
    /// 例如 SM2/P256 返回 256，RSA-2048 返回 2048。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_get_bits(IntPtr pkey);

    #endregion

    #region EVP_PKEY_CTX 生命周期

    /// <summary>
    /// 基于已有密钥创建操作上下文（EVP_PKEY_CTX_new）。
    /// 用于签名、验签、加密、解密、ECDH 等操作。
    /// </summary>
    /// <param name="pkey">密钥指针</param>
    /// <param name="e">引擎指针，传 IntPtr.Zero 使用默认引擎</param>
    /// <returns>成功返回 EVP_PKEY_CTX 指针，失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr EVP_PKEY_CTX_new(IntPtr pkey, IntPtr e);

    /// <summary>
    /// 基于密钥类型 NID 创建操作上下文（EVP_PKEY_CTX_new_id）。
    /// 用于密钥对生成，传入 <see cref="EvpPkeySm2"/>、<see cref="EvpPkeyRsa"/> 等。
    /// </summary>
    /// <param name="id">密钥类型 NID</param>
    /// <param name="e">引擎指针，传 IntPtr.Zero</param>
    /// <returns>成功返回 EVP_PKEY_CTX 指针，失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr EVP_PKEY_CTX_new_id(int id, IntPtr e);

    /// <summary>
    /// 释放 EVP_PKEY_CTX 对象（EVP_PKEY_CTX_free）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial void EVP_PKEY_CTX_free(IntPtr ctx);

    #endregion

    #region 密钥对生成

    /// <summary>
    /// 初始化密钥生成上下文（EVP_PKEY_keygen_init）。
    /// 必须在调用 <see cref="EVP_PKEY_keygen"/> 之前调用。
    /// </summary>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_keygen_init(IntPtr ctx);

    /// <summary>
    /// 执行密钥对生成（EVP_PKEY_keygen）。
    /// </summary>
    /// <param name="ctx">已通过 <see cref="EVP_PKEY_keygen_init"/> 初始化的上下文</param>
    /// <param name="ppkey">接收生成密钥的指针（由调用方负责 EVP_PKEY_free）</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_keygen(IntPtr ctx, out IntPtr ppkey);

    /// <summary>
    /// 设置 RSA 密钥生成的位长（EVP_PKEY_CTX_set_rsa_keygen_bits）。
    /// </summary>
    /// <param name="ctx">密钥生成上下文</param>
    /// <param name="mbits">密钥位长，如 2048、4096</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_CTX_set_rsa_keygen_bits(IntPtr ctx, int mbits);

    /// <summary>
    /// 设置 EC 密钥生成的曲线 NID（EVP_PKEY_CTX_set_ec_paramgen_curve_nid）。
    /// </summary>
    /// <param name="ctx">密钥生成上下文</param>
    /// <param name="nid">曲线 NID，如 <see cref="NidP256"/>、<see cref="NidP384"/></param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_CTX_set_ec_paramgen_curve_nid(IntPtr ctx, int nid);

    #endregion

    #region SM2 专用

    /// <summary>
    /// 设置 SM2 操作的用户 ID（EVP_PKEY_CTX_set1_id）。
    /// 必须在 <see cref="EVP_DigestSignInit"/> 或 <see cref="EVP_DigestVerifyInit"/> 之后调用。
    /// SM2 签名默认用户 ID 为 ASCII "1234567812345678"（16 字节）。
    /// </summary>
    /// <param name="ctx">从 EVP_DigestSignInit/VerifyInit 获取的 EVP_PKEY_CTX 指针</param>
    /// <param name="id">用户 ID 字节数组</param>
    /// <param name="idLen">用户 ID 长度</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_CTX_set1_id(IntPtr ctx, ReadOnlySpan<byte> id, int idLen);

    #endregion

    #region RSA 加密参数设置

    /// <summary>
    /// 设置 RSA 加密/解密的填充模式（EVP_PKEY_CTX_set_rsa_padding）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_CTX_set_rsa_padding(IntPtr ctx, int pad);

    /// <summary>
    /// 设置 RSA-PSS 盐长度（EVP_PKEY_CTX_set_rsa_pss_saltlen）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_CTX_set_rsa_pss_saltlen(IntPtr ctx, int saltlen);

    /// <summary>
    /// 设置签名/验签使用的摘要算法（EVP_PKEY_CTX_set_signature_md）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_CTX_set_signature_md(IntPtr ctx, IntPtr md);

    #endregion

    #region EVP_DigestSign / EVP_DigestVerify（高层签名/验签）

    /// <summary>
    /// 初始化摘要签名操作（EVP_DigestSignInit）。
    /// 成功后 pctx 指向内部 EVP_PKEY_CTX，可用于设置 SM2 用户 ID 等参数。
    /// </summary>
    /// <param name="ctx">EVP_MD_CTX 指针（已通过 EVP_MD_CTX_new 分配）</param>
    /// <param name="pctx">接收内部 EVP_PKEY_CTX 的指针（由 ctx 拥有，不得单独释放）</param>
    /// <param name="type">摘要算法指针（如 MessageDigest.SM3.Handle）</param>
    /// <param name="e">引擎，传 IntPtr.Zero</param>
    /// <param name="pkey">签名私钥指针</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_DigestSignInit(IntPtr ctx, out IntPtr pctx, IntPtr type, IntPtr e, IntPtr pkey);

    /// <summary>
    /// 执行摘要签名（EVP_DigestSign）。
    /// 当 <paramref name="sigret"/> 为 IntPtr.Zero 时，仅填充 <paramref name="siglen"/> 为最大签名长度。
    /// </summary>
    /// <param name="ctx">已初始化的 EVP_MD_CTX</param>
    /// <param name="sigret">签名输出缓冲区，传 IntPtr.Zero 查询所需长度</param>
    /// <param name="siglen">输入时为缓冲区长度，输出时为实际签名长度</param>
    /// <param name="tbs">待签名数据</param>
    /// <param name="tbslen">待签名数据长度</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_DigestSign(IntPtr ctx, IntPtr sigret, ref nuint siglen, ReadOnlySpan<byte> tbs, nuint tbslen);

    /// <summary>
    /// 执行摘要签名（EVP_DigestSign）——写入缓冲区重载。
    /// </summary>
    [LibraryImport(LibraryName, EntryPoint = "EVP_DigestSign")]
    internal static partial int EVP_DigestSign_Write(IntPtr ctx, Span<byte> sigret, ref nuint siglen, ReadOnlySpan<byte> tbs, nuint tbslen);

    /// <summary>
    /// 初始化摘要验签操作（EVP_DigestVerifyInit）。
    /// </summary>
    /// <param name="ctx">EVP_MD_CTX 指针</param>
    /// <param name="pctx">接收内部 EVP_PKEY_CTX（用于设置 SM2 用户 ID）</param>
    /// <param name="type">摘要算法指针</param>
    /// <param name="e">引擎，传 IntPtr.Zero</param>
    /// <param name="pkey">验签公钥指针</param>
    /// <returns>成功返回 1，失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_DigestVerifyInit(IntPtr ctx, out IntPtr pctx, IntPtr type, IntPtr e, IntPtr pkey);

    /// <summary>
    /// 执行摘要验签（EVP_DigestVerify）。
    /// </summary>
    /// <param name="ctx">已初始化的 EVP_MD_CTX</param>
    /// <param name="sig">签名数据</param>
    /// <param name="siglen">签名长度</param>
    /// <param name="tbs">原始数据</param>
    /// <param name="tbslen">原始数据长度</param>
    /// <returns>验签成功返回 1，失败返回 0，错误返回负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_DigestVerify(IntPtr ctx, ReadOnlySpan<byte> sig, nuint siglen, ReadOnlySpan<byte> tbs, nuint tbslen);

    #endregion

    #region EVP_PKEY 加密/解密

    /// <summary>
    /// 初始化非对称加密操作（EVP_PKEY_encrypt_init）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_encrypt_init(IntPtr ctx);

    /// <summary>
    /// 执行非对称加密，当 outBuf 为 IntPtr.Zero 时查询输出长度（EVP_PKEY_encrypt）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_encrypt(IntPtr ctx, IntPtr outBuf, ref nuint outLen, ReadOnlySpan<byte> inBuf, nuint inLen);

    /// <summary>
    /// 执行非对称加密，写入输出缓冲区（EVP_PKEY_encrypt）。
    /// </summary>
    [LibraryImport(LibraryName, EntryPoint = "EVP_PKEY_encrypt")]
    internal static partial int EVP_PKEY_encrypt_Write(IntPtr ctx, Span<byte> outBuf, ref nuint outLen, ReadOnlySpan<byte> inBuf, nuint inLen);

    /// <summary>
    /// 初始化非对称解密操作（EVP_PKEY_decrypt_init）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_decrypt_init(IntPtr ctx);

    /// <summary>
    /// 执行非对称解密，当 outBuf 为 IntPtr.Zero 时查询输出长度（EVP_PKEY_decrypt）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_decrypt(IntPtr ctx, IntPtr outBuf, ref nuint outLen, ReadOnlySpan<byte> inBuf, nuint inLen);

    /// <summary>
    /// 执行非对称解密，写入输出缓冲区（EVP_PKEY_decrypt）。
    /// </summary>
    [LibraryImport(LibraryName, EntryPoint = "EVP_PKEY_decrypt")]
    internal static partial int EVP_PKEY_decrypt_Write(IntPtr ctx, Span<byte> outBuf, ref nuint outLen, ReadOnlySpan<byte> inBuf, nuint inLen);

    #endregion

    #region ECDH 密钥协商

    /// <summary>
    /// 初始化密钥协商操作（EVP_PKEY_derive_init）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_derive_init(IntPtr ctx);

    /// <summary>
    /// 设置 ECDH 对端公钥（EVP_PKEY_derive_set_peer）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_derive_set_peer(IntPtr ctx, IntPtr peer);

    /// <summary>
    /// 执行密钥协商，当 key 为 IntPtr.Zero 时查询共享密钥长度（EVP_PKEY_derive）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int EVP_PKEY_derive(IntPtr ctx, IntPtr key, ref nuint keylen);

    /// <summary>
    /// 执行密钥协商，写入共享密钥（EVP_PKEY_derive）。
    /// </summary>
    [LibraryImport(LibraryName, EntryPoint = "EVP_PKEY_derive")]
    internal static partial int EVP_PKEY_derive_Write(IntPtr ctx, Span<byte> key, ref nuint keylen);

    #endregion
}
