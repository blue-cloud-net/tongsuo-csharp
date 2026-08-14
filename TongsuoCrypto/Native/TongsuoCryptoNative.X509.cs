namespace TongsuoCrypto.Native;

/// <summary>
/// 铜锁(Tongsuo) X.509 证书、CSR、CRL 及 X509_STORE 相关的 P/Invoke 接口定义
/// </summary>
internal static partial class TongsuoCryptoNative
{
    #region ASN1 常量

    /// <summary>X509_NAME 字符串类型：ASC（MBSTRING_ASC），用于 ASCII 字段值</summary>
    internal const int MbstringAsc = 0x1001;

    #endregion

    #region ASN1_TIME

    /// <summary>
    /// 创建或调整 ASN1_TIME（X509_gmtime_adj）。
    /// 若 s 为 IntPtr.Zero 则分配新对象；返回当前时间加 adj 秒的 ASN1_TIME。
    /// </summary>
    /// <param name="s">现有 ASN1_TIME 指针或 IntPtr.Zero</param>
    /// <param name="adj">相对于当前时间的秒数偏移（0 表示当前时间）</param>
    /// <returns>ASN1_TIME 指针（调用方负责 ASN1_TIME_free）</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_gmtime_adj(IntPtr s, long adj);

    /// <summary>
    /// 释放 ASN1_TIME 对象（ASN1_TIME_free）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial void ASN1_TIME_free(IntPtr tm);

    /// <summary>
    /// 将 ASN1_TIME 转换为 C struct tm（ASN1_TIME_to_tm）。
    /// </summary>
    /// <param name="s">ASN1_TIME 指针</param>
    /// <param name="tm">接收转换结果的 <see cref="Asn1Tm"/> 结构</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int ASN1_TIME_to_tm(IntPtr s, ref Asn1Tm tm);

    #endregion

    #region ASN1_INTEGER

    /// <summary>
    /// 将 ASN1_INTEGER 设置为指定长整数值（ASN1_INTEGER_set）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int ASN1_INTEGER_set(IntPtr a, long v);

    #endregion

    #region X509_NAME

    /// <summary>
    /// 创建新的 X509_NAME 对象（X509_NAME_new）。
    /// </summary>
    /// <returns>X509_NAME 指针（调用方负责 X509_NAME_free）</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_NAME_new();

    /// <summary>
    /// 释放 X509_NAME 对象（X509_NAME_free）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial void X509_NAME_free(IntPtr name);

    /// <summary>
    /// 向 X509_NAME 添加字段（X509_NAME_add_entry_by_txt）。
    /// 典型用法：field="CN"/"O"/"C"，type=<see cref="MbstringAsc"/>，loc=-1，set=0。
    /// </summary>
    /// <param name="name">X509_NAME 指针</param>
    /// <param name="field">字段名（如 "CN"）的 UTF-8 字节</param>
    /// <param name="type">字符串类型（<see cref="MbstringAsc"/>）</param>
    /// <param name="bytes">字段值的字节数组</param>
    /// <param name="len">字段值长度，传 -1 自动计算</param>
    /// <param name="loc">插入位置，传 -1 表示追加到末尾</param>
    /// <param name="set">集合标志，传 0</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int X509_NAME_add_entry_by_txt(IntPtr name, ReadOnlySpan<byte> field, int type, ReadOnlySpan<byte> bytes, int len, int loc, int set);

    /// <summary>
    /// 将 X509_NAME 转换为单行字符串（X509_NAME_oneline）。
    /// 传 buf=IntPtr.Zero 时分配新字符串，调用方须 OPENSSL_free 释放。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_NAME_oneline(IntPtr name, IntPtr buf, int size);

    #endregion

    #region X509 证书

    /// <summary>创建新的空 X509 对象（X509_new）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_new();

    /// <summary>释放 X509 对象（X509_free）</summary>
    [LibraryImport(LibraryName)]
    internal static partial void X509_free(IntPtr x);

    /// <summary>设置证书版本（X509_set_version），V3=2</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_set_version(IntPtr x, long version);

    /// <summary>获取证书版本（X509_get_version）</summary>
    [LibraryImport(LibraryName)]
    internal static partial long X509_get_version(IntPtr x);

    /// <summary>获取证书序列号指针（X509_get_serialNumber），返回值属于证书，不得单独释放</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_get_serialNumber(IntPtr x);

    /// <summary>设置证书生效时间（X509_set1_notBefore），会复制 ASN1_TIME</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_set1_notBefore(IntPtr x, IntPtr tm);

    /// <summary>设置证书过期时间（X509_set1_notAfter），会复制 ASN1_TIME</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_set1_notAfter(IntPtr x, IntPtr tm);

    /// <summary>获取证书生效时间指针，属于证书，不得单独释放（X509_get0_notBefore）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_get0_notBefore(IntPtr x);

    /// <summary>获取证书过期时间指针，属于证书，不得单独释放（X509_get0_notAfter）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_get0_notAfter(IntPtr x);

    /// <summary>设置证书主体名称（X509_set_subject_name），会复制 name</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_set_subject_name(IntPtr x, IntPtr name);

    /// <summary>设置证书颁发者名称（X509_set_issuer_name），会复制 name</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_set_issuer_name(IntPtr x, IntPtr name);

    /// <summary>获取证书主体名称指针（X509_get_subject_name），属于证书，不得单独释放</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_get_subject_name(IntPtr x);

    /// <summary>获取证书颁发者名称指针（X509_get_issuer_name），属于证书，不得单独释放</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_get_issuer_name(IntPtr x);

    /// <summary>设置证书公钥（X509_set_pubkey）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_set_pubkey(IntPtr x, IntPtr pkey);

    /// <summary>获取证书公钥指针（X509_get0_pubkey），属于证书，不得单独释放</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_get0_pubkey(IntPtr x);

    /// <summary>
    /// 对证书进行签名（X509_sign）。
    /// </summary>
    /// <param name="x">X509 指针</param>
    /// <param name="pkey">签名私钥</param>
    /// <param name="md">摘要算法（如 EVP_sm3()）</param>
    /// <returns>成功返回签名长度（>0），失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int X509_sign(IntPtr x, IntPtr pkey, IntPtr md);

    /// <summary>
    /// 验证证书签名（X509_verify）。
    /// </summary>
    /// <param name="a">X509 指针</param>
    /// <param name="r">颁发者公钥</param>
    /// <returns>签名有效返回 1，无效返回 0，错误返回负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int X509_verify(IntPtr a, IntPtr r);

    /// <summary>
    /// 检查证书与私钥是否匹配（X509_check_private_key）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_check_private_key(IntPtr x509, IntPtr pkey);

    #endregion

    #region X509_REQ（CSR）

    /// <summary>创建新的空 X509_REQ 对象（X509_REQ_new）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_REQ_new();

    /// <summary>释放 X509_REQ 对象（X509_REQ_free）</summary>
    [LibraryImport(LibraryName)]
    internal static partial void X509_REQ_free(IntPtr req);

    /// <summary>设置 CSR 版本（X509_REQ_set_version），通常为 0</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_REQ_set_version(IntPtr req, long version);

    /// <summary>设置 CSR 主体名称（X509_REQ_set_subject_name）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_REQ_set_subject_name(IntPtr req, IntPtr name);

    /// <summary>获取 CSR 主体名称（X509_REQ_get_subject_name），属于 req，不得单独释放</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_REQ_get_subject_name(IntPtr req);

    /// <summary>设置 CSR 公钥（X509_REQ_set_pubkey）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_REQ_set_pubkey(IntPtr req, IntPtr pkey);

    /// <summary>
    /// 获取 CSR 公钥（X509_REQ_get_pubkey），返回值由调用方负责 EVP_PKEY_free
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_REQ_get_pubkey(IntPtr req);

    /// <summary>对 CSR 进行签名（X509_REQ_sign）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_REQ_sign(IntPtr req, IntPtr pkey, IntPtr md);

    /// <summary>验证 CSR 自签名（X509_REQ_verify）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_REQ_verify(IntPtr req, IntPtr pkey);

    #endregion

    #region X509_CRL

    /// <summary>创建新的空 X509_CRL 对象（X509_CRL_new）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_CRL_new();

    /// <summary>释放 X509_CRL 对象（X509_CRL_free）</summary>
    [LibraryImport(LibraryName)]
    internal static partial void X509_CRL_free(IntPtr crl);

    /// <summary>获取 CRL 颁发者名称（X509_CRL_get_issuer），属于 crl，不得单独释放</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_CRL_get_issuer(IntPtr crl);

    /// <summary>验证 CRL 签名（X509_CRL_verify）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_CRL_verify(IntPtr crl, IntPtr pkey);

    /// <summary>
    /// 在 CRL 中查询指定序列号的吊销记录（X509_CRL_get0_by_serial）。
    /// </summary>
    /// <param name="crl">CRL 指针</param>
    /// <param name="ret">接收 X509_REVOKED 指针</param>
    /// <param name="serial">序列号（ASN1_INTEGER*）</param>
    /// <returns>找到返回 1，未找到返回 0，错误返回负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int X509_CRL_get0_by_serial(IntPtr crl, out IntPtr ret, IntPtr serial);

    #endregion

    #region X509_STORE（证书验证存储）

    /// <summary>创建新的 X509_STORE（X509_STORE_new）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_STORE_new();

    /// <summary>释放 X509_STORE（X509_STORE_free）</summary>
    [LibraryImport(LibraryName)]
    internal static partial void X509_STORE_free(IntPtr store);

    /// <summary>向 X509_STORE 添加受信证书（X509_STORE_add_cert）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_STORE_add_cert(IntPtr store, IntPtr cert);

    /// <summary>创建新的 X509_STORE_CTX（X509_STORE_CTX_new）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr X509_STORE_CTX_new();

    /// <summary>释放 X509_STORE_CTX（X509_STORE_CTX_free）</summary>
    [LibraryImport(LibraryName)]
    internal static partial void X509_STORE_CTX_free(IntPtr ctx);

    /// <summary>
    /// 初始化 X509_STORE_CTX（X509_STORE_CTX_init）。
    /// </summary>
    /// <param name="ctx">X509_STORE_CTX 指针</param>
    /// <param name="store">信任存储（X509_STORE）</param>
    /// <param name="x509">要验证的证书</param>
    /// <param name="chain">额外证书链（STACK_OF(X509)*），可传 IntPtr.Zero</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int X509_STORE_CTX_init(IntPtr ctx, IntPtr store, IntPtr x509, IntPtr chain);

    /// <summary>执行证书验证（X509_verify_cert）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int X509_verify_cert(IntPtr ctx);

    #endregion
}

/// <summary>
/// 对应 C 语言 struct tm，用于 <see cref="TongsuoCryptoNative.ASN1_TIME_to_tm"/>。
/// <para>
/// 在 64 位 glibc (Linux) 上，struct tm 末尾额外包含：
/// <c>long tm_gmtoff</c>（8 字节）和 <c>const char* tm_zone</c>（8 字节），
/// 共 52 字节。若定义不完整会导致 <see cref="AccessViolationException"/>。
/// </para>
/// </summary>
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
internal struct Asn1Tm
{
    /// <summary>秒 [0,60]</summary>
    public int Sec;
    /// <summary>分 [0,59]</summary>
    public int Min;
    /// <summary>时 [0,23]</summary>
    public int Hour;
    /// <summary>日 [1,31]</summary>
    public int MDay;
    /// <summary>月 [0,11]（0=January）</summary>
    public int Mon;
    /// <summary>年（相对于 1900 的偏移）</summary>
    public int Year;
    /// <summary>星期几 [0,6]（0=Sunday）</summary>
    public int WDay;
    /// <summary>年内第几天 [0,365]</summary>
    public int YDay;
    /// <summary>夏令时标志</summary>
    public int IsDst;
    // glibc 扩展字段（64 位 Linux）：tm_gmtoff（long）和 tm_zone（char*）
    // 不使用，但必须占位避免 ASN1_TIME_to_tm 写超出结构体范围
    private long _gmtoff;
    private IntPtr _zone;

    /// <summary>转换为 <see cref="DateTimeOffset"/>（UTC）</summary>
    public readonly DateTimeOffset ToDateTimeOffset()
        => new DateTimeOffset(Year + 1900, Mon + 1, MDay, Hour, Min, Sec, TimeSpan.Zero);
}
