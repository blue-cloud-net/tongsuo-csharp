namespace TongsuoCrypto.Native;

/// <summary>
/// 铜锁(Tongsuo) PEM 读写相关的 P/Invoke 接口定义
/// </summary>
internal static partial class TongsuoCryptoNative
{
    #region 私钥 PEM 读写

    /// <summary>
    /// 从 BIO 读取 PEM 格式私钥（PEM_read_bio_PrivateKey）。
    /// 支持 PKCS#8 EncryptedPrivateKeyInfo、PKCS#8 PrivateKeyInfo 和传统格式。
    /// </summary>
    /// <param name="bp">源 BIO 指针</param>
    /// <param name="x">传 IntPtr.Zero；若非 null 则复用已有 EVP_PKEY 对象</param>
    /// <param name="cb">密码回调，传 IntPtr.Zero 表示不使用</param>
    /// <param name="u">传给回调的用户数据，传 IntPtr.Zero</param>
    /// <returns>成功返回 EVP_PKEY 指针（调用方负责释放），失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr PEM_read_bio_PrivateKey(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

    /// <summary>
    /// 将 EVP_PKEY 私钥以不加密 PEM 格式写入 BIO（PEM_write_bio_PrivateKey）。
    /// 传入 enc=IntPtr.Zero 以不加密。
    /// </summary>
    /// <param name="bp">目标 BIO 指针</param>
    /// <param name="x">EVP_PKEY 指针</param>
    /// <param name="enc">加密算法指针，传 IntPtr.Zero 表示不加密</param>
    /// <param name="kstr">加密口令，不加密时传 IntPtr.Zero</param>
    /// <param name="klen">口令长度，不加密时传 0</param>
    /// <param name="cb">密码回调，传 IntPtr.Zero</param>
    /// <param name="u">用户数据，传 IntPtr.Zero</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int PEM_write_bio_PrivateKey(IntPtr bp, IntPtr x, IntPtr enc, IntPtr kstr, int klen, IntPtr cb, IntPtr u);

    #endregion

    #region 公钥 PEM 读写

    /// <summary>
    /// 从 BIO 读取 PEM 格式公钥（SubjectPublicKeyInfo 格式，PEM_read_bio_PUBKEY）。
    /// </summary>
    /// <param name="bp">源 BIO 指针</param>
    /// <param name="x">传 IntPtr.Zero</param>
    /// <param name="cb">密码回调，传 IntPtr.Zero</param>
    /// <param name="u">用户数据，传 IntPtr.Zero</param>
    /// <returns>成功返回 EVP_PKEY 指针（调用方负责释放），失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr PEM_read_bio_PUBKEY(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

    /// <summary>
    /// 将 EVP_PKEY 公钥以 SubjectPublicKeyInfo PEM 格式写入 BIO（PEM_write_bio_PUBKEY）。
    /// </summary>
    /// <param name="bp">目标 BIO 指针</param>
    /// <param name="x">EVP_PKEY 指针</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int PEM_write_bio_PUBKEY(IntPtr bp, IntPtr x);

    #endregion

    #region X.509 证书 PEM 读写

    /// <summary>
    /// 从 BIO 读取 PEM 格式 X.509 证书（PEM_read_bio_X509）。
    /// </summary>
    /// <param name="bp">源 BIO 指针</param>
    /// <param name="x">传 IntPtr.Zero</param>
    /// <param name="cb">密码回调，传 IntPtr.Zero</param>
    /// <param name="u">用户数据，传 IntPtr.Zero</param>
    /// <returns>成功返回 X509 指针（调用方负责释放），失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr PEM_read_bio_X509(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

    /// <summary>
    /// 将 X.509 证书以 PEM 格式写入 BIO（PEM_write_bio_X509）。
    /// </summary>
    /// <param name="bp">目标 BIO 指针</param>
    /// <param name="x">X509 指针</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int PEM_write_bio_X509(IntPtr bp, IntPtr x);

    #endregion

    #region CSR PEM 读写

    /// <summary>
    /// 从 BIO 读取 PEM 格式证书签名请求（PEM_read_bio_X509_REQ）。
    /// </summary>
    /// <param name="bp">源 BIO 指针</param>
    /// <param name="x">传 IntPtr.Zero</param>
    /// <param name="cb">密码回调，传 IntPtr.Zero</param>
    /// <param name="u">用户数据，传 IntPtr.Zero</param>
    /// <returns>成功返回 X509_REQ 指针（调用方负责释放），失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr PEM_read_bio_X509_REQ(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

    /// <summary>
    /// 将证书签名请求以 PEM 格式写入 BIO（PEM_write_bio_X509_REQ）。
    /// </summary>
    /// <param name="bp">目标 BIO 指针</param>
    /// <param name="x">X509_REQ 指针</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int PEM_write_bio_X509_REQ(IntPtr bp, IntPtr x);

    #endregion

    #region CRL PEM 读写

    /// <summary>
    /// 从 BIO 读取 PEM 格式证书吊销列表（PEM_read_bio_X509_CRL）。
    /// </summary>
    /// <param name="bp">源 BIO 指针</param>
    /// <param name="x">传 IntPtr.Zero</param>
    /// <param name="cb">密码回调，传 IntPtr.Zero</param>
    /// <param name="u">用户数据，传 IntPtr.Zero</param>
    /// <returns>成功返回 X509_CRL 指针（调用方负责释放），失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr PEM_read_bio_X509_CRL(IntPtr bp, IntPtr x, IntPtr cb, IntPtr u);

    /// <summary>
    /// 将证书吊销列表以 PEM 格式写入 BIO（PEM_write_bio_X509_CRL）。
    /// </summary>
    /// <param name="bp">目标 BIO 指针</param>
    /// <param name="x">X509_CRL 指针</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int PEM_write_bio_X509_CRL(IntPtr bp, IntPtr x);

    #endregion

    #region DER 编码读写（通过 BIO）

    /// <summary>
    /// 从 BIO 读取 DER 格式私钥（d2i_PrivateKey_bio）。
    /// </summary>
    /// <param name="bp">源 BIO 指针</param>
    /// <param name="a">传 IntPtr.Zero</param>
    /// <returns>成功返回 EVP_PKEY 指针（调用方负责释放），失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr d2i_PrivateKey_bio(IntPtr bp, IntPtr a);

    /// <summary>
    /// 将私钥以 DER 格式写入 BIO（i2d_PrivateKey_bio）。
    /// </summary>
    /// <param name="bp">目标 BIO 指针</param>
    /// <param name="a">EVP_PKEY 指针</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int i2d_PrivateKey_bio(IntPtr bp, IntPtr a);

    /// <summary>
    /// 从 BIO 读取 DER 格式公钥 SubjectPublicKeyInfo（d2i_PUBKEY_bio）。
    /// </summary>
    /// <param name="bp">源 BIO 指针</param>
    /// <param name="a">传 IntPtr.Zero</param>
    /// <returns>成功返回 EVP_PKEY 指针（调用方负责释放），失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr d2i_PUBKEY_bio(IntPtr bp, IntPtr a);

    /// <summary>
    /// 将公钥以 DER（SubjectPublicKeyInfo）格式写入 BIO（i2d_PUBKEY_bio）。
    /// </summary>
    /// <param name="bp">目标 BIO 指针</param>
    /// <param name="a">EVP_PKEY 指针</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int i2d_PUBKEY_bio(IntPtr bp, IntPtr a);

    /// <summary>
    /// 从 BIO 读取 DER 格式 X.509 证书（d2i_X509_bio）。
    /// </summary>
    /// <param name="bp">源 BIO 指针</param>
    /// <param name="x">传 IntPtr.Zero</param>
    /// <returns>成功返回 X509 指针（调用方负责释放），失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr d2i_X509_bio(IntPtr bp, IntPtr x);

    /// <summary>
    /// 将 X.509 证书以 DER 格式写入 BIO（i2d_X509_bio）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int i2d_X509_bio(IntPtr bp, IntPtr x);

    /// <summary>
    /// 从 BIO 读取 DER 格式 CSR（d2i_X509_REQ_bio）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr d2i_X509_REQ_bio(IntPtr bp, IntPtr x);

    /// <summary>
    /// 将 CSR 以 DER 格式写入 BIO（i2d_X509_REQ_bio）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int i2d_X509_REQ_bio(IntPtr bp, IntPtr x);

    /// <summary>
    /// 从 BIO 读取 DER 格式 CRL（d2i_X509_CRL_bio）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr d2i_X509_CRL_bio(IntPtr bp, IntPtr x);

    /// <summary>
    /// 将 CRL 以 DER 格式写入 BIO（i2d_X509_CRL_bio）。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial int i2d_X509_CRL_bio(IntPtr bp, IntPtr x);

    #endregion
}
