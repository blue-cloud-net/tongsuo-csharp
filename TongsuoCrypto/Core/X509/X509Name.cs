namespace TongsuoCrypto.Core.X509;

/// <summary>
/// X509_NAME 的托管包装，代表证书主体名（DN，Distinguished Name）。
/// 使用完毕后必须 <see cref="BaseWapper.Dispose"/>，
/// 但通过 <see cref="X509Cert.SubjectNameHandle"/> 等属性获取的 X509_NAME 不拥有所有权（不得 Dispose）。
/// </summary>
public class X509Name : BaseWapper
{
    /// <summary>
    /// 创建新的空 X509_NAME（X509_NAME_new）。
    /// </summary>
    /// <exception cref="OpenSSLCryptoException">创建失败时抛出</exception>
    public X509Name()
        : base(CreateNew(), true)
    {
    }

    /// <summary>
    /// 包装已有的 X509_NAME 指针。
    /// </summary>
    /// <param name="ptr">X509_NAME 指针</param>
    /// <param name="takeOwnership">是否拥有所有权（从证书获取的指针传 false）</param>
    internal X509Name(IntPtr ptr, bool takeOwnership)
        : base(ptr, takeOwnership)
    {
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_NAME 指针为空。");
    }

    private static IntPtr CreateNew()
    {
        var ptr = TongsuoCryptoNative.X509_NAME_new();
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_NAME_new 失败。");
        return ptr;
    }

    /// <summary>
    /// 向 DN 添加字段（X509_NAME_add_entry_by_txt）。
    /// </summary>
    /// <param name="field">字段名，如 "CN"、"O"、"C"、"OU"</param>
    /// <param name="value">字段值</param>
    /// <exception cref="OpenSSLCryptoException">添加失败时抛出</exception>
    public void AddEntry(string field, string value)
    {
        var fieldBytes = Encoding.ASCII.GetBytes(field);
        var valueBytes = Encoding.UTF8.GetBytes(value);
        var code = TongsuoCryptoNative.X509_NAME_add_entry_by_txt(
            Handle, fieldBytes, TongsuoCryptoNative.MbstringAsc, valueBytes, valueBytes.Length, -1, 0);
        if (code <= 0)
            throw new OpenSSLCryptoException($"X509_NAME_add_entry_by_txt({field}={value}) 失败。", code);
    }

    /// <summary>
    /// 将 DN 转换为单行字符串，格式如 "/CN=example.com/O=ACME/C=CN"。
    /// </summary>
    public string ToOneLine()
    {
        var ptr = TongsuoCryptoNative.X509_NAME_oneline(Handle, IntPtr.Zero, 0);
        if (ptr == IntPtr.Zero)
            return string.Empty;
        try
        {
            return Marshal.PtrToStringAnsi(ptr) ?? string.Empty;
        }
        finally
        {
            TongsuoCryptoNative.OPENSSL_free(ptr);
        }
    }

    protected override void OnDispose()
        => TongsuoCryptoNative.X509_NAME_free(Handle);
}
