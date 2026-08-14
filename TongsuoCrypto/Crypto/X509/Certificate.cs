using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Core.X509;
using TongsuoCrypto.Crypto.Asymmetric;

namespace TongsuoCrypto.Crypto.X509;

/// <summary>
/// X.509 证书高层 API，支持 PEM/DER 导入导出、自签名证书生成、CA 签发和证书验证。
/// </summary>
public sealed class Certificate : IDisposable
{
    private readonly X509Cert _cert;
    private bool _disposed;

    internal Certificate(X509Cert cert) => _cert = cert;

    /// <summary>供 TLS 层等内部代码访问 Core 证书对象</summary>
    internal X509Cert CoreCert => _cert;

    /// <summary>供 TLS 层访问的内部句柄</summary>
    internal IntPtr Handle => _cert.Handle;

    #region 静态工厂方法

    /// <summary>
    /// 从 PEM 字符串加载证书。
    /// </summary>
    public static Certificate LoadFromPem(string pem) => new(X509Cert.FromPem(pem));

    /// <summary>
    /// 从 DER 字节加载证书。
    /// </summary>
    public static Certificate LoadFromDer(ReadOnlySpan<byte> der) => new(X509Cert.FromDer(der));

    /// <summary>
    /// 使用 SM2 密钥生成自签名证书（SM3 摘要）。
    /// </summary>
    /// <param name="subject">主体名构建器</param>
    /// <param name="key">SM2 密钥对</param>
    /// <param name="days">有效天数，默认 365</param>
    /// <param name="serial">序列号，默认 1</param>
    public static Certificate GenerateSelfSigned(X509NameBuilder subject, Sm2Key key, int days = 365, long serial = 1)
        => GenerateSelfSignedInternal(subject, key.EvpPkey, MessageDigest.SM3, days, serial);

    /// <summary>
    /// 使用 RSA 密钥生成自签名证书（SHA-256 摘要）。
    /// </summary>
    public static Certificate GenerateSelfSigned(X509NameBuilder subject, RsaKey key, int days = 365, long serial = 1, MessageDigest? digest = null)
        => GenerateSelfSignedInternal(subject, key.EvpPkey, digest ?? MessageDigest.SHA256, days, serial);

    /// <summary>
    /// 使用 EC 密钥生成自签名证书（SHA-256 摘要）。
    /// </summary>
    public static Certificate GenerateSelfSigned(X509NameBuilder subject, EcKey key, int days = 365, long serial = 1, MessageDigest? digest = null)
        => GenerateSelfSignedInternal(subject, key.EvpPkey, digest ?? MessageDigest.SHA256, days, serial);

    private static Certificate GenerateSelfSignedInternal(X509NameBuilder subjectBuilder, EvpPkey key, MessageDigest digest, int days, long serial)
    {
        var cert = new X509Cert();
        cert.SetVersion(2); // V3

        cert.SetSerialNumber(serial);
        cert.SetNotBeforeNow();
        cert.SetNotAfterDays(days);

        using var name = subjectBuilder.Build();
        cert.SetSubjectName(name);
        cert.SetIssuerName(name); // 自签名：主体=颁发者

        cert.SetPublicKey(key);
        cert.Sign(key, digest);

        return new Certificate(cert);
    }

    #endregion

    #region 属性

    /// <summary>证书主体名（单行格式，如 /CN=example.com/O=ACME/C=CN）</summary>
    public string Subject => _cert.SubjectName.ToOneLine();

    /// <summary>证书颁发者名（单行格式）</summary>
    public string Issuer => _cert.IssuerName.ToOneLine();

    /// <summary>证书生效时间（UTC）</summary>
    public DateTimeOffset NotBefore => _cert.NotBefore;

    /// <summary>证书过期时间（UTC）</summary>
    public DateTimeOffset NotAfter => _cert.NotAfter;

    /// <summary>证书版本（V1=0，V2=1，V3=2）</summary>
    public long Version => _cert.Version;

    #endregion

    #region 导出

    /// <summary>导出为 PEM 字符串。</summary>
    public string ToPem() => _cert.ToPem();

    /// <summary>导出为 DER 字节。</summary>
    public byte[] ToDer() => _cert.ToDer();

    #endregion

    #region 验证

    /// <summary>
    /// 验证证书签名是否由指定颁发者证书签发。
    /// </summary>
    /// <param name="issuerCert">颁发者证书</param>
    /// <returns>签名有效返回 true</returns>
    public bool Verify(Certificate issuerCert)
    {
        using var issuerPubKey = issuerCert.CoreCert.GetPublicKeyBorrowed();
        return _cert.Verify(issuerPubKey);
    }

    /// <summary>
    /// 检查证书与私钥是否匹配。
    /// </summary>
    public bool MatchesPrivateKey(Sm2Key key) => _cert.MatchesPrivateKey(key.EvpPkey);

    /// <summary>
    /// 检查证书与 RSA 私钥是否匹配。
    /// </summary>
    public bool MatchesPrivateKey(RsaKey key) => _cert.MatchesPrivateKey(key.EvpPkey);

    /// <summary>
    /// 检查证书与 EC 私钥是否匹配。
    /// </summary>
    public bool MatchesPrivateKey(EcKey key) => _cert.MatchesPrivateKey(key.EvpPkey);

    #endregion

    public void Dispose()
    {
        if (!_disposed)
        {
            _cert.Dispose();
            _disposed = true;
        }
    }
}
